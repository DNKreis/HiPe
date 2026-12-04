import type { IpList } from '@hipe/shared/constants.ts';
import type {
  DenialReason,
  ForwardAuthDenial,
  ForwardAuthDenialDetail,
} from '@hipe/shared/schemas/forwardAuthDenial.schemas.ts';
import { DENIAL_REASONS, type denialQuerySchema } from '@hipe/shared/schemas/forwardAuthDenial.schemas.ts';
import { parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import type { z } from 'zod';
import type { Actor } from '../auth/actor.ts';
import { logger } from '../config/logger.ts';
import { AppError } from '../errors.ts';
import { type DenialAttemptRecord, ForwardAuthDenialModel } from '../models/forwardAuthDenial.model.ts';
import { recordAudit } from './audit.service.ts';
import { geoOfText } from './geoip/geoipIndex.ts';
import { findCoveringEntry } from './ip.service.ts';
import { getSetting } from './settings.service.ts';

// Journal of the addresses refused by forward-auth: one record per address (attempts, reasons, hosts targeted, last
// requests). Refusals are gathered in memory and written every few seconds in one bulk write per replica, so a scan
// of thousands of requests costs a handful of writes. Recording never delays nor fails the decision itself.

const FLUSH_INTERVAL_MS = 5_000;
const MAX_PENDING_ADDRESSES = 10_000; // beyond, refusals of new addresses are dropped until the next write
const MAX_HOSTS = 20;
const MAX_RECENT = 20;
const FIELD_LIMITS = { method: 16, host: 253, uri: 1024, userAgent: 256 };

export interface DenialRequest {
  method?: string;
  host?: string;
  uri?: string;
  userAgent?: string;
}

interface Pending {
  ip: string;
  ipValue: string;
  version: 4 | 6;
  attempts: number;
  reasons: Record<DenialReason, number>;
  lastReason: DenialReason;
  matchedCidr: string | null;
  matchedList: IpList | null;
  hosts: Set<string>;
  recent: DenialAttemptRecord[];
  firstSeenAt: Date;
  lastSeenAt: Date;
}

const pending = new Map<string, Pending>();
let timer: NodeJS.Timeout | null = null;
let flushing: Promise<void> = Promise.resolve();

const clip = (value: string | undefined, max: number) => (value ?? '').slice(0, max);

export function recordForwardAuthDenial(
  clientIp: string,
  reason: DenialReason,
  match: { cidr: string; list: IpList } | null,
  request: DenialRequest,
  now = new Date()
): void {
  if (!getSetting('observability.forwardAuthDenialLog')) return;
  let parsed: ReturnType<typeof parseToCidr>;
  try {
    parsed = parseToCidr(clientIp);
  } catch {
    return;
  }
  // Canonical form (RFC 5952 for IPv6): one record per address, however the proxy wrote it.
  const ip = parsed.cidr.slice(0, parsed.cidr.lastIndexOf('/'));
  let entry = pending.get(ip);
  if (!entry) {
    if (pending.size >= MAX_PENDING_ADDRESSES) return;
    entry = {
      ip,
      ipValue: parsed.ipStart,
      version: parsed.version,
      attempts: 0,
      reasons: Object.fromEntries(DENIAL_REASONS.map((r) => [r, 0])) as Record<DenialReason, number>,
      lastReason: reason,
      matchedCidr: null,
      matchedList: null,
      hosts: new Set(),
      recent: [],
      firstSeenAt: now,
      lastSeenAt: now,
    };
    pending.set(ip, entry);
  }
  const attempt: DenialAttemptRecord = {
    at: now,
    reason,
    method: clip(request.method, FIELD_LIMITS.method),
    host: clip(request.host, FIELD_LIMITS.host),
    uri: clip(request.uri, FIELD_LIMITS.uri),
    userAgent: clip(request.userAgent, FIELD_LIMITS.userAgent),
  };
  entry.attempts += 1;
  entry.reasons[reason] += 1;
  entry.lastReason = reason;
  entry.matchedCidr = match?.cidr ?? null;
  entry.matchedList = match?.list ?? null;
  entry.lastSeenAt = now;
  if (attempt.host && entry.hosts.size < MAX_HOSTS) entry.hosts.add(attempt.host);
  entry.recent.push(attempt);
  if (entry.recent.length > MAX_RECENT) entry.recent.shift();

  if (!timer) {
    timer = setTimeout(() => void flushForwardAuthDenials(), FLUSH_INTERVAL_MS);
    timer.unref();
  }
}

// Writes what was gathered. Every value coming from the request is wrapped in $literal: in an update pipeline, a
// string starting with "$" would otherwise be read as a field path.
async function writeBatch(batch: Pending[]): Promise<void> {
  const lit = (value: unknown) => ({ $literal: value });
  const operations = batch.map((p) => ({
    updateOne: {
      filter: { ip: p.ip },
      upsert: true,
      update: [
        {
          $set: {
            ip: lit(p.ip),
            ipValue: lit(p.ipValue),
            version: lit(p.version),
            attempts: { $add: [{ $ifNull: ['$attempts', 0] }, p.attempts] },
            ...Object.fromEntries(
              DENIAL_REASONS.map((r) => [`reasons.${r}`, { $add: [{ $ifNull: [`$reasons.${r}`, 0] }, p.reasons[r]] }])
            ),
            lastReason: lit(p.lastReason),
            matchedCidr: lit(p.matchedCidr),
            matchedList: lit(p.matchedList),
            // Newest hosts first, then those already known, 20 at most.
            hosts: {
              $slice: [
                {
                  $concatArrays: [
                    lit([...p.hosts]),
                    {
                      $filter: {
                        input: { $ifNull: ['$hosts', []] },
                        cond: { $not: { $in: ['$$this', lit([...p.hosts])] } },
                      },
                    },
                  ],
                },
                MAX_HOSTS,
              ],
            },
            recent: { $slice: [{ $concatArrays: [{ $ifNull: ['$recent', []] }, lit(p.recent)] }, -MAX_RECENT] },
            firstSeenAt: { $ifNull: ['$firstSeenAt', lit(p.firstSeenAt)] },
            lastSeenAt: lit(p.lastSeenAt),
          },
        },
      ],
    },
  }));
  await ForwardAuthDenialModel.bulkWrite(operations, { ordered: false });
}

// Also called at shutdown, and by tests.
export function flushForwardAuthDenials(): Promise<void> {
  if (timer) {
    clearTimeout(timer);
    timer = null;
  }
  const batch = [...pending.values()];
  pending.clear();
  if (batch.length > 0) {
    flushing = flushing
      .then(() => writeBatch(batch))
      .catch((err) =>
        logger.warn(
          { event: 'forward_auth_denial_write_failed', addresses: batch.length, err: err.message },
          'Cannot record refused addresses'
        )
      );
  }
  return flushing;
}

// --- Reading (Refused access page, overview) ------------------------------------------------------------------------

export type DenialQuery = z.output<typeof denialQuerySchema>;

const PERIOD_MS = { '24h': 86_400_000, '7d': 7 * 86_400_000, '30d': 30 * 86_400_000, all: null } as const;

type Stored = Omit<ForwardAuthDenial, '_id' | 'firstSeenAt' | 'lastSeenAt'> & {
  _id: unknown;
  firstSeenAt: Date;
  lastSeenAt: Date;
  recent?: DenialAttemptRecord[];
};

function toApi(d: Stored): ForwardAuthDenial {
  return {
    _id: String(d._id),
    ip: d.ip,
    version: d.version,
    attempts: d.attempts,
    reasons: Object.fromEntries(DENIAL_REASONS.map((r) => [r, d.reasons?.[r] ?? 0])) as Record<DenialReason, number>,
    lastReason: d.lastReason,
    matchedCidr: d.matchedCidr ?? null,
    matchedList: d.matchedList ?? null,
    hosts: d.hosts ?? [],
    firstSeenAt: d.firstSeenAt.toISOString(),
    lastSeenAt: d.lastSeenAt.toISOString(),
    geo: geoOfText(d.ip),
  };
}

function buildQuery(filters: Pick<DenialQuery, 'search' | 'reason' | 'period'>, now: Date) {
  const query: Record<string, unknown> = {};
  const span = PERIOD_MS[filters.period];
  if (span) query.lastSeenAt = { $gte: new Date(now.getTime() - span) };
  if (filters.reason) query.lastReason = filters.reason;
  const search = filters.search?.trim();
  if (search) {
    // An IP or a CIDR finds the addresses inside it; anything else is a prefix of the address.
    try {
      const range = parseToCidr(search);
      query.version = range.version;
      query.ipValue = { $gte: range.ipStart, $lte: range.ipEnd };
    } catch {
      query.ip = { $regex: `^${search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, $options: 'i' };
    }
  }
  return query;
}

// The entry an address is in now (it may have been listed since it was refused: whitelisted, blacklisted…). One
// indexed query per row, on a page of rows.
async function withListing(rows: ForwardAuthDenial[]): Promise<ForwardAuthDenial[]> {
  return Promise.all(
    rows.map(async (row) => {
      const entry = await findCoveringEntry(parseToCidr(row.ip)).catch(() => null);
      return { ...row, listed: entry ? { list: entry.list, cidr: entry.cidr } : null };
    })
  );
}

export async function listForwardAuthDenials(filters: DenialQuery, now = new Date()) {
  const { page, limit, sort } = filters;
  const query = buildQuery(filters, now);
  const order: Record<string, 1 | -1> =
    sort === 'attempts' ? { attempts: -1, lastSeenAt: -1, _id: -1 } : { lastSeenAt: -1, _id: -1 };
  const [docs, total] = await Promise.all([
    ForwardAuthDenialModel.find(query)
      .select('-recent')
      .sort(order)
      .skip((page - 1) * limit)
      .limit(limit)
      .lean<Stored[]>(),
    ForwardAuthDenialModel.countDocuments(query),
  ]);
  return {
    data: await withListing(docs.map(toApi)),
    pagination: { page, limit, total, totalPages: Math.ceil(total / limit) },
  };
}

export async function getForwardAuthDenial(id: string): Promise<ForwardAuthDenialDetail> {
  const doc = await ForwardAuthDenialModel.findById(id).lean<Stored>();
  if (!doc) throw new AppError(404, 'forward_auth_denial.not_found', `Refused address not found: ${id}`);
  const [row] = await withListing([toApi(doc)]);
  return {
    ...(row as ForwardAuthDenial),
    recent: [...(doc.recent ?? [])].reverse().map((a) => ({
      at: a.at.toISOString(),
      reason: a.reason,
      method: a.method ?? '',
      host: a.host ?? '',
      uri: a.uri ?? '',
      userAgent: a.userAgent ?? '',
    })),
  };
}

export async function deleteForwardAuthDenial(id: string, actor: Actor): Promise<void> {
  const doc = await ForwardAuthDenialModel.findByIdAndDelete(id).select('ip').lean();
  if (!doc) throw new AppError(404, 'forward_auth_denial.not_found', `Refused address not found: ${id}`);
  await recordAudit(
    { action: 'forward_auth_denial.delete', targetType: 'forward_auth_denial', targetId: id, targetName: doc.ip },
    actor
  );
}

export async function clearForwardAuthDenials(actor: Actor): Promise<number> {
  const { deletedCount } = await ForwardAuthDenialModel.deleteMany({});
  await recordAudit({ action: 'forward_auth_denial.clear', targetType: 'forward_auth_denial' }, actor);
  return deletedCount;
}

// The addresses refused the most among those refused within the last 24 hours (overview).
export async function topForwardAuthDenials(count: number, now = new Date()): Promise<ForwardAuthDenial[]> {
  const docs = await ForwardAuthDenialModel.find({ lastSeenAt: { $gte: new Date(now.getTime() - PERIOD_MS['24h']) } })
    .select('-recent')
    .sort({ attempts: -1, lastSeenAt: -1 })
    .limit(count)
    .lean<Stored[]>();
  return withListing(docs.map(toApi));
}
