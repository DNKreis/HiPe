import type { IpCategory, IpList, IpSource } from '@hipe/shared/constants.ts';
import type { ipFiltersSchema, ipListQuerySchema } from '@hipe/shared/schemas/ip.schemas.ts';
import type { CreateIpEntryInput, IpEntry, IpLookupResult, UpdateIpEntryInput } from '@hipe/shared/types/ip.types.ts';
import { type ParsedCidr, parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import type { z } from 'zod';
import type { Actor } from '../auth/actor.ts';
import { lookupCache } from '../config/metrics.ts';
import { AppError, isDuplicateKey } from '../errors.ts';
import { type IpEntryDocument, IpEntryModel, type IpEntryRecord, type IpOriginRecord } from '../models/ip.model.ts';
import { bumpCacheVersion, getCachedLookup, setCachedLookup } from './cache.service.ts';
import { geoOfCidr } from './geoip/geoipIndex.ts';
import { diffFields, type HistoryRecord, recordHistory, recordHistoryMany } from './history.service.ts';
import { activeEntryFilter } from './rangeIndex.ts';

// =====================================================================================================================
// Write path. Every change to IP entries goes through these functions, whoever makes it (API, supernet job, threat
// feeds, CrowdSec connector): they keep the history and invalidate the lookup cache.
// =====================================================================================================================

export interface IpEntryDraft {
  cidr: ParsedCidr;
  list: IpList;
  source: IpSource;
  categories?: IpCategory[];
  notes?: string;
  expiresAt?: Date | null;
  origins?: IpOriginRecord[];
  addedBy?: string; // defaults to the actor: set when an entry keeps the attribution of the one it replaces
}

// Fields that can change after creation. `origins` is reserved to connectors.
export type IpEntryChanges = Partial<
  Pick<IpEntryRecord, 'list' | 'source' | 'categories' | 'active' | 'notes' | 'expiresAt' | 'origins'>
>;

// Parses an IP or a CIDR; an invalid value is a 400 (ip.invalid_value), not a 500.
export function parseIpValue(value: string): ParsedCidr {
  try {
    return parseToCidr(value);
  } catch (err) {
    throw new AppError(400, 'ip.invalid_value', (err as Error).message);
  }
}

function toDocument(draft: IpEntryDraft, actor: Actor) {
  return {
    cidr: draft.cidr.cidr,
    ipStart: draft.cidr.ipStart,
    ipEnd: draft.cidr.ipEnd,
    prefixLength: draft.cidr.prefixLength,
    version: draft.cidr.version,
    list: draft.list,
    source: draft.source,
    categories: draft.categories ?? [],
    notes: draft.notes ?? '',
    addedBy: draft.addedBy ?? actor.name,
    expiresAt: draft.expiresAt ?? null,
    origins: draft.origins ?? [],
    active: true,
  };
}

function creationRecord(entry: IpEntryDocument): HistoryRecord {
  return {
    ipEntryId: String(entry._id),
    cidr: entry.cidr,
    action: 'create',
    changes: { list: { before: null, after: entry.list }, source: { before: null, after: entry.source } },
  };
}

// Creates one entry. An existing CIDR (in any list) is a 409 (ip.duplicate).
export async function insertIpEntry(draft: IpEntryDraft, actor: Actor): Promise<IpEntryDocument> {
  let entry: IpEntryDocument;
  try {
    entry = await IpEntryModel.create(toDocument(draft, actor));
  } catch (err) {
    if (isDuplicateKey(err)) throw new AppError(409, 'ip.duplicate', `${draft.cidr.cidr} already exists`);
    throw err;
  }
  await recordHistory(creationRecord(entry), actor);
  await bumpCacheVersion();
  return entry;
}

// Creates many entries at once (one insert, one history write, one cache invalidation). CIDRs that already exist are
// skipped and counted.
export async function insertIpEntries(
  drafts: IpEntryDraft[],
  actor: Actor
): Promise<{ inserted: IpEntryDocument[]; duplicates: number }> {
  if (drafts.length === 0) return { inserted: [], duplicates: 0 };
  let inserted: IpEntryDocument[];
  let duplicates = 0;
  try {
    inserted = await IpEntryModel.insertMany(
      drafts.map((d) => toDocument(d, actor)),
      { ordered: false }
    );
  } catch (err) {
    const bulk = err as {
      writeErrors?: Array<{ code?: number; err?: { code?: number } }>;
      insertedDocs?: IpEntryDocument[];
    };
    const writeErrors = bulk.writeErrors ?? [];
    if (writeErrors.length === 0 || writeErrors.some((e) => (e.code ?? e.err?.code) !== 11000)) throw err;
    duplicates = writeErrors.length;
    inserted = bulk.insertedDocs ?? [];
  }
  await recordHistoryMany(inserted.map(creationRecord), actor);
  if (inserted.length > 0) await bumpCacheVersion();
  return { inserted, duplicates };
}

// Applies changes to an entry. A history line lists the fields that actually changed (origins are bookkeeping and
// are not part of it); `history: false` is for silent refreshes (connector keeping its decisions up to date).
export async function changeIpEntry(
  entry: IpEntryDocument,
  changes: IpEntryChanges,
  actor: Actor,
  options: { history?: boolean } = {}
): Promise<IpEntryDocument> {
  const updated = await IpEntryModel.findByIdAndUpdate(
    entry._id,
    { $set: changes },
    { returnDocument: 'after', runValidators: true }
  );
  if (!updated) throw new AppError(404, 'ip.not_found', `IP entry not found: ${entry._id}`);

  if (options.history !== false) {
    const { origins: _bookkeeping, ...visible } = changes;
    const diff = diffFields(entry.toObject<Record<string, unknown>>(), visible);
    if (Object.keys(diff).length > 0) {
      await recordHistory({ ipEntryId: String(entry._id), cidr: entry.cidr, action: 'update', changes: diff }, actor);
    }
  }
  await bumpCacheVersion();
  return updated;
}

export async function removeIpEntry(entry: IpEntryDocument, actor: Actor): Promise<void> {
  const deleted = await IpEntryModel.findByIdAndDelete(entry._id);
  if (!deleted) return; // already gone: the goal is reached
  await bumpCacheVersion();
  await recordHistory(
    {
      ipEntryId: String(entry._id),
      cidr: deleted.cidr,
      action: 'delete',
      changes: { list: { before: deleted.list, after: null }, active: { before: deleted.active, after: null } },
    },
    actor
  );
}

// Pushes back the expiry of entries still reported by their source. Not a change of state: no history, and lookups
// are unaffected (the cache needs no invalidation).
export async function extendIpEntriesExpiry(cidrs: string[], expiresAt: Date): Promise<number> {
  if (cidrs.length === 0) return 0;
  const result = await IpEntryModel.updateMany({ cidr: { $in: cidrs } }, { $set: { expiresAt } });
  return result.modifiedCount;
}

// --- API operations ---------------------------------------------------------------------------------------------

export async function createIpEntry(input: CreateIpEntryInput, actor: Actor): Promise<IpEntryDocument> {
  return insertIpEntry(
    {
      cidr: parseIpValue(input.value),
      list: input.list,
      source: input.source,
      categories: input.categories,
      notes: input.notes,
      expiresAt: input.expiresAt ? new Date(input.expiresAt) : null,
    },
    actor
  );
}

export async function getIpEntryById(id: string): Promise<IpEntryDocument> {
  const entry = await IpEntryModel.findById(id);
  if (!entry) throw new AppError(404, 'ip.not_found', `IP entry not found: ${id}`);
  return entry;
}

function actuallyChanges(entry: IpEntryDocument, changes: IpEntryChanges): boolean {
  const sameCategories = (a: readonly string[], b: readonly string[]) =>
    JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
  return (
    (changes.list !== undefined && changes.list !== entry.list) ||
    (changes.active !== undefined && changes.active !== entry.active) ||
    (changes.notes !== undefined && changes.notes !== (entry.notes ?? '')) ||
    (changes.categories !== undefined && !sameCategories(changes.categories, entry.categories ?? [])) ||
    (changes.expiresAt !== undefined && (changes.expiresAt?.getTime() ?? null) !== (entry.expiresAt?.getTime() ?? null))
  );
}

export async function updateIpEntry(id: string, input: UpdateIpEntryInput, actor: Actor): Promise<IpEntryDocument> {
  const entry = await getIpEntryById(id);
  // Only these fields may change through the API (never origins, source or the address itself).
  const changes: IpEntryChanges = {};
  if (input.list !== undefined) changes.list = input.list;
  if (input.categories !== undefined) changes.categories = input.categories;
  if (input.active !== undefined) changes.active = input.active;
  if (input.notes !== undefined) changes.notes = input.notes;
  if (input.expiresAt !== undefined) changes.expiresAt = input.expiresAt ? new Date(input.expiresAt) : null;

  // As with bulk updates: a threat-feed entry changed by hand becomes manual and permanent (unless an expiry is
  // given), otherwise the feed would keep refreshing it, then re-import it unchanged once it expires. Switching it on
  // or off alone does not: the feed never touches `active`, the entry keeps its source and expiry.
  if (entry.source === 'external_feed' && actuallyChanges(entry, { ...changes, active: undefined })) {
    changes.source = 'manual';
    if (input.expiresAt === undefined) changes.expiresAt = null;
  }
  return changeIpEntry(entry, changes, actor);
}

export async function deleteIpEntry(id: string, actor: Actor): Promise<void> {
  await removeIpEntry(await getIpEntryById(id), actor);
}

// =====================================================================================================================
// Read path
// =====================================================================================================================

export type IpFilters = z.output<typeof ipFiltersSchema>;
export type IpListQuery = z.output<typeof ipListQuerySchema>;

// MongoDB filter for the list filters; shared by the paginated list and bulk updates.
export function buildIpQuery(filters: Omit<IpFilters, 'sort'>): Record<string, unknown> {
  const query: Record<string, unknown> = {};
  if (filters.list) query.list = filters.list;
  if (filters.source) query.source = filters.source;
  if (filters.category) query.categories = filters.category;
  if (filters.version) query.version = filters.version;
  if (filters.active !== undefined) query.active = filters.active;

  const search = filters.search?.trim();
  if (search) {
    // A valid IP / CIDR finds every entry whose range overlaps it (an IP finds the entries containing it, a CIDR its
    // super- and sub-ranges). The version is fixed: padded IPv4 and IPv6 bounds are not comparable.
    // Anything else is a prefix search on the CIDR (e.g. "198.51." or "2001:db8").
    try {
      const parsed = parseToCidr(search);
      query.version = parsed.version;
      query.ipStart = { $lte: parsed.ipEnd };
      query.ipEnd = { $gte: parsed.ipStart };
    } catch {
      const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      query.cidr = { $regex: `^${escaped}`, $options: 'i' };
    }
  }
  return query;
}

// _id breaks ties: neither createdAt (bulk imports) nor the range start is unique, pages would overlap otherwise.
// Padded bounds compare numerically within a version, hence the version first.
function sortOrder(sort: IpListQuery['sort']): Record<string, 1 | -1> {
  switch (sort) {
    case 'oldest':
      return { createdAt: 1, _id: 1 };
    case 'ip_asc':
      return { version: 1, ipStart: 1, prefixLength: 1, _id: 1 };
    case 'ip_desc':
      return { version: -1, ipStart: -1, prefixLength: -1, _id: -1 };
    default:
      return { createdAt: -1, _id: -1 };
  }
}

// An entry as the API returns it, with the country of its range (flag in the UI).
export function withGeo(entry: IpEntryDocument) {
  return { ...entry.toJSON(), geo: geoOfCidr(entry) };
}

export async function listIpEntries(filters: IpListQuery) {
  const { page, limit } = filters;
  const query = buildIpQuery(filters);
  const [entries, total] = await Promise.all([
    IpEntryModel.find(query)
      .sort(sortOrder(filters.sort))
      .skip((page - 1) * limit)
      .limit(limit),
    IpEntryModel.countDocuments(query),
  ]);
  return {
    data: entries.map(withGeo),
    pagination: { page, limit, total, totalPages: Math.ceil(total / limit) },
  };
}

// Lookup used by forward-auth and firewalls: the most specific active range wins (longest prefix match).
// The most specific active entry that covers the whole range, if any (the lookup, and the lists a refused address
// is in now).
export function findCoveringEntry(range: Pick<ParsedCidr, 'version' | 'ipStart' | 'ipEnd'>): Promise<IpEntry | null> {
  return IpEntryModel.findOne({
    version: range.version,
    ipStart: { $lte: range.ipStart },
    ipEnd: { $gte: range.ipEnd },
    ...activeEntryFilter(),
  })
    .sort({ prefixLength: -1 })
    .lean<IpEntry>();
}

export async function lookupIp(ip: string): Promise<IpLookupResult> {
  const cached = await getCachedLookup(ip);
  if (cached.result) {
    lookupCache.inc({ result: 'hit' });
    return cached.result;
  }
  lookupCache.inc({ result: 'miss' });

  // An IP or a CIDR (the console checks both): the entry must cover the whole range.
  let range: ParsedCidr;
  try {
    range = parseToCidr(ip);
  } catch (err) {
    throw new AppError(400, 'ip.invalid_value', (err as Error).message);
  }

  // Expired entries are ignored at once (MongoDB's TTL monitor removes them up to a minute later).
  const match = await findCoveringEntry(range);

  const result: IpLookupResult = match ? { ip, matched: true, entry: match } : { ip, matched: false };
  await setCachedLookup(ip, cached.version, result);
  return result;
}
