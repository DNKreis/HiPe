import type { CrowdSecSyncSummary, ScenarioCategoryMapping } from '@hipe/shared/types/crowdsec.types.ts';
import type { IpCategory } from '@hipe/shared/types/ip.types.ts';
import { type ParsedCidr, parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { isFullyInRfc1918 } from '@hipe/shared/utils/rfc1918.ts';
import { type Actor, connectorActor } from '../../auth/actor.ts';
import { type IpEntryDocument, IpEntryModel, type IpOriginRecord } from '../../models/ip.model.ts';
import { changeIpEntry, insertIpEntry, removeIpEntry } from '../ip.service.ts';
import { activeEntryFilter, loadRangeIndex } from '../rangeIndex.ts';
import { parseGoDurationMs } from './goDuration.ts';
import type { LapiDecision, LapiDecisionStream } from './lapiClient.ts';

// Applies the decisions of a CrowdSec instance (LAPI stream) to HiPe.
//
//  (B) decisions -> HiPe blacklist entries, with one origin per decision (instance + uuid);
//  (A, level 1) a decision on an IP whitelisted in HiPe is never imported and is deleted on the CrowdSec side
//      (the LAPI does not expose writing to allowlists: see docs/crowdsec-lapi-poc.md).
//
// Safety rules: an entry without origin (manual) is never modified nor deleted; an entry whose list is no
// longer "blacklist" is no longer considered managed.

export interface SyncConfig {
  instanceId: string;
  instanceName: string;
  importDecisions: boolean;
  syncWhitelist: boolean;
  minDecisionSeconds: number;
  maxEntriesPerCycle: number;
  importOrigins: string[];
  categoryMapping: ScenarioCategoryMapping[];
}

export interface SyncDeps {
  // Missing when the instance has no machine account: the whitelist clean-up is then impossible.
  deleteDecision?: (decisionId: number) => Promise<void>;
  now?: () => number;
}

// Safeguard: a decision on a very wide range is not imported automatically.
export const MIN_RANGE_PREFIX_V4 = 16;
export const MIN_RANGE_PREFIX_V6 = 32;
// Maximum number of concurrent decisions kept on one entry.
const MAX_ORIGINS_PER_ENTRY = 20;

export function categoryForScenario(scenario: string, mapping: ScenarioCategoryMapping[]): IpCategory {
  const explicit = mapping.find((m) => m.scenario === scenario);
  if (explicit) return explicit.category;
  const s = scenario.toLowerCase();
  if (/(^|[-_/])(bf|brute|bruteforce)([-_/]|$)/.test(s) || s.includes('brute')) return 'brute_force';
  if (/(scan|probe|probing|crawl|enum)/.test(s)) return 'scanner';
  if (s.includes('spam')) return 'spam';
  return 'other';
}

function emptySummary(mode: 'full' | 'delta'): CrowdSecSyncSummary {
  return {
    mode,
    received: 0,
    created: 0,
    refreshed: 0,
    removed: 0,
    skippedFiltered: 0,
    skippedManual: 0,
    skippedCovered: 0,
    skippedCapped: 0,
    whitelistedDeleted: 0,
    whitelistedPending: 0,
    durationMs: 0,
  };
}

interface Candidate {
  decision: LapiDecision;
  uuid: string;
  parsed: ParsedCidr;
  expiresAt: Date;
}

// Eligibility filter of a decision, independent of the database. Returns null when it must be ignored.
function toCandidate(d: LapiDecision, cfg: SyncConfig, nowMs: number): Candidate | null {
  if (!d.uuid || typeof d.value !== 'string') return null;
  if (String(d.type).toLowerCase() !== 'ban') return null;
  const scope = String(d.scope).toLowerCase();
  if (scope !== 'ip' && scope !== 'range') return null;
  // Bans set by HiPe itself are never imported back (loop guard).
  if (d.origin === 'hipe') return null;
  if (!cfg.importOrigins.includes(d.origin)) return null;

  const durationMs = parseGoDurationMs(String(d.duration));
  if (durationMs === null || durationMs <= 0) return null;
  if (durationMs < cfg.minDecisionSeconds * 1000) return null;

  let parsed: ParsedCidr;
  try {
    parsed = parseToCidr(d.value);
  } catch {
    return null;
  }
  const minPrefix = parsed.version === 4 ? MIN_RANGE_PREFIX_V4 : MIN_RANGE_PREFIX_V6;
  if (parsed.prefixLength < minPrefix) return null;
  // Private addresses: never blocked automatically (same rule as supernetting and external feeds).
  if (parsed.version === 4 && isFullyInRfc1918(BigInt(parsed.ipStart), BigInt(parsed.ipEnd))) return null;

  return { decision: d, uuid: d.uuid, parsed, expiresAt: new Date(nowMs + durationMs) };
}

export async function isCoveredByActiveWhitelist(p: ParsedCidr, nowMs: number): Promise<boolean> {
  const hit = await IpEntryModel.exists({
    list: 'whitelist',
    version: p.version,
    ipStart: { $lte: p.ipStart },
    ipEnd: { $gte: p.ipEnd },
    ...activeEntryFilter(new Date(nowMs)),
  });
  return hit !== null;
}

async function isCoveredByActiveEntry(p: ParsedCidr, nowMs: number): Promise<boolean> {
  const hit = await IpEntryModel.exists({
    version: p.version,
    ipStart: { $lte: p.ipStart },
    ipEnd: { $gte: p.ipEnd },
    ...activeEntryFilter(new Date(nowMs)),
  });
  return hit !== null;
}

function maxExpiry(origins: { expiresAt: Date }[]): Date | null {
  if (origins.length === 0) return null;
  return new Date(Math.max(...origins.map((o) => new Date(o.expiresAt).getTime())));
}

// An entry is managed by the connector while it carries origins and is still the blacklist script entry the connector
// created. An entry moved to another list (taken over by an administrator) is no longer managed.
function isManaged(entry: IpEntryDocument): boolean {
  return (entry.origins?.length ?? 0) > 0 && entry.list === 'blacklist' && entry.source === 'script';
}

// Removes the origins of THIS instance matching the predicate; removes the entry when nothing keeps it alive.
// Returns the number of origins removed.
async function removeOrigins(
  entry: IpEntryDocument,
  cfg: SyncConfig,
  actor: Actor,
  shouldRemove: (o: IpOriginRecord) => boolean
): Promise<number> {
  const origins = entry.origins ?? [];
  const kept = origins.filter((o) => !(o.instanceId === cfg.instanceId && shouldRemove(o)));
  const removed = origins.length - kept.length;
  if (removed === 0) return 0;

  if (!isManaged(entry)) {
    // Taken over by an administrator: left as it is, the connector only stops managing it.
    await changeIpEntry(entry, { origins: [] }, actor, { history: false });
  } else if (kept.length === 0) {
    await removeIpEntry(entry, actor);
  } else {
    await changeIpEntry(entry, { origins: kept, expiresAt: maxExpiry(kept) }, actor);
  }
  return removed;
}

export async function applyDecisionStream(
  cfg: SyncConfig,
  stream: LapiDecisionStream,
  mode: 'full' | 'delta',
  deps: SyncDeps = {}
): Promise<CrowdSecSyncSummary> {
  const started = Date.now();
  const nowMs = (deps.now ?? Date.now)();
  const summary = emptySummary(mode);
  const actor = connectorActor(`crowdsec:${cfg.instanceName}`);

  // 1) Decisions deleted or expired on the CrowdSec side (delta stream).
  const deletedUuids = new Set(stream.deleted.map((d) => d.uuid).filter((u): u is string => Boolean(u)));
  if (deletedUuids.size > 0) {
    const entries = await IpEntryModel.find({
      'origins.instanceId': cfg.instanceId,
      'origins.decisionUuid': { $in: [...deletedUuids] },
    });
    for (const entry of entries) {
      summary.removed += await removeOrigins(entry, cfg, actor, (o) => deletedUuids.has(o.decisionUuid));
    }
  }

  // 2) Active decisions. Lookups are batched: the whitelist is indexed once per cycle and existing entries are read
  //    in one query, instead of several queries per decision.
  const candidates: Candidate[] = [];
  for (const decision of stream.new) {
    summary.received += 1;
    const candidate = toCandidate(decision, cfg, nowMs);
    if (candidate) candidates.push(candidate);
    else summary.skippedFiltered += 1;
  }
  const whitelist = await loadRangeIndex({ list: 'whitelist', ...activeEntryFilter(new Date(nowMs)) });
  const existingByCidr = new Map(
    (await IpEntryModel.find({ cidr: { $in: candidates.map((c) => c.parsed.cidr) } })).map((e) => [e.cidr, e])
  );

  const keep = new Set<string>(); // uuids of the eligible decisions (for the full reconciliation)
  let createdThisCycle = 0;

  for (const { decision, uuid, parsed, expiresAt } of candidates) {
    // (A, level 1) An address whitelisted in HiPe is never imported; the decision is deleted on the CrowdSec side.
    if (whitelist.covers(parsed)) {
      if (cfg.syncWhitelist && deps.deleteDecision) {
        try {
          await deps.deleteDecision(decision.id);
          summary.whitelistedDeleted += 1;
        } catch {
          summary.whitelistedPending += 1;
        }
      } else if (cfg.syncWhitelist) {
        summary.whitelistedPending += 1;
      } else {
        summary.skippedCovered += 1;
      }
      continue;
    }

    keep.add(uuid);
    if (!cfg.importDecisions) {
      summary.skippedFiltered += 1;
      continue;
    }

    const origin: IpOriginRecord = {
      kind: 'crowdsec',
      instanceId: cfg.instanceId,
      decisionUuid: uuid,
      scenario: decision.scenario,
      expiresAt,
    };

    const existing = existingByCidr.get(parsed.cidr);
    if (existing) {
      if (!isManaged(existing)) {
        summary.skippedManual += 1;
        continue;
      }
      const origins = [...(existing.origins ?? [])];
      const index = origins.findIndex((o) => o.instanceId === cfg.instanceId && o.decisionUuid === uuid);
      if (index >= 0) origins[index] = origin;
      else origins.push(origin);
      const bounded = origins.slice(-MAX_ORIGINS_PER_ENTRY);
      // Keeping a decision up to date is bookkeeping, not a change of state: no history line.
      const updated = await changeIpEntry(existing, { origins: bounded, expiresAt: maxExpiry(bounded) }, actor, {
        history: false,
      });
      existingByCidr.set(parsed.cidr, updated);
      summary.refreshed += 1;
      continue;
    }

    if (await isCoveredByActiveEntry(parsed, nowMs)) {
      summary.skippedCovered += 1;
      continue;
    }
    if (createdThisCycle >= cfg.maxEntriesPerCycle) {
      summary.skippedCapped += 1;
      continue;
    }

    try {
      const entry = await insertIpEntry(
        {
          cidr: parsed,
          list: 'blacklist',
          source: 'script',
          categories: [categoryForScenario(decision.scenario, cfg.categoryMapping)],
          notes: `CrowdSec decision "${decision.scenario}" (instance "${cfg.instanceName}")`,
          expiresAt,
          origins: [origin],
        },
        actor
      );
      existingByCidr.set(parsed.cidr, entry);
      createdThisCycle += 1;
      summary.created += 1;
    } catch (err) {
      // Race: the entry was created between our read and the insert; the next cycle handles it.
      if ((err as { code?: string }).code !== 'ip.duplicate') throw err;
      summary.skippedManual += 1;
    }
  }

  // 3) Full reconciliation: an origin of this instance missing from the current state has no reason to exist any more
  //    (decision expired or deleted while the worker was stopped, or import restricted since).
  if (mode === 'full') {
    const entries = await IpEntryModel.find({ 'origins.instanceId': cfg.instanceId });
    for (const entry of entries) {
      summary.removed += await removeOrigins(entry, cfg, actor, (o) => !keep.has(o.decisionUuid));
    }
  }

  summary.durationMs = Date.now() - started;
  return summary;
}
