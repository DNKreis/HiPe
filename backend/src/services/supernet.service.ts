import { IP_LISTS, IP_VERSIONS } from '@hipe/shared/constants.ts';
import type { IpList, IpVersion } from '@hipe/shared/types/ip.types.ts';
import { type AggregatableBlock, aggregateBlocks, type MergeResult } from '@hipe/shared/utils/cidrAggregation.ts';
import { bigIntToIpString } from '@hipe/shared/utils/ipUtils.ts';
import { isFullyInRfc1918 } from '@hipe/shared/utils/rfc1918.ts';
import { jobActor } from '../auth/actor.ts';
import { supernetEntriesRemoved, supernetLastRun, supernetMerges, supernetRuns } from '../config/metrics.ts';
import { type IpEntryDocument, IpEntryModel } from '../models/ip.model.ts';
import {
  changeIpEntry,
  createIpEntry,
  deleteIpEntry,
  insertIpEntry,
  parseIpValue,
  updateIpEntry,
} from './ip.service.ts';
import { createRunLog } from './runLog.ts';

const SUPERNET_ACTOR = jobActor('supernet-job');

const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err));

export interface SupernetMergeSummary {
  list: IpList;
  version: IpVersion;
  resultCidr: string;
  mergedCidrs: string[];
}

export interface SupernetMergeError {
  list: IpList;
  version: IpVersion;
  resultCidr: string;
  mergedCidrs: string[];
  error: string;
}

export interface SupernetRunResult {
  mergesApplied: number;
  entriesRemoved: number;
  summaries: SupernetMergeSummary[];
  skipped: number;
  errors: SupernetMergeError[];
  log: string[]; // detailed lines, saved in the job report
}

// Blocks that may be merged together, and what the merged parent becomes:
//  - the "local" group: manual and script entries of the list, merged into a "script" parent;
//  - one group per threat feed (`addedBy` = "threat-feed:<name>"): merged into a parent that stays an `external_feed`
//    entry of that feed, so that its synchronisation keeps refreshing it. Two feeds are never merged together: the
//    parent would belong to neither, expire, and leave the range uncovered until the next sync.
interface MergeGroup {
  feedAddedBy: string | null;
  candidates: IpEntryDocument[];
}

const FEED_ADDED_BY_PREFIX = 'threat-feed:';

interface PlannedMerge {
  feedAddedBy: string | null;
  merge: MergeResult;
  byId: Map<string, IpEntryDocument>;
}

// Job entry point: goes through each group (list x IP version) independently,
// computes the possible merges and applies them. Reuses the ip.service write path
// to get the history and the Redis cache invalidation for free.
// Self-contained: an error on a group or a merge is logged, then the next one runs.
export async function runSupernetJob(): Promise<SupernetRunResult> {
  const summaries: SupernetMergeSummary[] = [];
  const errors: SupernetMergeError[] = [];
  let entriesRemoved = 0;
  let skipped = 0;
  const runLog = createRunLog();
  runLog.write('Supernet job started');

  for (const list of IP_LISTS) {
    for (const version of IP_VERSIONS) {
      try {
        const entries = await IpEntryModel.find({ list, version, active: true });
        // Entries whose lifetime is driven from outside are not merged as manual ones:
        //  - connector entries (CrowdSec origins): removed when their decisions end; a wider parent would keep
        //    blocking addresses that are no longer reported;
        //  - threat feed entries are merged within their own feed only (see MergeGroup); those whose feed is
        //    unknown (`addedBy` not "threat-feed:<name>") are left alone.
        // RFC 1918 ranges are never touched.
        const groups = new Map<string, MergeGroup>();
        let fromConnector = 0;
        let fromFeed = 0;
        let privateRanges = 0;
        for (const e of entries) {
          if ((e.origins?.length ?? 0) > 0) {
            fromConnector += 1;
            continue;
          }
          if (version === 4 && isFullyInRfc1918(BigInt(e.ipStart), BigInt(e.ipEnd))) {
            privateRanges += 1;
            continue;
          }
          let key = 'local';
          let feedAddedBy: string | null = null;
          if (e.source === 'external_feed') {
            if (!e.addedBy?.startsWith(FEED_ADDED_BY_PREFIX)) {
              fromFeed += 1;
              continue;
            }
            feedAddedBy = e.addedBy;
            key = e.addedBy;
          }
          const group = groups.get(key) ?? { feedAddedBy, candidates: [] };
          group.candidates.push(e);
          groups.set(key, group);
        }
        const eligible = entries.length - fromConnector - fromFeed - privateRanges;

        const addressBits = version === 4 ? 32 : 128;
        const planned: PlannedMerge[] = [];
        for (const group of groups.values()) {
          const blocks: AggregatableBlock[] = group.candidates.map((e) => ({
            id: String(e._id),
            ipStart: BigInt(e.ipStart),
            ipEnd: BigInt(e.ipEnd),
            prefixLength: e.prefixLength,
            expiresAt: e.expiresAt ? new Date(e.expiresAt).toISOString() : null,
            categories: e.categories ?? [],
          }));
          const byId = new Map<string, IpEntryDocument>(group.candidates.map((e) => [String(e._id), e]));
          for (const merge of aggregateBlocks(blocks, addressBits)) {
            planned.push({ feedAddedBy: group.feedAddedBy, merge, byId });
          }
        }

        // Say what was left out and why: without it, a list made of CrowdSec entries looks like a no-op.
        const excluded = [
          fromFeed > 0 ? `${fromFeed} from threat feeds` : '',
          fromConnector > 0 ? `${fromConnector} from CrowdSec` : '',
          privateRanges > 0 ? `${privateRanges} private (RFC 1918)` : '',
        ].filter(Boolean);
        runLog.write(
          `[${list} IPv${version}] ${entries.length} active entries, ${eligible} eligible` +
            (excluded.length ? ` (left out: ${excluded.join(', ')})` : '') +
            `, ${planned.length} merges possible`
        );

        for (const { feedAddedBy, merge, byId } of planned) {
          const mergedEntries = merge.sourceIds.map((id) => byId.get(id)).filter((e) => e !== undefined);
          const mergedCidrs = mergedEntries.map((e) => e.cidr);
          const resultCidr = `${bigIntToIpString(merge.ipStart, version)}/${merge.prefixLength}`;

          try {
            const outcome = await applyMerge(list, resultCidr, merge, mergedEntries, feedAddedBy);
            if (outcome.status === 'skipped') {
              skipped += 1;
              runLog.write(`SKIPPED ${resultCidr} <- ${mergedCidrs.join(', ')}: ${outcome.reason}`);
              continue;
            }
            entriesRemoved += outcome.removed;
            summaries.push({ list, version, resultCidr, mergedCidrs });
            runLog.write(
              `OK ${resultCidr} <- ${mergedCidrs.join(', ')} (${outcome.removed}/${mergedCidrs.length} removed)`
            );
          } catch (err) {
            const error = errorText(err);
            errors.push({ list, version, resultCidr, mergedCidrs, error });
            runLog.write(`ERROR ${resultCidr} <- ${mergedCidrs.join(', ')}: ${error}`);
          }
        }
      } catch (err) {
        const error = errorText(err);
        errors.push({ list, version, resultCidr: '', mergedCidrs: [], error });
        runLog.write(`ERROR group ${list} IPv${version}: ${error}`);
      }
    }
  }

  runLog.write(
    `Done: ${summaries.length} merges, ${entriesRemoved} entries absorbed, ${skipped} skipped, ${errors.length} errors`
  );
  // Run metrics: cover the scheduled job and the manual trigger.
  supernetRuns.inc({ outcome: errors.length > 0 ? 'errors' : 'ok' });
  supernetMerges.inc(summaries.length);
  supernetEntriesRemoved.inc(entriesRemoved);
  supernetLastRun.set(Date.now() / 1000);
  return {
    mergesApplied: summaries.length,
    entriesRemoved,
    summaries,
    skipped,
    errors,
    log: runLog.lines(),
  };
}

type MergeOutcome = { status: 'applied'; removed: number } | { status: 'skipped'; reason: string };

// `feedAddedBy` is set for a merge of threat feed entries: the parent then stays an entry of that feed.
async function applyMerge(
  list: IpList,
  resultCidr: string,
  merge: MergeResult,
  mergedEntries: IpEntryDocument[],
  feedAddedBy: string | null
): Promise<MergeOutcome> {
  const notes = `Automatic merge of ${merge.sourceIds.length} entries (${mergedEntries.map((e) => e.cidr).join(', ')})`;

  // The unique index on `cidr` is global (all lists together): the parent block
  // may already exist (e.g. a /21 next to its two /22, or present in another
  // list / inactive). Never try to create it again.
  const existing = await IpEntryModel.findOne({ cidr: resultCidr });
  if (existing) {
    if (existing.list !== list || !existing.active) {
      return {
        status: 'skipped',
        reason: `already exists (list "${existing.list}", active=${existing.active})`,
      };
    }
    // Same list and active: the parent already covers the children, it is enriched
    // (union of the categories, most permissive expiry) then the children are absorbed.
    const categories = Array.from(new Set([...existing.categories, ...merge.categories]));
    const expiresAt =
      existing.expiresAt == null || merge.expiresAt === null
        ? null
        : new Date(Math.max(new Date(existing.expiresAt).getTime(), new Date(merge.expiresAt).getTime())).toISOString();
    if (feedAddedBy === null) {
      await updateIpEntry(String(existing._id), { categories, expiresAt }, SUPERNET_ACTOR);
    } else if (existing.source === 'external_feed') {
      // Not through updateIpEntry: a change "by hand" would turn the feed entry into a permanent manual one.
      await changeIpEntry(existing, { categories, expiresAt: expiresAt ? new Date(expiresAt) : null }, SUPERNET_ACTOR);
    }
    // A manual or script parent already covers the feed entries: nothing to enrich, they are simply absorbed.
  } else if (feedAddedBy !== null) {
    // Still an entry of that feed: its synchronisation keeps refreshing it (threatFeedSync.service).
    await insertIpEntry(
      {
        cidr: parseIpValue(resultCidr),
        list,
        source: 'external_feed',
        categories: merge.categories,
        notes,
        expiresAt: merge.expiresAt ? new Date(merge.expiresAt) : null,
        addedBy: feedAddedBy,
      },
      SUPERNET_ACTOR
    );
  } else {
    // The merged block is always created BEFORE the original blocks are deleted:
    // longest-prefix match guarantees there is never a moment without coverage.
    await createIpEntry(
      { value: resultCidr, list, source: 'script', categories: merge.categories, notes, expiresAt: merge.expiresAt },
      SUPERNET_ACTOR
    );
  }

  // The parent is in place: failing to delete a child is no coverage risk,
  // it is simply retried on the next run. Every child is tried, then the error is raised.
  let removed = 0;
  const failures: string[] = [];
  for (const id of merge.sourceIds) {
    try {
      await deleteIpEntry(id, SUPERNET_ACTOR);
      removed += 1;
    } catch (err) {
      failures.push(`${id}: ${errorText(err)}`);
    }
  }
  if (failures.length > 0) {
    throw new Error(`parent in place but children only partly removed (${failures.join('; ')})`);
  }
  return { status: 'applied', removed };
}
