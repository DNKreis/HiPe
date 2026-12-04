import type { bulkDeleteBodySchema, bulkUpdateBodySchema } from '@hipe/shared/schemas/ip.schemas.ts';
import type { BulkUpdateResult } from '@hipe/shared/types/api.types.ts';
import type { HistoryChanges } from '@hipe/shared/types/history.types.ts';
import type { IpCategory } from '@hipe/shared/types/ip.types.ts';
import type { z } from 'zod';
import type { Actor } from '../auth/actor.ts';
import { AppError } from '../errors.ts';
import { IpEntryModel } from '../models/ip.model.ts';
import { bumpCacheVersion } from './cache.service.ts';
import { type HistoryRecord, recordHistoryMany } from './history.service.ts';
import { buildIpQuery } from './ip.service.ts';
import { getSetting } from './settings.service.ts';

function applyCategories(
  current: IpCategory[],
  mode: 'add' | 'remove' | 'replace',
  values: IpCategory[]
): IpCategory[] {
  if (mode === 'replace') return Array.from(new Set(values));
  if (mode === 'add') return Array.from(new Set([...current, ...values]));
  return current.filter((c) => !values.includes(c));
}

// Bulk update: a single read query, one bulkWrite, one insertMany of history
// and a single cache invalidation (instead of a full round trip per entry).
export type BulkUpdateInput = z.output<typeof bulkUpdateBodySchema>;

// The entries a bulk operation targets (ids, or every entry matching the filters), within the size limit.
async function bulkSelection(target: { ids?: string[]; filters?: BulkUpdateInput['filters'] }) {
  const query = target.ids ? { _id: { $in: target.ids } } : buildIpQuery(target.filters ?? {});
  const max = getSetting('performance.bulkMaxEntries');
  const entries = await IpEntryModel.find(query)
    .limit(max + 1)
    .lean();
  if (entries.length > max) {
    throw new AppError(
      400,
      'ip.bulk_selection_too_large',
      `Selection too large (more than ${max} entries): narrow the search or the filters`
    );
  }
  return entries;
}

export async function bulkUpdateIpEntries(input: BulkUpdateInput, actor: Actor): Promise<BulkUpdateResult> {
  const { changes } = input;
  if (!changes.list && !changes.categories && changes.active === undefined) {
    throw new AppError(400, 'ip.bulk_nothing_to_change', 'No change requested');
  }
  const entries = await bulkSelection(input);

  const result: BulkUpdateResult = {
    matched: entries.length,
    modified: 0,
    unchanged: 0,
    promotedToManual: 0,
    errors: [],
  };

  const operations: Parameters<typeof IpEntryModel.bulkWrite>[0] = [];
  const history: HistoryRecord[] = [];

  for (const entry of entries) {
    const set: Record<string, unknown> = {};
    const diff: HistoryChanges = {};
    const id = String(entry._id);

    if (changes.list && changes.list !== entry.list) {
      set.list = changes.list;
      diff.list = { before: entry.list, after: changes.list };
    }

    if (changes.active !== undefined && changes.active !== entry.active) {
      set.active = changes.active;
      diff.active = { before: entry.active, after: changes.active };
    }

    if (changes.categories) {
      const before = entry.categories ?? [];
      const after = applyCategories(before, changes.categories.mode, changes.categories.values);
      if (JSON.stringify([...before].sort()) !== JSON.stringify([...after].sort())) {
        set.categories = after;
        diff.categories = { before, after };
      }
    }

    // Any manual change of an entry coming from a feed turns it into "manual" without expiry:
    // otherwise the sync would keep refreshing it and the Mongo TTL would delete it (then the feed would
    // import it again with its original category, undoing the correction). Switching it on or off alone does not:
    // the feed never touches `active`, the entry keeps its source and expiry.
    if (Object.keys(set).some((field) => field !== 'active') && entry.source === 'external_feed') {
      set.source = 'manual';
      diff.source = { before: entry.source, after: 'manual' };
      if (entry.expiresAt) {
        set.expiresAt = null;
        diff.expiresAt = { before: entry.expiresAt, after: null };
      }
      result.promotedToManual += 1;
    }

    if (Object.keys(set).length === 0) {
      result.unchanged += 1;
      continue;
    }

    operations.push({ updateOne: { filter: { _id: entry._id }, update: { $set: set } } });
    history.push({ ipEntryId: id, cidr: entry.cidr, action: 'update', changes: diff });
  }

  if (operations.length === 0) return result;

  // ordered:false: an isolated failure does not prevent the other writes.
  try {
    await IpEntryModel.bulkWrite(operations, { ordered: false });
    result.modified = operations.length;
  } catch (err) {
    const bulk = err as {
      writeErrors?: Array<{ index?: number; errmsg?: string; err?: { index?: number; errmsg?: string } }>;
    };
    const failed = new Set<number>();
    for (const e of bulk.writeErrors ?? []) {
      const index = e.index ?? e.err?.index;
      if (index === undefined) throw err; // cannot tell which write failed
      failed.add(index);
      result.errors.push({
        cidr: history[index]?.cidr ?? '?',
        error: e.errmsg ?? e.err?.errmsg ?? String(e),
      });
    }
    if (failed.size === 0) throw err; // global error (connection…): do not pretend anything was changed
    result.modified = operations.length - failed.size;
    for (const index of Array.from(failed).sort((a, b) => b - a)) history.splice(index, 1);
  }

  await recordHistoryMany(history, actor);
  await bumpCacheVersion();
  return result;
}

export type BulkDeleteInput = z.output<typeof bulkDeleteBodySchema>;

// Deletes many entries at once: one history line per entry actually deleted, one cache invalidation.
export async function bulkDeleteIpEntries(input: BulkDeleteInput, actor: Actor): Promise<{ deleted: number }> {
  const entries = await bulkSelection(input);
  if (entries.length === 0) return { deleted: 0 };
  const { deletedCount } = await IpEntryModel.deleteMany({ _id: { $in: entries.map((e) => e._id) } });
  await recordHistoryMany(
    entries.map((entry) => ({
      ipEntryId: String(entry._id),
      cidr: entry.cidr,
      action: 'delete' as const,
      changes: { list: { before: entry.list, after: null }, active: { before: entry.active, after: null } },
    })),
    actor
  );
  await bumpCacheVersion();
  return { deleted: deletedCount };
}
