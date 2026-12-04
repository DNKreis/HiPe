import type { HistoryAction, HistoryChanges } from '@hipe/shared/types/history.types.ts';
import type { Actor } from '../auth/actor.ts';
import { HistoryEntryModel } from '../models/history.model.ts';

export interface HistoryRecord {
  ipEntryId: string;
  cidr: string;
  action: HistoryAction;
  changes?: HistoryChanges;
}

function toDocument(record: HistoryRecord, actor: Actor) {
  return { ...record, performedBy: actor.name, actorKind: actor.kind };
}

export async function recordHistory(record: HistoryRecord, actor: Actor): Promise<void> {
  await HistoryEntryModel.create(toDocument(record, actor));
}

// One write for many lines (bulk updates).
export async function recordHistoryMany(records: HistoryRecord[], actor: Actor): Promise<void> {
  if (records.length === 0) return;
  await HistoryEntryModel.insertMany(
    records.map((r) => toDocument(r, actor)),
    { ordered: false }
  );
}

// Keeps only the fields of an update that actually change, with their before / after values.
export function diffFields(before: Record<string, unknown>, updateInput: Record<string, unknown>): HistoryChanges {
  const changes: HistoryChanges = {};
  for (const key of Object.keys(updateInput)) {
    const beforeValue = before[key];
    const afterValue = updateInput[key];
    if (JSON.stringify(beforeValue) !== JSON.stringify(afterValue)) {
      changes[key] = { before: beforeValue, after: afterValue };
    }
  }
  return changes;
}

export async function listHistoryForEntry(ipEntryId: string, page = 1, limit = 50) {
  const skip = (page - 1) * limit;
  const [data, total] = await Promise.all([
    HistoryEntryModel.find({ ipEntryId }).sort({ createdAt: -1 }).skip(skip).limit(limit),
    HistoryEntryModel.countDocuments({ ipEntryId }),
  ]);
  return { data, pagination: { page, limit, total, totalPages: Math.ceil(total / limit) } };
}
