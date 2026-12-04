import type { ActorKind, HistoryAction } from '../constants.ts';

export type { HistoryAction };

// For each changed field, the old and the new value are kept
export type HistoryChanges = Record<string, { before: unknown; after: unknown }>;

export interface HistoryEntry {
  _id?: string;
  ipEntryId: string; // reference to the IP entry concerned
  cidr: string; // denormalised: avoids a lookup when the IP entry was deleted since
  action: HistoryAction;
  changes?: HistoryChanges;
  performedBy: string;
  actorKind?: ActorKind | null; // null on lines written before actor kinds existed
  createdAt?: string;
}
