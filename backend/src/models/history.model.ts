import type { ActorKind, HistoryAction } from '@hipe/shared/constants.ts';
import { ACTOR_KINDS, HISTORY_ACTIONS } from '@hipe/shared/constants.ts';
import type { HistoryChanges } from '@hipe/shared/types/history.types.ts';
import { model, Schema } from 'mongoose';

// Stored shape (dates as Date); the API returns HistoryEntry.
export interface HistoryEntryRecord {
  ipEntryId: string;
  cidr: string;
  action: HistoryAction;
  changes: HistoryChanges;
  performedBy: string;
  actorKind: ActorKind | null;
  createdAt: Date;
}

const historySchema = new Schema<HistoryEntryRecord>(
  {
    ipEntryId: { type: String, required: true },
    cidr: { type: String, required: true },
    action: { type: String, enum: [...HISTORY_ACTIONS], required: true },
    changes: { type: Schema.Types.Mixed, default: {} },
    performedBy: { type: String, default: 'system' },
    actorKind: { type: String, enum: [...ACTOR_KINDS], default: null },
  },
  { timestamps: { createdAt: true, updatedAt: false } } // no updatedAt: a history line never changes
);

// Main index: the history of one IP, newest first
historySchema.index({ ipEntryId: 1, createdAt: -1 });

export const HistoryEntryModel = model<HistoryEntryRecord>('HistoryEntry', historySchema);
