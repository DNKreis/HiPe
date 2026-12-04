import { IP_CATEGORIES, IP_LISTS, THREAT_FEED_FORMATS } from '@hipe/shared/constants.ts';
import type { ThreatFeedSource } from '@hipe/shared/types/threatFeed.types.ts';
import { type HydratedDocument, model, Schema } from 'mongoose';

// Stored shape (dates as Date); the API returns ThreatFeedSource.
export interface ThreatFeedSourceRecord
  extends Omit<ThreatFeedSource, '_id' | 'lastSyncAt' | 'createdAt' | 'updatedAt'> {
  lastSyncAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export type ThreatFeedSourceDocument = HydratedDocument<ThreatFeedSourceRecord>;

const threatFeedSourceSchema = new Schema<ThreatFeedSourceRecord>(
  {
    name: { type: String, required: true, unique: true },
    url: { type: String, required: true },
    format: { type: String, enum: [...THREAT_FEED_FORMATS], required: true },
    commentPrefix: { type: String, default: '#' },
    category: {
      type: String,
      enum: [...IP_CATEGORIES],
      required: true,
    },
    list: {
      type: String,
      enum: [...IP_LISTS],
      default: 'blacklist',
    },
    active: { type: Boolean, default: true },
    lastSyncAt: { type: Date, default: null },
    lastSyncSummary: { type: Schema.Types.Mixed, default: null },
  },
  { timestamps: true }
);

export const ThreatFeedSourceModel = model<ThreatFeedSourceRecord>('ThreatFeedSource', threatFeedSourceSchema);
