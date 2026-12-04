import type { ThreatFeedFormat } from '../constants.ts';
import type { IpCategory, IpList } from './ip.types.ts';

export type { ThreatFeedFormat };

export interface ThreatFeedSyncSummary {
  fetched: number;
  created: number;
  refreshed: number;
  skippedExisting: number;
  skippedInvalid: number;
  skippedRfc1918: number;
  skippedCovered?: number; // skipped because already covered by an active entry (missing from older summaries)
  error?: string;
}

export interface ThreatFeedSource {
  _id?: string;
  name: string; // stable identifier, unique, used in notes/logs and to match the catalog
  url: string;
  format: ThreatFeedFormat;
  commentPrefix?: string; // only for the "plain" format, default '#'
  category: IpCategory;
  list: IpList;
  active: boolean;
  lastSyncAt?: string | null;
  lastSyncSummary?: ThreatFeedSyncSummary | null;
  createdAt?: string;
  updatedAt?: string;
}

export interface CreateThreatFeedSourceInput {
  name: string;
  url: string;
  format: ThreatFeedFormat;
  commentPrefix?: string;
  category: IpCategory;
  list?: IpList;
  active?: boolean;
}

export interface UpdateThreatFeedSourceInput {
  url?: string;
  format?: ThreatFeedFormat;
  commentPrefix?: string;
  category?: IpCategory;
  list?: IpList;
  active?: boolean;
}
