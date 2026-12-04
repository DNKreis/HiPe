import type { BulkCategoryMode, IpSort } from '../constants.ts';
import type { IpCategory, IpList } from './ip.types.ts';

// Standard envelope of every API response
export interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
}

// Pagination of the lists
export interface PaginatedResponse<T> {
  success: boolean;
  data: T[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

// Filters of GET /api/v1/ips
export interface IpQueryFilters {
  list?: string;
  source?: string;
  category?: string;
  version?: string;
  active?: string;
  search?: string;
  sort?: IpSort; // sort by creation date, default: newest
  page?: string;
  limit?: string;
}

// --- Bulk update (PATCH /api/v1/ips/bulk) ---
export type { BulkCategoryMode };

export interface BulkUpdateChanges {
  list?: IpList;
  categories?: { mode: BulkCategoryMode; values: IpCategory[] };
  active?: boolean;
}

// Target: either an explicit list of ids, or the list filters (every result).
export interface BulkUpdateInput {
  ids?: string[];
  filters?: Omit<IpQueryFilters, 'page' | 'limit'>;
  changes: BulkUpdateChanges;
}

export interface BulkUpdateResult {
  matched: number;
  modified: number;
  unchanged: number;
  promotedToManual: number; // feed entries turned into "manual" by a list change
  errors: { cidr: string; error: string }[];
}
