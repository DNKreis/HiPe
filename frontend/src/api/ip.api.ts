import type { historyEntrySchema } from '@hipe/shared/schemas/ip.schemas.ts';
import type {
  BulkUpdateInput,
  BulkUpdateResult,
  IpQueryFilters,
  PaginatedResponse,
} from '@hipe/shared/types/api.types.ts';
import type { CreateIpEntryInput, IpEntry, UpdateIpEntryInput } from '@hipe/shared/types/ip.types.ts';
import type { z } from 'zod';
import apiClient from './client.ts';

export async function fetchIps(filters: Partial<IpQueryFilters>): Promise<PaginatedResponse<IpEntry>> {
  const params = new URLSearchParams();
  Object.entries(filters).forEach(([key, value]) => {
    if (value !== undefined && value !== '') params.set(key, String(value));
  });
  const res = await apiClient.get(`/ips?${params.toString()}`);
  return res.data;
}

export async function createIp(input: CreateIpEntryInput): Promise<IpEntry> {
  const res = await apiClient.post('/ips', input);
  return res.data.data;
}

export async function updateIp(id: string, input: UpdateIpEntryInput): Promise<IpEntry> {
  const res = await apiClient.put(`/ips/${id}`, input);
  return res.data.data;
}

export async function deleteIp(id: string): Promise<void> {
  await apiClient.delete(`/ips/${id}`);
}

export async function bulkUpdateIps(input: BulkUpdateInput): Promise<BulkUpdateResult> {
  const res = await apiClient.patch('/ips/bulk', input);
  return res.data.data;
}

export async function bulkDeleteIps(target: Pick<BulkUpdateInput, 'ids' | 'filters'>): Promise<{ deleted: number }> {
  const res = await apiClient.post('/ips/bulk-delete', target);
  return res.data.data;
}

export type HistoryEntry = z.infer<typeof historyEntrySchema>;

export async function fetchHistory(ipEntryId: string): Promise<HistoryEntry[]> {
  const res = await apiClient.get(`/history/${ipEntryId}?limit=100`);
  return res.data.data;
}
