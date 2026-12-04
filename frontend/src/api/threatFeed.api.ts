import type { AppliedThreatFeedCatalog, ThreatFeedCatalog } from '@hipe/shared/schemas/admin.schemas.ts';
import type {
  CreateThreatFeedSourceInput,
  ThreatFeedSource,
  UpdateThreatFeedSourceInput,
} from '@hipe/shared/types/threatFeed.types.ts';
import apiClient from './client.ts';

export interface ThreatFeedSyncResult {
  totalCreated: number;
  sources: Array<{
    name: string;
    fetched: number;
    created: number;
    refreshed: number;
    skippedExisting: number;
    skippedInvalid: number;
    skippedRfc1918: number;
    skippedCovered?: number;
    error?: string;
  }>;
}

export async function fetchThreatFeedSources(): Promise<ThreatFeedSource[]> {
  const res = await apiClient.get('/threat-feeds');
  return res.data.data;
}

export async function createThreatFeedSource(input: CreateThreatFeedSourceInput): Promise<ThreatFeedSource> {
  const res = await apiClient.post('/threat-feeds', input);
  return res.data.data;
}

export async function updateThreatFeedSource(
  id: string,
  input: UpdateThreatFeedSourceInput
): Promise<ThreatFeedSource> {
  const res = await apiClient.put(`/threat-feeds/${id}`, input);
  return res.data.data;
}

export async function setThreatFeedSourcesActive(
  ids: string[],
  active: boolean
): Promise<{ matched: number; modified: number }> {
  const res = await apiClient.patch('/threat-feeds/bulk', { ids, active });
  return res.data.data;
}

export async function deleteThreatFeedSource(id: string): Promise<void> {
  await apiClient.delete(`/threat-feeds/${id}`);
}

export async function triggerThreatFeedSync(): Promise<ThreatFeedSyncResult> {
  const res = await apiClient.post('/maintenance/threat-feeds/sync');
  return res.data.data;
}

export async function triggerThreatFeedSourceSync(id: string): Promise<ThreatFeedSyncResult['sources'][number]> {
  const res = await apiClient.post(`/maintenance/threat-feeds/sync/${id}`);
  return res.data.data;
}

export async function fetchThreatFeedCatalog(refresh = false): Promise<ThreatFeedCatalog> {
  const res = await apiClient.get('/threat-feeds/catalog', { params: refresh ? { refresh: 'true' } : undefined });
  return res.data.data;
}

export async function applyThreatFeedCatalog(names: string[]): Promise<AppliedThreatFeedCatalog> {
  const res = await apiClient.post('/threat-feeds/catalog/apply', { names });
  return res.data.data;
}
