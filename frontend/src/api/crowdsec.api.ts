import type {
  AllowlistActionResult,
  AllowlistAddInput,
  AllowlistCreateInput,
  AllowlistRemoveInput,
  BanInput,
  BanResult,
  CreateCrowdSecInstanceInput,
  CrowdSecAllowlistsPage,
  CrowdSecDecisionsPage,
  CrowdSecInstance,
  CrowdSecSyncSummary,
  CrowdSecTestResult,
  UnblockInput,
  UnblockResult,
  UpdateCrowdSecInstanceInput,
} from '@hipe/shared/types/crowdsec.types.ts';
import apiClient from './client.ts';

export interface CrowdSecStatus {
  vaultAvailable: boolean;
  instanceCount: number;
  activeInstanceCount: number;
}

export interface DecisionsParams {
  instanceIds?: string[];
  search?: string;
  type?: string;
  allOrigins?: boolean;
  page?: number;
  limit?: number;
}

export async function fetchCrowdSecStatus(): Promise<CrowdSecStatus> {
  const res = await apiClient.get('/crowdsec/status');
  return res.data.data;
}

export async function fetchCrowdSecInstances(): Promise<CrowdSecInstance[]> {
  const res = await apiClient.get('/crowdsec/instances');
  return res.data.data;
}

export async function createCrowdSecInstance(input: CreateCrowdSecInstanceInput): Promise<CrowdSecInstance> {
  const res = await apiClient.post('/crowdsec/instances', input);
  return res.data.data;
}

export async function updateCrowdSecInstance(
  id: string,
  input: UpdateCrowdSecInstanceInput
): Promise<CrowdSecInstance> {
  const res = await apiClient.put(`/crowdsec/instances/${id}`, input);
  return res.data.data;
}

export async function deleteCrowdSecInstance(id: string): Promise<void> {
  await apiClient.delete(`/crowdsec/instances/${id}`);
}

export async function testCrowdSecInstance(id: string): Promise<CrowdSecTestResult> {
  const res = await apiClient.post(`/crowdsec/instances/${id}/test`);
  return res.data.data;
}

export async function syncCrowdSecInstance(id: string): Promise<CrowdSecSyncSummary> {
  const res = await apiClient.post(`/crowdsec/instances/${id}/sync`);
  return res.data.data;
}

export async function fetchCrowdSecDecisions(params: DecisionsParams): Promise<CrowdSecDecisionsPage> {
  const res = await apiClient.get('/crowdsec/decisions', {
    params: {
      instanceIds: params.instanceIds?.length ? params.instanceIds.join(',') : undefined,
      search: params.search || undefined,
      type: params.type || undefined,
      origins: params.allOrigins ? '*' : undefined,
      page: params.page,
      limit: params.limit,
    },
  });
  return res.data.data;
}

export async function unblockCrowdSecTarget(input: UnblockInput): Promise<UnblockResult> {
  const res = await apiClient.post('/crowdsec/actions/unblock', input);
  return res.data.data;
}

export async function banCrowdSecTarget(input: BanInput): Promise<BanResult> {
  const res = await apiClient.post('/crowdsec/actions/ban', input);
  return res.data.data;
}

export async function fetchCrowdSecAllowlists(instanceIds?: string[]): Promise<CrowdSecAllowlistsPage> {
  const res = await apiClient.get('/crowdsec/allowlists', {
    params: { instanceIds: instanceIds?.length ? instanceIds.join(',') : undefined },
  });
  return res.data.data;
}

export async function addCrowdSecAllowlistEntry(input: AllowlistAddInput): Promise<AllowlistActionResult> {
  const res = await apiClient.post('/crowdsec/allowlists/add', input);
  return res.data.data;
}

export async function removeCrowdSecAllowlistEntry(input: AllowlistRemoveInput): Promise<AllowlistActionResult> {
  const res = await apiClient.post('/crowdsec/allowlists/remove', input);
  return res.data.data;
}

export async function createCrowdSecAllowlist(input: AllowlistCreateInput): Promise<{ name: string }> {
  const res = await apiClient.post('/crowdsec/allowlists/create', input);
  return res.data.data;
}
