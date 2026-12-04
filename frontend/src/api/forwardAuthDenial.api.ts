import type {
  DENIAL_PERIODS,
  DENIAL_SORTS,
  DenialReason,
  ForwardAuthDenial,
  ForwardAuthDenialDetail,
} from '@hipe/shared/schemas/forwardAuthDenial.schemas.ts';
import apiClient from './client.ts';
import type { Page } from './journal.api.ts';

export type { DenialReason, ForwardAuthDenial, ForwardAuthDenialDetail };

export interface DenialFilters {
  search?: string;
  reason?: DenialReason;
  period: (typeof DENIAL_PERIODS)[number];
  sort: (typeof DENIAL_SORTS)[number];
  page: number;
}

export async function fetchDenials(filters: DenialFilters): Promise<Page<ForwardAuthDenial>> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters))
    if (value !== undefined && value !== '') params.set(key, String(value));
  const res = await apiClient.get(`/forward-auth-denials?${params.toString()}`);
  return res.data;
}

export async function fetchDenial(id: string): Promise<ForwardAuthDenialDetail> {
  const res = await apiClient.get(`/forward-auth-denials/${id}`);
  return res.data.data;
}

export async function deleteDenial(id: string): Promise<void> {
  await apiClient.delete(`/forward-auth-denials/${id}`);
}

export async function clearDenials(): Promise<{ deleted: number }> {
  const res = await apiClient.delete('/forward-auth-denials');
  return res.data.data;
}
