import apiClient from './client.ts';

export interface AuditEvent {
  _id: string;
  action: string;
  targetType: string;
  targetId: string;
  targetName: string;
  actor: string;
  actorKind: string | null;
  fields: string[];
  createdAt: string;
}

export interface JobReport {
  _id: string;
  job: string;
  trigger: 'schedule' | 'manual';
  actor: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  ok: boolean;
  error: string | null;
  summary: Record<string, unknown>;
  lines?: string[];
}

export interface Page<T> {
  data: T[];
  pagination: { page: number; limit: number; total: number; totalPages: number };
}

export async function fetchAudit(params: { action?: string; actor?: string; page: number }): Promise<Page<AuditEvent>> {
  const res = await apiClient.get('/audit', { params: { ...params, limit: 50 } });
  return res.data;
}

export async function fetchJobReports(params: { job?: string; page: number }): Promise<Page<JobReport>> {
  const res = await apiClient.get('/job-reports', { params: { ...params, limit: 25 } });
  return res.data;
}

export async function fetchJobReport(id: string): Promise<JobReport> {
  const res = await apiClient.get(`/job-reports/${id}`);
  return res.data.data;
}

export async function downloadSettingsExport(): Promise<Blob> {
  const res = await apiClient.get('/settings/export', { responseType: 'blob' });
  return res.data;
}

export async function importSettings(file: unknown): Promise<{ applied: string[]; skipped: string[] }> {
  const res = await apiClient.post('/settings/import', file);
  return res.data.data;
}
