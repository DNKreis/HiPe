import type { Overview } from '@hipe/shared/schemas/overview.schemas.ts';
import type { IpLookupResult } from '@hipe/shared/types/ip.types.ts';
import apiClient from './client.ts';

export type { Overview };

export async function fetchOverview(): Promise<Overview> {
  const res = await apiClient.get('/overview');
  return res.data.data;
}

export async function lookupIp(ip: string): Promise<IpLookupResult> {
  const res = await apiClient.get(`/ips/lookup/${encodeURIComponent(ip)}`);
  return res.data.data;
}

// Manual runs of the scheduled jobs (same locks as the schedule).
export async function runJob(job: string): Promise<void> {
  const paths: Record<string, string> = {
    supernet: '/maintenance/supernet',
    'threat-feeds': '/maintenance/threat-feeds/sync',
    retention: '/maintenance/retention',
    geoip: '/maintenance/geoip/sync',
  };
  await apiClient.post(paths[job]);
}
