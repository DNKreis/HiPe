import type { MetricsStatus } from '@hipe/shared/types/metrics.types.ts';
import apiClient from './client.ts';

export async function fetchMetricsStatus(): Promise<MetricsStatus> {
  const res = await apiClient.get('/metrics/status');
  return res.data.data;
}

export async function saveMetricsConfig(input: { enabled?: boolean; port?: number }): Promise<MetricsStatus> {
  const res = await apiClient.put('/metrics/config', input);
  return res.data.data;
}
