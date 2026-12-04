import type {
  GeoipFileName,
  GeoipLookup,
  GeoipPreview,
  GeoipRun,
  GeoipSourceName,
  GeoipSources,
  GeoipStatus,
} from '@hipe/shared/schemas/geoip.schemas.ts';
import apiClient from './client.ts';

export type { GeoipLookup, GeoipPreview, GeoipSourceName, GeoipSources, GeoipStatus };

export async function fetchGeoipStatus(): Promise<GeoipStatus> {
  const res = await apiClient.get('/geoip/status');
  return res.data.data;
}

export async function fetchGeoipSources(): Promise<GeoipSources> {
  const res = await apiClient.get('/geoip/sources');
  return res.data.data;
}

export async function updateGeoipSource(
  name: GeoipSourceName,
  input: { enabled?: boolean; token?: string; weight?: number }
): Promise<GeoipSources> {
  const res = await apiClient.put(`/geoip/sources/${name}`, input);
  return res.data.data;
}

export async function testGeoipSource(name: GeoipSourceName): Promise<{ ok: boolean; error: string | null }> {
  const res = await apiClient.post(`/geoip/sources/${name}/test`);
  return res.data.data;
}

export async function removeGeoipSource(name: GeoipSourceName): Promise<void> {
  await apiClient.delete(`/geoip/sources/${name}`);
}

export async function refreshGeoipFile(file: GeoipFileName): Promise<GeoipRun> {
  const res = await apiClient.post(`/geoip/files/${file}/refresh`);
  return res.data.data;
}

export async function lookupGeoip(ip: string): Promise<GeoipLookup> {
  const res = await apiClient.get(`/geoip/lookup/${encodeURIComponent(ip.trim())}`);
  return res.data.data;
}

export async function previewGeoip(expression: string, family: 'all' | '4' | '6'): Promise<GeoipPreview> {
  const res = await apiClient.get(`/geoip/preview/${encodeURIComponent(expression.trim())}`, { params: { family } });
  return res.data.data;
}
