import type { SettingState } from '@hipe/shared/settings.ts';
import apiClient from './client.ts';

export type { SettingState };

export async function fetchSettings(): Promise<SettingState[]> {
  const res = await apiClient.get('/settings');
  return res.data.data;
}

// null resets a setting to its default.
export async function saveSettings(values: Record<string, unknown>): Promise<SettingState[]> {
  const res = await apiClient.put('/settings', { values });
  return res.data.data;
}
