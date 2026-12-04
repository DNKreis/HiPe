import type { CredentialScope } from '@hipe/shared/constants.ts';
import type { CreatedCredential, Credential } from '@hipe/shared/schemas/admin.schemas.ts';
import apiClient from './client.ts';

export type { CreatedCredential, Credential };

export async function fetchCredentials(): Promise<Credential[]> {
  const res = await apiClient.get('/credentials');
  return res.data.data;
}

// The token is returned by this call only.
export async function createCredential(input: {
  name: string;
  scopes: CredentialScope[];
  expiresAt: string | null;
}): Promise<CreatedCredential> {
  const res = await apiClient.post('/credentials', input);
  return res.data.data;
}

export async function revokeCredential(id: string): Promise<Credential> {
  const res = await apiClient.delete(`/credentials/${id}`);
  return res.data.data;
}

// Deletes every revoked credential; returns how many.
export async function purgeRevokedCredentials(): Promise<number> {
  const res = await apiClient.delete('/credentials/revoked');
  return res.data.data.deleted;
}
