import type { Role } from '@hipe/shared/constants.ts';
import type { AuthStatus, SessionInfo, User } from '@hipe/shared/schemas/auth.schemas.ts';
import apiClient from './client.ts';

export type { AuthStatus, SessionInfo, User };

export async function fetchAuthStatus(): Promise<AuthStatus> {
  const res = await apiClient.get('/auth/status');
  return res.data.data;
}

export async function fetchSession(): Promise<SessionInfo> {
  const res = await apiClient.get('/auth/me');
  return res.data.data;
}

export async function login(input: { username: string; password: string }): Promise<SessionInfo> {
  const res = await apiClient.post('/auth/login', input);
  return res.data.data;
}

export async function setup(input: {
  setupCode: string;
  username: string;
  password: string;
  addThreatFeeds: boolean;
}): Promise<SessionInfo> {
  const res = await apiClient.post('/auth/setup', input);
  return res.data.data;
}

export async function logout(): Promise<void> {
  await apiClient.post('/auth/logout');
}

export async function changePassword(input: { currentPassword: string; newPassword: string }): Promise<void> {
  await apiClient.put('/auth/password', input);
}

// The provider redirects back to the current page.
export function oidcLoginUrl(): string {
  const returnTo = `${window.location.pathname}${window.location.search}`;
  return `${apiClient.defaults.baseURL}/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`;
}

// --- Accounts (admin) ----------------------------------------------------------------------------------------------

export async function fetchUsers(): Promise<User[]> {
  const res = await apiClient.get('/users');
  return res.data.data;
}

export async function createUser(input: {
  username: string;
  displayName: string;
  role: Role;
  password: string;
}): Promise<User> {
  const res = await apiClient.post('/users', input);
  return res.data.data;
}

export async function updateUser(
  id: string,
  changes: { displayName?: string; role?: Role; disabled?: boolean; password?: string }
): Promise<User> {
  const res = await apiClient.patch(`/users/${id}`, changes);
  return res.data.data;
}

export async function deleteUser(id: string): Promise<void> {
  await apiClient.delete(`/users/${id}`);
}
