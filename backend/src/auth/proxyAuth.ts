import { usernameSchema } from '@hipe/shared/schemas/auth.schemas.ts';
import type { Request } from 'express';
import { getConfig } from '../config/env.ts';
import { AppError } from '../errors.ts';
import { isTrustedProxy, normaliseIp } from '../middleware/clientIp.ts';
import { roleFromGroups } from './roleMapping.ts';

// Sign-in delegated to a reverse proxy that authenticates people itself and passes their identity in headers
// (HIPE_AUTH_PROXY_*). The headers are believed only when the connection comes straight from a trusted proxy;
// from anywhere else they are ignored.

export interface ProxyIdentity {
  username: string;
  displayName: string;
  role: ReturnType<typeof roleFromGroups>;
}

// The identity the proxy asserts, or null (proxy sign-in off, untrusted sender, no header).
export function proxyIdentity(req: Request): ProxyIdentity | null {
  const { auth, trustedProxies } = getConfig();
  if (!auth.proxy) return null;
  const raw = req.header(auth.proxy.userHeader)?.trim();
  if (!raw) return null;
  const remote = normaliseIp(req.socket.remoteAddress);
  if (!remote || !isTrustedProxy(remote, trustedProxies)) return null;

  const username = usernameSchema.safeParse(raw);
  if (!username.success) {
    throw new AppError(403, 'auth.invalid_proxy_user', 'The username passed by the proxy is not a valid account name');
  }
  const groups = auth.proxy.groupsHeader ? (req.header(auth.proxy.groupsHeader) ?? '').split(',') : [];
  const displayName = auth.proxy.nameHeader ? (req.header(auth.proxy.nameHeader) ?? '').trim().slice(0, 100) : '';
  return { username: username.data, displayName, role: roleFromGroups(groups.filter((g) => g.trim())) };
}
