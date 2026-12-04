import { isIP } from 'node:net';
import { ipToPaddedBigIntString, type ParsedCidr } from '@hipe/shared/utils/ipUtils.ts';
import type { Request } from 'express';
import { getConfig } from '../config/env.ts';

// The real client address of a request.
//
// Forwarding headers can be written by anyone, so they are only believed when the request comes from a trusted
// proxy (HIPE_TRUSTED_PROXIES). X-Forwarded-For lists "client, proxy1, proxy2…": it is read from the right, skipping
// trusted proxies; the first address that is not one of them is the client. A client cannot insert itself into the
// list: everything left of the first untrusted hop is ignored.

// "::ffff:192.0.2.1" (IPv4-mapped IPv6, as Node reports IPv4 clients on dual-stack sockets) -> "192.0.2.1".
export function normaliseIp(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const ip = raw.trim().replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
  return isIP(ip) ? ip : null;
}

export function isTrustedProxy(ip: string, trusted: ParsedCidr[]): boolean {
  if (trusted.length === 0) return false;
  const { value, version } = ipToPaddedBigIntString(ip);
  return trusted.some((r) => r.version === version && r.ipStart <= value && r.ipEnd >= value);
}

export function clientIpFrom(
  remoteAddress: string | undefined,
  header: (name: string) => string | undefined,
  trusted: ParsedCidr[]
): string | null {
  const remote = normaliseIp(remoteAddress);
  if (!remote) return null;
  if (!isTrustedProxy(remote, trusted)) return remote; // direct client: its headers are ignored

  const chain = (header('x-forwarded-for') ?? '')
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);
  for (let i = chain.length - 1; i >= 0; i--) {
    const hop = normaliseIp(chain[i]);
    if (!hop) return null; // malformed header from a trusted proxy: refuse to guess
    if (!isTrustedProxy(hop, trusted)) return hop;
  }
  // Only trusted hops: the leftmost one is the client (e.g. a monitoring probe inside the proxy network).
  return normaliseIp(chain[0]) ?? normaliseIp(header('x-real-ip')) ?? remote;
}

export function extractClientIp(req: Request): string | null {
  return clientIpFrom(req.socket.remoteAddress, (name) => req.header(name), getConfig().trustedProxies);
}
