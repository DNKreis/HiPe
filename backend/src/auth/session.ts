import crypto from 'node:crypto';
import type { TLSSocket } from 'node:tls';
import type { UserSource } from '@hipe/shared/constants.ts';
import type { Request, Response } from 'express';
import { getConfig } from '../config/env.ts';
import { logger } from '../config/logger.ts';
import redis from '../config/redis.ts';
import { isTrustedProxy, normaliseIp } from '../middleware/clientIp.ts';

// Browser sessions, kept in Redis (shared by every replica). The cookie holds a random id; Redis stores the session
// under the SHA-256 of that id, so a copy of the Redis data does not hand out usable cookies.
//
//   idle timeout       12 h without a request
//   absolute lifetime  7 days after sign-in, whatever the activity
//
// The cookie is HttpOnly and SameSite=Lax; over HTTPS it is also Secure and uses the __Host- prefix (no Domain,
// Path=/), so that no other site or subdomain can set or read it.

const IDLE_MS = 12 * 3_600_000;
const MAX_AGE_MS = 7 * 24 * 3_600_000;
const TOUCH_EVERY_MS = 5 * 60_000; // lastSeen precision: do not rewrite Redis on every request

const SECURE_COOKIE = '__Host-hipe_session';
const PLAIN_COOKIE = 'hipe_session';

export interface StoredSession {
  userId: string;
  method: UserSource;
  authTime: number; // ms since epoch
  lastSeen: number;
  ip: string | null;
  userAgent: string;
}

export interface Session extends StoredSession {
  id: string;
}

const keyOf = (id: string) => `hipe:session:${crypto.createHash('sha256').update(id).digest('hex')}`;

// HTTPS as seen by the browser: HIPE_PUBLIC_URL when set, else the connection itself or X-Forwarded-Proto from a
// trusted proxy.
export function isSecureRequest(req: Request): boolean {
  const { publicUrl, trustedProxies } = getConfig();
  if (publicUrl) return publicUrl.startsWith('https:');
  if ((req.socket as TLSSocket).encrypted) return true;
  const remote = normaliseIp(req.socket.remoteAddress);
  if (!remote || !isTrustedProxy(remote, trustedProxies)) return false;
  return req.header('x-forwarded-proto')?.split(',')[0].trim().toLowerCase() === 'https';
}

function readCookie(req: Request, name: string): string | null {
  for (const part of (req.header('cookie') ?? '').split(';')) {
    const separator = part.indexOf('=');
    if (separator > 0 && part.slice(0, separator).trim() === name) return part.slice(separator + 1).trim() || null;
  }
  return null;
}

export function sessionCookieValue(req: Request): string | null {
  return readCookie(req, SECURE_COOKIE) ?? readCookie(req, PLAIN_COOKIE);
}

function setCookie(req: Request, res: Response, value: string, maxAgeSeconds: number) {
  const secure = isSecureRequest(req);
  const name = secure ? SECURE_COOKIE : PLAIN_COOKIE;
  const attributes = [`Path=/`, `Max-Age=${maxAgeSeconds}`, 'HttpOnly', 'SameSite=Lax', ...(secure ? ['Secure'] : [])];
  res.append('Set-Cookie', `${name}=${value}; ${attributes.join('; ')}`);
}

function ttlSeconds(session: StoredSession, now: number): number {
  const remaining = Math.min(IDLE_MS, session.authTime + MAX_AGE_MS - now);
  return Math.max(1, Math.ceil(remaining / 1000));
}

export async function createSession(
  req: Request,
  res: Response,
  input: { userId: string; method: UserSource; ip: string | null }
): Promise<Session> {
  const id = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  const session: StoredSession = {
    userId: input.userId,
    method: input.method,
    authTime: now,
    lastSeen: now,
    ip: input.ip,
    userAgent: (req.header('user-agent') ?? '').slice(0, 200),
  };
  await redis.set(keyOf(id), JSON.stringify(session), 'EX', ttlSeconds(session, now));
  setCookie(req, res, id, Math.floor(MAX_AGE_MS / 1000));
  return { id, ...session };
}

// The session of the request's cookie, or null (no cookie, unknown, expired). Extends the idle timeout.
export async function readSession(req: Request): Promise<Session | null> {
  const id = sessionCookieValue(req);
  if (!id) return null;
  const raw = await redis.get(keyOf(id));
  if (!raw) return null;
  const session = JSON.parse(raw) as StoredSession;
  const now = Date.now();
  if (now - session.authTime >= MAX_AGE_MS) return null;
  if (now - session.lastSeen > TOUCH_EVERY_MS) {
    session.lastSeen = now;
    redis
      .set(keyOf(id), JSON.stringify(session), 'EX', ttlSeconds(session, now))
      .catch((err) => logger.error({ event: 'session_touch_failed', err: err.message }, 'Cannot extend a session'));
  }
  return { id, ...session };
}

export async function destroySession(id: string): Promise<void> {
  await redis.del(keyOf(id));
}

export function clearSessionCookie(req: Request, res: Response): void {
  setCookie(req, res, '', 0);
}
