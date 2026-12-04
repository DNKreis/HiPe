import { PERMISSIONS, type Permission, ROLE_PERMISSIONS, scopePermissions } from '@hipe/shared/constants.ts';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { credentialActor, type Principal, ROOT_ACTOR, userActor } from '../auth/actor.ts';
import { proxyIdentity } from '../auth/proxyAuth.ts';
import { readSession } from '../auth/session.ts';
import { getConfig } from '../config/env.ts';
import { AppError, sendAppError } from '../errors.ts';
import type { UserDocument } from '../models/user.model.ts';
import { findUsableCredential } from '../services/credential.service.ts';
import { findSessionUser, syncExternalUser } from '../services/user.service.ts';
import { secretEquals } from '../utils/secureCompare.ts';

// Authentication runs only on the routes that need it (see authorize): public routes such as forward-auth receive
// the headers of the protected application's clients, which must never be interpreted as HiPe credentials.
//
// Two kinds of callers:
//   - programs present a token (API credential, or the root key);
//   - people signed in through the browser present a session cookie (auth/session.ts), or come through a trusted
//     reverse proxy that authenticated them (auth/proxyAuth.ts).

const ROOT_PERMISSIONS: ReadonlySet<Permission> = new Set(PERMISSIONS);
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// The token a client presents, in any of the accepted forms:
//   Authorization: Bearer <token>
//   Authorization: Basic base64(<anything>:<token>)   for clients that only know basic auth (some firewalls)
//   x-api-key: <token>
export function presentedToken(req: Request): string | null {
  const authorization = req.header('authorization');
  if (authorization) {
    const [scheme, value = ''] = authorization.trim().split(/\s+/, 2);
    if (/^bearer$/i.test(scheme)) return value || null;
    if (/^basic$/i.test(scheme)) {
      const decoded = Buffer.from(value, 'base64').toString('utf8');
      const separator = decoded.indexOf(':');
      return separator >= 0 ? decoded.slice(separator + 1) || null : null;
    }
  }
  return req.header('x-api-key') || null;
}

async function tokenPrincipal(token: string): Promise<Principal> {
  const rootKey = getConfig().rootApiKey;
  if (rootKey && secretEquals(token, rootKey)) return { actor: ROOT_ACTOR, permissions: ROOT_PERMISSIONS };

  const credential = await findUsableCredential(token);
  if (!credential) throw new AppError(401, 'auth.invalid_credential', 'Unknown, revoked or expired credential');
  return { actor: credentialActor(credential.name), permissions: scopePermissions(credential.scopes) };
}

async function sessionPrincipal(req: Request): Promise<Principal | null> {
  const session = await readSession(req);
  if (!session) return null;
  const user = await findSessionUser(session.userId, session.authTime);
  if (!user) return null;
  return personPrincipal(user, { session });
}

function personPrincipal(user: UserDocument, extra: Pick<Principal, 'session'> = {}): Principal {
  return {
    actor: userActor(user.username),
    permissions: new Set(ROLE_PERMISSIONS[user.role]),
    user,
    browser: true,
    ...extra,
  };
}

async function proxyPrincipal(req: Request): Promise<Principal | null> {
  const identity = proxyIdentity(req);
  if (!identity) return null;
  return personPrincipal(await syncExternalUser(identity, 'proxy'));
}

// Who is calling: null when nothing identifies the caller. A presented token that is not valid is an error, never
// a fallback to another method or to anonymous access.
export async function authenticate(req: Request): Promise<Principal | null> {
  const token = presentedToken(req);
  if (token !== null) return tokenPrincipal(token);
  return (await proxyPrincipal(req)) ?? sessionPrincipal(req);
}

// A browser sends the session cookie with requests other sites trigger. SameSite=Lax already withholds it from
// cross-site POSTs; changes are also refused unless the browser says the request comes from HiPe's own pages.
// Programs send neither header and do not use cookies.
export function isCrossSiteRequest(req: Request): boolean {
  const fetchSite = req.header('sec-fetch-site');
  if (fetchSite) return fetchSite !== 'same-origin' && fetchSite !== 'none';
  const origin = req.header('origin');
  if (!origin) return false;
  try {
    return new URL(origin).host !== req.header('host');
  } catch {
    return true;
  }
}

// Firewalls that use basic auth send their credentials only once challenged for them. Browsers answer the same
// challenge with a login dialog, so only the firewall and GeoIP lists (which no browser page calls) ask for basic auth.
const BASIC_AUTH_PERMISSIONS: ReadonlySet<Permission | null> = new Set(['feed:read', 'geoip:read']);

function unauthenticated(res: Response, permission: Permission | null, error: AppError) {
  res.setHeader(
    'WWW-Authenticate',
    BASIC_AUTH_PERMISSIONS.has(permission) ? 'Basic realm="hipe"' : 'Bearer realm="hipe"'
  );
  sendAppError(res, error);
}

// Route guard: the caller must be authenticated and, unless permission is null, hold the permission.
export function authorize(permission: Permission | null): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction) => {
    let principal: Principal | null;
    try {
      principal = req.principal ?? (await authenticate(req));
    } catch (err) {
      if (err instanceof AppError && err.status === 401) return unauthenticated(res, permission, err);
      if (err instanceof AppError) return sendAppError(res, err);
      return next(err);
    }
    if (!principal) {
      return unauthenticated(res, permission, new AppError(401, 'auth.required', 'Authentication required'));
    }
    if (principal.browser && !SAFE_METHODS.has(req.method) && isCrossSiteRequest(req)) {
      return sendAppError(res, new AppError(403, 'auth.cross_site', 'Cross-site request refused'));
    }
    req.principal = principal;
    if (permission !== null && !principal.permissions.has(permission)) {
      return sendAppError(
        res,
        new AppError(403, 'auth.forbidden', `This operation requires the "${permission}" permission`, { permission })
      );
    }
    next();
  };
}
