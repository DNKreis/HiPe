import { usernameSchema } from '@hipe/shared/schemas/auth.schemas.ts';
import type { Request, Response } from 'express';
import * as client from 'openid-client';
import { getConfig } from '../config/env.ts';
import { logger } from '../config/logger.ts';
import redis from '../config/redis.ts';
import { AppError } from '../errors.ts';
import { roleFromGroups } from './roleMapping.ts';
import { isSecureRequest } from './session.ts';

// Sign-in with an OpenID Connect provider: authorization code flow with PKCE, state and nonce.
//
//   1. /auth/oidc/login     stores the flow (verifier, nonce, return path) in Redis under a random state, binds the
//                           state to the browser with a short cookie, and redirects to the provider;
//   2. /auth/oidc/callback  checks that the state comes back to the same browser, exchanges the code (the library
//                           checks the ID token signature, issuer, audience and nonce), then maps the claims to an
//                           account (username claim, role from the groups claim).

const FLOW_TTL_SECONDS = 600;
const FLOW_COOKIE = 'hipe_oidc_state';

interface PendingFlow {
  verifier: string;
  nonce: string;
  returnTo: string;
}

export interface OidcIdentity {
  username: string;
  displayName: string;
  role: ReturnType<typeof roleFromGroups>;
}

function settings() {
  const oidc = getConfig().auth.oidc;
  if (!oidc) throw new AppError(404, 'auth.oidc_disabled', 'OpenID Connect sign-in is not configured');
  return oidc;
}

// Discovery is cached; a failure is not, so that a provider that was down is tried again on the next sign-in.
let discovered: { issuer: string; configuration: Promise<client.Configuration> } | null = null;

function configuration(): Promise<client.Configuration> {
  const oidc = settings();
  if (discovered?.issuer !== oidc.issuer) {
    const insecure = oidc.issuer.startsWith('http:');
    if (insecure) {
      logger.warn({ event: 'oidc_insecure_issuer' }, 'The OpenID Connect provider is reached over plain HTTP');
    }
    const pending = client
      .discovery(
        new URL(oidc.issuer),
        oidc.clientId,
        oidc.clientSecret ?? undefined,
        oidc.clientSecret ? undefined : client.None(),
        insecure ? { execute: [client.allowInsecureRequests] } : undefined
      )
      .catch((err) => {
        discovered = null;
        logger.error({ event: 'oidc_discovery_failed', err: err.message }, 'Cannot reach the OpenID Connect provider');
        throw new AppError(502, 'auth.oidc_unavailable', 'The identity provider cannot be reached');
      });
    discovered = { issuer: oidc.issuer, configuration: pending };
  }
  return discovered.configuration;
}

// Only a path of this site: never an absolute URL or "//host" (open redirect).
export function safeReturnPath(value: unknown): string {
  return typeof value === 'string' && /^\/(?![/\\])/.test(value) ? value : '/';
}

function flowCookie(req: Request, value: string, maxAge: number): string {
  const secure = isSecureRequest(req) ? '; Secure' : '';
  return `${FLOW_COOKIE}=${value}; Path=/api/v1/auth/oidc; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure}`;
}

export async function startOidcLogin(req: Request, res: Response, returnTo: string): Promise<string> {
  const oidc = settings();
  const config = await configuration();
  const flow: PendingFlow = {
    verifier: client.randomPKCECodeVerifier(),
    nonce: client.randomNonce(),
    returnTo: safeReturnPath(returnTo),
  };
  const state = client.randomState();
  await redis.set(`hipe:oidc:${state}`, JSON.stringify(flow), 'EX', FLOW_TTL_SECONDS);
  res.append('Set-Cookie', flowCookie(req, state, FLOW_TTL_SECONDS));
  return client
    .buildAuthorizationUrl(config, {
      redirect_uri: oidc.redirectUri,
      scope: oidc.scopes,
      code_challenge: await client.calculatePKCECodeChallenge(flow.verifier),
      code_challenge_method: 'S256',
      state,
      nonce: flow.nonce,
    })
    .toString();
}

function readFlowCookie(req: Request): string | null {
  for (const part of (req.header('cookie') ?? '').split(';')) {
    const [name, ...value] = part.trim().split('=');
    if (name === FLOW_COOKIE) return value.join('=') || null;
  }
  return null;
}

function groupsOf(value: unknown): string[] {
  const list = Array.isArray(value) ? value : typeof value === 'string' ? value.split(',') : [];
  // Keycloak sends group paths ("/hipe-admins"): the leading slash is dropped.
  return list.filter((g): g is string => typeof g === 'string').map((g) => g.trim().replace(/^\//, ''));
}

export async function finishOidcLogin(req: Request, res: Response): Promise<OidcIdentity & { returnTo: string }> {
  const oidc = settings();
  res.append('Set-Cookie', flowCookie(req, '', 0));

  const state = typeof req.query.state === 'string' ? req.query.state : '';
  if (!state || readFlowCookie(req) !== state) {
    throw new AppError(400, 'auth.oidc_state_mismatch', 'The sign-in did not start in this browser: try again');
  }
  const stored = await redis.getdel(`hipe:oidc:${state}`);
  if (!stored) throw new AppError(400, 'auth.oidc_expired', 'The sign-in took too long: try again');
  const flow = JSON.parse(stored) as PendingFlow;

  if (typeof req.query.error === 'string') {
    throw new AppError(403, 'auth.oidc_refused', `The identity provider refused the sign-in (${req.query.error})`);
  }

  const config = await configuration();
  const callbackUrl = new URL(oidc.redirectUri);
  callbackUrl.search = new URL(req.originalUrl, 'http://placeholder').search;
  let claims: Record<string, unknown>;
  try {
    const tokens = await client.authorizationCodeGrant(config, callbackUrl, {
      pkceCodeVerifier: flow.verifier,
      expectedState: state,
      expectedNonce: flow.nonce,
      idTokenExpected: true,
    });
    claims = { ...(tokens.claims() ?? {}) };
    // Some providers only put the groups (or the username) in the userinfo response.
    if (!(oidc.groupsClaim in claims) || !(oidc.usernameClaim in claims)) {
      const info = await client.fetchUserInfo(config, tokens.access_token, String(claims.sub));
      claims = { ...info, ...claims };
    }
  } catch (err) {
    logger.warn({ event: 'oidc_exchange_failed', err: (err as Error).message }, 'OpenID Connect sign-in failed');
    throw new AppError(403, 'auth.oidc_failed', 'The identity provider answer could not be verified');
  }

  const username = usernameSchema.safeParse(claims[oidc.usernameClaim]);
  if (!username.success) {
    throw new AppError(403, 'auth.oidc_no_username', `The "${oidc.usernameClaim}" claim is missing or invalid`);
  }
  const displayName = typeof claims.name === 'string' ? claims.name.slice(0, 100) : '';
  return {
    username: username.data,
    displayName,
    role: roleFromGroups(groupsOf(claims[oidc.groupsClaim])),
    returnTo: flow.returnTo,
  };
}

// Tests only: forget the discovered provider.
export function _resetOidcForTests(): void {
  discovered = null;
}
