import { ROLE_PERMISSIONS } from '@hipe/shared/constants.ts';
import {
  authStatusSchema,
  changePasswordBodySchema,
  loginBodySchema,
  type SessionInfo,
  sessionInfoSchema,
  setupBodySchema,
} from '@hipe/shared/schemas/auth.schemas.ts';
import { dataEnvelope } from '@hipe/shared/schemas/common.ts';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { type Principal, userActor } from '../auth/actor.ts';
import { clearLoginFailures, loginRetryAfter, recordLoginFailure } from '../auth/loginThrottle.ts';
import { finishOidcLogin, startOidcLogin } from '../auth/oidc.ts';
import { clearSessionCookie, createSession, destroySession, readSession } from '../auth/session.ts';
import { getConfig } from '../config/env.ts';
import { logger } from '../config/logger.ts';
import { AppError } from '../errors.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { extractClientIp } from '../middleware/clientIp.ts';
import type { UserDocument } from '../models/user.model.ts';
import {
  changeOwnPassword,
  completeSetup,
  ensureSetupCode,
  hasAnyUser,
  recordLogin,
  syncExternalUser,
  toUser,
  verifyLocalLogin,
} from '../services/user.service.ts';

// Sign-in of people, through the browser. Programs use API credentials instead.
const api = new ApiRouter('/auth', { access: 'public', tags: ['Authentication'] });

function sessionInfo(principal: Pick<Principal, 'actor' | 'permissions' | 'user'>): SessionInfo {
  return {
    user: principal.user ? toUser(principal.user.toObject()) : null,
    actor: principal.actor.name,
    permissions: [...principal.permissions],
  };
}

function personInfo(user: UserDocument): SessionInfo {
  return sessionInfo({ actor: userActor(user.username), permissions: new Set(ROLE_PERMISSIONS[user.role]), user });
}

// A new session for the account; any session the browser already had is closed (no session fixation).
async function openSession(req: Request, res: Response, user: UserDocument) {
  const previous = await readSession(req);
  if (previous) await destroySession(previous.id);
  await createSession(req, res, { userId: String(user._id), method: user.source, ip: extractClientIp(req) });
  await recordLogin(user);
}

async function throttled(username: string, ip: string | null, res: Response): Promise<boolean> {
  const wait = await loginRetryAfter(username, ip);
  if (wait > 0) res.setHeader('Retry-After', String(wait));
  return wait > 0;
}

const tooManyAttempts = () => new AppError(429, 'auth.too_many_attempts', 'Too many failed attempts, retry later');

api.add({
  method: 'get',
  path: '/status',
  summary: 'Sign-in methods, and whether the first administrator must be created',
  responses: { 200: { description: 'Status', schema: dataEnvelope(authStatusSchema) } },
  handler: async (_input, _req, res) => {
    const setupRequired = !(await hasAnyUser());
    if (setupRequired) await ensureSetupCode({ logExisting: false }); // recreates a code lost with Redis
    const { proxy, oidc } = getConfig().auth;
    res.json({
      success: true,
      data: {
        setupRequired,
        methods: { local: true, oidc: oidc !== null, proxy: proxy !== null },
        oidcLabel: oidc?.label ?? null,
      },
    });
  },
});

api.add({
  method: 'post',
  path: '/setup',
  summary: 'Create the first administrator (first run only) and sign in',
  description: 'Needs the one-time setup code written to the server logs. Refused once an account exists.',
  body: setupBodySchema,
  responses: {
    201: { description: 'Administrator created, session opened', schema: dataEnvelope(sessionInfoSchema) },
    403: { description: 'Wrong or expired setup code (auth.invalid_setup_code)' },
    409: { description: 'Already set up (auth.setup_done)' },
    429: { description: 'Too many failed attempts (auth.too_many_attempts)' },
  },
  handler: async ({ body }, req, res) => {
    const ip = extractClientIp(req);
    if (await throttled('setup', ip, res)) throw tooManyAttempts();
    let user: UserDocument;
    try {
      user = await completeSetup(body);
    } catch (err) {
      if (err instanceof AppError && err.code === 'auth.invalid_setup_code') await recordLoginFailure('setup', ip);
      throw err;
    }
    await openSession(req, res, user);
    logger.info({ event: 'setup_completed', username: user.username, ip }, 'First administrator created');
    res.status(201).json({ success: true, data: personInfo(user) });
  },
});

api.add({
  method: 'post',
  path: '/login',
  summary: 'Sign in with a username and password',
  description: 'Opens a session (HttpOnly cookie). Failures are throttled per account and per client address.',
  body: loginBodySchema,
  responses: {
    200: { description: 'Session opened', schema: dataEnvelope(sessionInfoSchema) },
    401: { description: 'Wrong username or password, or disabled account (auth.invalid_login)' },
    429: { description: 'Too many failed attempts (auth.too_many_attempts)' },
  },
  handler: async ({ body }, req, res) => {
    const ip = extractClientIp(req);
    if (await throttled(body.username, ip, res)) throw tooManyAttempts();
    const user = await verifyLocalLogin(body.username, body.password);
    if (!user) {
      await recordLoginFailure(body.username, ip);
      logger.warn({ event: 'login_failed', username: body.username, ip }, 'Failed sign-in');
      throw new AppError(401, 'auth.invalid_login', 'Wrong username or password');
    }
    await clearLoginFailures(body.username);
    await openSession(req, res, user);
    logger.info({ event: 'login_succeeded', username: user.username, ip }, 'Signed in');
    res.json({ success: true, data: personInfo(user) });
  },
});

api.add({
  method: 'get',
  path: '/oidc/login',
  summary: 'Sign in with the OpenID Connect provider (browser redirect)',
  query: z.object({ returnTo: z.string().max(2000).optional().meta({ description: 'Path to open afterwards' }) }),
  responses: {
    302: { description: 'Redirect to the identity provider' },
    404: { description: 'OpenID Connect is not configured (auth.oidc_disabled)' },
    502: { description: 'The provider cannot be reached (auth.oidc_unavailable)' },
  },
  handler: async ({ query }, req, res) => {
    res.redirect(302, await startOidcLogin(req, res, query.returnTo ?? '/'));
  },
});

api.add({
  method: 'get',
  path: '/oidc/callback',
  summary: 'Return from the OpenID Connect provider (redirect URI)',
  description:
    'Opens a session and redirects to the path given at sign-in. On failure, redirects to /?auth_error=<code>.',
  responses: { 302: { description: 'Redirect to the application' } },
  handler: async (_input, req, res) => {
    try {
      const identity = await finishOidcLogin(req, res);
      const user = await syncExternalUser(identity, 'oidc');
      await openSession(req, res, user);
      logger.info({ event: 'login_succeeded', username: user.username, method: 'oidc' }, 'Signed in');
      res.redirect(302, identity.returnTo);
    } catch (err) {
      if (!(err instanceof AppError)) throw err;
      logger.warn({ event: 'login_failed', method: 'oidc', code: err.code }, err.message);
      res.redirect(302, `/?auth_error=${encodeURIComponent(err.code)}`);
    }
  },
});

api.add({
  method: 'post',
  path: '/logout',
  summary: 'Sign out (closes the session of this browser)',
  responses: { 204: { description: 'Signed out' } },
  handler: async (_input, req, res) => {
    const session = await readSession(req);
    if (session) await destroySession(session.id);
    clearSessionCookie(req, res);
    res.status(204).send();
  },
});

api.add({
  method: 'get',
  path: '/me',
  access: 'authenticated',
  summary: 'The caller: account (for people), name and permissions',
  responses: { 200: { description: 'Caller', schema: dataEnvelope(sessionInfoSchema) } },
  handler: async (_input, req, res) => {
    res.json({ success: true, data: sessionInfo(req.principal as Principal) });
  },
});

api.add({
  method: 'put',
  path: '/password',
  access: 'authenticated',
  summary: 'Change the password of the signed-in account',
  description: 'Signs the account out of every other session.',
  body: changePasswordBodySchema,
  responses: {
    204: { description: 'Password changed' },
    403: { description: 'Wrong current password (auth.wrong_password)' },
    409: { description: 'Not a local account (user.not_local, auth.not_a_person)' },
  },
  handler: async ({ body }, req, res) => {
    const { user, session } = req.principal as Principal;
    if (!user) throw new AppError(409, 'auth.not_a_person', 'Only a person has a password, not an API credential');
    await changeOwnPassword(user, body.currentPassword, body.newPassword); // local accounts only
    // The change closed every session, this one included: open a new one for this browser.
    if (session) await destroySession(session.id);
    await createSession(req, res, { userId: String(user._id), method: user.source, ip: extractClientIp(req) });
    res.status(204).send();
  },
});

export default api;
