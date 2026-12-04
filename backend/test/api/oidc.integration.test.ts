import { Events, OAuth2Server } from 'oauth2-mock-server';
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

// Full authorization code flow against a local OpenID Connect provider (oauth2-mock-server).
describe('sign-in with an OpenID Connect provider', () => {
  let app: TestApp;
  let provider: OAuth2Server;
  let resetConfig: () => void;
  let resetOidc: () => void;

  const OIDC_ENV = [
    'HIPE_PUBLIC_URL',
    'HIPE_AUTH_OIDC_ISSUER',
    'HIPE_AUTH_OIDC_CLIENT_ID',
    'HIPE_AUTH_OIDC_CLIENT_SECRET',
    'HIPE_AUTH_OIDC_LABEL',
    'HIPE_AUTH_ADMIN_GROUPS',
    'HIPE_AUTH_OPERATOR_GROUPS',
  ];

  beforeAll(async () => {
    provider = new OAuth2Server();
    await provider.issuer.keys.generate('RS256');
    await provider.start(0, '127.0.0.1');
    provider.service.on(Events.BeforeTokenSigning, (token) => {
      Object.assign(token.payload, pendingClaims);
    });
    app = await startTestApp('oidc');
    ({ _resetConfigForTests: resetConfig } = await import('../../src/config/env.ts'));
    ({ _resetOidcForTests: resetOidc } = await import('../../src/auth/oidc.ts'));
    Object.assign(process.env, {
      HIPE_PUBLIC_URL: app.url,
      HIPE_AUTH_OIDC_ISSUER: provider.issuer.url,
      HIPE_AUTH_OIDC_CLIENT_ID: 'hipe',
      HIPE_AUTH_OIDC_CLIENT_SECRET: 'hipe-client-secret',
      HIPE_AUTH_OIDC_LABEL: 'Keycloak',
      HIPE_AUTH_ADMIN_GROUPS: 'hipe-admins',
      HIPE_AUTH_OPERATOR_GROUPS: 'hipe-ops',
    });
    resetConfig();
  });
  afterAll(async () => {
    for (const name of OIDC_ENV) delete process.env[name];
    resetConfig();
    resetOidc();
    await app.close();
    await provider.stop();
  });
  beforeEach(async () => {
    await app.reset();
  });

  // What the provider puts in the tokens of the next sign-in (the ID token and the access token are both signed).
  let pendingClaims: Record<string, unknown> = {};
  function nextClaims(claims: Record<string, unknown>) {
    pendingClaims = claims;
  }

  function cookiesOf(res: Response): string {
    return res.headers
      .getSetCookie()
      .map((c) => c.split(';')[0])
      .filter((c) => !c.endsWith('='))
      .join('; ');
  }

  // Browser walk-through: HiPe -> provider (approves at once) -> HiPe callback. Returns the callback response.
  async function signIn(returnTo = '/ips') {
    const start = await fetch(`${app.url}/api/v1/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`, {
      redirect: 'manual',
    });
    expect(start.status).toBe(302);
    const authorize = new URL(start.headers.get('location') as string);
    expect(authorize.origin).toBe(new URL(provider.issuer.url as string).origin);
    expect(authorize.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authorize.searchParams.get('redirect_uri')).toBe(`${app.url}/api/v1/auth/oidc/callback`);

    const approved = await fetch(authorize, { redirect: 'manual' });
    const callback = approved.headers.get('location') as string;
    expect(callback.startsWith(`${app.url}/api/v1/auth/oidc/callback?`)).toBe(true);
    return fetch(callback, { redirect: 'manual', headers: { cookie: cookiesOf(start) } });
  }

  test('the status offers the provider by name', async () => {
    const status = await app.request('GET', '/api/v1/auth/status', { key: null });
    expect(status.json.data).toMatchObject({ methods: { oidc: true }, oidcLabel: 'Keycloak' });
  });

  test('a successful sign-in opens a session with the role of the groups, and returns to the page', async () => {
    nextClaims({ preferred_username: 'Alice', name: 'Alice Liddell', groups: ['/staff', '/hipe-admins'] });
    const done = await signIn('/ips?list=blacklist');
    expect(done.status).toBe(302);
    expect(done.headers.get('location')).toBe('/ips?list=blacklist');

    const me = await app.request('GET', '/api/v1/auth/me', { key: null, headers: { cookie: cookiesOf(done) } });
    expect(me.json.data.user).toMatchObject({
      username: 'alice',
      displayName: 'Alice Liddell',
      role: 'admin',
      source: 'oidc',
    });
  });

  test('without a role, or with a refused claim, the browser comes back with an error code', async () => {
    nextClaims({ preferred_username: 'bob', groups: ['staff'] });
    expect((await signIn()).headers.get('location')).toBe('/?auth_error=auth.no_role');

    nextClaims({ preferred_username: 'not a name', groups: ['hipe-ops'] });
    expect((await signIn()).headers.get('location')).toBe('/?auth_error=auth.oidc_no_username');
  });

  test('a callback from another browser (no state cookie) or replayed is refused', async () => {
    nextClaims({ preferred_username: 'carol', groups: ['hipe-ops'] });
    const start = await fetch(`${app.url}/api/v1/auth/oidc/login`, { redirect: 'manual' });
    const approved = await fetch(start.headers.get('location') as string, { redirect: 'manual' });
    const callback = approved.headers.get('location') as string;

    const stranger = await fetch(callback, { redirect: 'manual' });
    expect(stranger.headers.get('location')).toBe('/?auth_error=auth.oidc_state_mismatch');

    const first = await fetch(callback, { redirect: 'manual', headers: { cookie: cookiesOf(start) } });
    expect(first.headers.get('location')).toBe('/');
    const replay = await fetch(callback, { redirect: 'manual', headers: { cookie: cookiesOf(start) } });
    expect(replay.headers.get('location')).toBe('/?auth_error=auth.oidc_expired');
  });

  test('a token that fails verification is refused', async () => {
    nextClaims({ preferred_username: 'dave', groups: ['hipe-ops'], aud: 'another-client' });
    expect((await signIn()).headers.get('location')).toBe('/?auth_error=auth.oidc_failed');
  });

  test('the return path never leaves the site', async () => {
    nextClaims({ preferred_username: 'erin', groups: ['hipe-ops'] });
    expect((await signIn('//evil.example/x')).headers.get('location')).toBe('/');
  });

  test('a local account of the same name is not taken over', async () => {
    await app.request('POST', '/api/v1/users', {
      body: { username: 'frank', role: 'viewer', password: 'correct horse battery' },
    });
    nextClaims({ preferred_username: 'frank', groups: ['hipe-admins'] });
    expect((await signIn()).headers.get('location')).toBe('/?auth_error=auth.account_conflict');
  });
});
