import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp, type TestResponse } from '../helpers/testApp.ts';

describe('accounts, sign-in and sessions', () => {
  let app: TestApp;
  let redis: typeof import('../../src/config/redis.ts').default;

  beforeAll(async () => {
    app = await startTestApp('users');
    ({ default: redis } = await import('../../src/config/redis.ts'));
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  const PASSWORD = 'correct horse battery';
  const entry = { value: '192.0.2.1', list: 'blacklist', source: 'manual' };

  function sessionCookie(res: TestResponse): string {
    const cookie = res.headers.getSetCookie().find((c) => c.startsWith('hipe_session='));
    if (!cookie) throw new Error(`No session cookie (status ${res.status})`);
    return cookie.split(';')[0];
  }

  // A browser request: the session cookie, no API key, same-origin.
  function asBrowser(
    cookie: string,
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {}
  ) {
    return app.request(method, path, {
      key: null,
      body,
      headers: { cookie, 'sec-fetch-site': 'same-origin', ...headers },
    });
  }

  async function createUser(username: string, role: string) {
    const res = await app.request('POST', '/api/v1/users', { body: { username, role, password: PASSWORD } });
    expect(res.status).toBe(201);
    return res.json.data;
  }

  async function login(username: string, password = PASSWORD) {
    return app.request('POST', '/api/v1/auth/login', { key: null, body: { username, password } });
  }

  describe('first run', () => {
    test('the first administrator needs the setup code from the logs, once', async () => {
      const status = await app.request('GET', '/api/v1/auth/status', { key: null });
      expect(status.json.data).toEqual({
        setupRequired: true,
        methods: { local: true, oidc: false, proxy: false },
        oidcLabel: null,
      });
      const code = await redis.get('hipe:setup-code');
      expect(code).toMatch(/^[A-Za-z0-9_-]{12}$/);

      const body = { username: 'Admin', password: PASSWORD };
      const wrong = await app.request('POST', '/api/v1/auth/setup', {
        key: null,
        body: { ...body, setupCode: 'nope' },
      });
      expect(wrong.json.code).toBe('auth.invalid_setup_code');

      const done = await app.request('POST', '/api/v1/auth/setup', { key: null, body: { ...body, setupCode: code } });
      expect(done.status).toBe(201);
      expect(done.json.data.user).toMatchObject({ username: 'admin', role: 'admin', source: 'local' });
      expect(done.json.data.permissions).toContain('admin');
      const me = await asBrowser(sessionCookie(done), 'GET', '/api/v1/auth/me');
      expect(me.json.data.actor).toBe('admin');

      expect((await app.request('GET', '/api/v1/auth/status', { key: null })).json.data.setupRequired).toBe(false);
      expect(await redis.get('hipe:setup-code')).toBeNull();
      const again = await app.request('POST', '/api/v1/auth/setup', { key: null, body: { ...body, setupCode: code } });
      expect(again.json.code).toBe('auth.setup_done');
    });

    test('HIPE_INIT_ADMIN_USER / _PASSWORD create the first administrator at startup', async () => {
      const { _resetConfigForTests } = await import('../../src/config/env.ts');
      const { prepareFirstRun } = await import('../../src/services/user.service.ts');
      process.env.HIPE_INIT_ADMIN_USER = 'Boss';
      process.env.HIPE_INIT_ADMIN_PASSWORD = PASSWORD;
      _resetConfigForTests();
      try {
        await prepareFirstRun();
        await prepareFirstRun(); // accounts exist: nothing happens
      } finally {
        delete process.env.HIPE_INIT_ADMIN_USER;
        delete process.env.HIPE_INIT_ADMIN_PASSWORD;
        _resetConfigForTests();
      }
      const users = (await app.request('GET', '/api/v1/users')).json.data;
      expect(users.map((u: { username: string; role: string }) => [u.username, u.role])).toEqual([['boss', 'admin']]);
      expect((await login('boss')).status).toBe(200);
    });
  });

  describe('sign-in', () => {
    test('a wrong password, an unknown or a disabled account get the same answer', async () => {
      const user = await createUser('carol', 'viewer');
      expect((await login('carol', 'wrong password!')).json.code).toBe('auth.invalid_login');
      expect((await login('nobody')).json.code).toBe('auth.invalid_login');
      await app.request('PATCH', `/api/v1/users/${user._id}`, { body: { disabled: true } });
      expect((await login('carol')).json.code).toBe('auth.invalid_login');
    });

    test('the session cookie is HttpOnly, SameSite=Lax, and Secure with __Host- behind HTTPS', async () => {
      await createUser('dave', 'viewer');
      const plain = (await login('dave')).headers.getSetCookie()[0];
      expect(plain).toMatch(/^hipe_session=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=604800; HttpOnly; SameSite=Lax$/);

      const behindTls = await app.request('POST', '/api/v1/auth/login', {
        key: null,
        body: { username: 'dave', password: PASSWORD },
        headers: { 'x-forwarded-proto': 'https' }, // from the loopback, a trusted proxy in the tests
      });
      expect(behindTls.headers.getSetCookie()[0]).toMatch(/^__Host-hipe_session=.*; HttpOnly; SameSite=Lax; Secure$/);
    });

    test('repeated failures lock the account for a while, even with the right password', async () => {
      await createUser('erin', 'viewer');
      for (let i = 0; i < 10; i++) await login('erin', 'wrong password!');
      const locked = await login('erin');
      expect(locked.status).toBe(429);
      expect(locked.json.code).toBe('auth.too_many_attempts');
      expect(Number(locked.headers.get('retry-after'))).toBeGreaterThan(0);
    });
  });

  describe('sessions and roles', () => {
    test('a viewer reads, an operator changes IP entries, only an admin administers', async () => {
      await createUser('vic', 'viewer');
      await createUser('olga', 'operator');
      const viewer = sessionCookie(await login('vic'));
      const operator = sessionCookie(await login('olga'));

      expect((await asBrowser(viewer, 'GET', '/api/v1/ips')).status).toBe(200);
      expect((await asBrowser(viewer, 'POST', '/api/v1/ips', entry)).json.code).toBe('auth.forbidden');
      const created = await asBrowser(operator, 'POST', '/api/v1/ips', entry);
      expect(created.status).toBe(201);
      expect(created.json.data.addedBy).toBe('olga');
      const history = await app.request('GET', `/api/v1/history/${created.json.data._id}`);
      expect(history.json.data[0]).toMatchObject({ performedBy: 'olga', actorKind: 'user' });
      expect((await asBrowser(operator, 'GET', '/api/v1/credentials')).status).toBe(403);
    });

    test('changes from another site are refused', async () => {
      await createUser('olga', 'operator');
      const cookie = sessionCookie(await login('olga'));
      const crossSite = await asBrowser(cookie, 'POST', '/api/v1/ips', entry, { 'sec-fetch-site': 'cross-site' });
      expect(crossSite.json.code).toBe('auth.cross_site');
      const otherOrigin = await app.request('POST', '/api/v1/ips', {
        key: null,
        body: entry,
        headers: { cookie, origin: 'https://evil.example' },
      });
      expect(otherOrigin.json.code).toBe('auth.cross_site');
      // Reading is not a change.
      expect(
        (await asBrowser(cookie, 'GET', '/api/v1/ips', undefined, { 'sec-fetch-site': 'cross-site' })).status
      ).toBe(200);
    });

    test('signing out closes the session', async () => {
      await createUser('vic', 'viewer');
      const cookie = sessionCookie(await login('vic'));
      const out = await asBrowser(cookie, 'POST', '/api/v1/auth/logout');
      expect(out.status).toBe(204);
      expect(out.headers.getSetCookie()[0]).toMatch(/^hipe_session=; Path=\/; Max-Age=0/);
      expect((await asBrowser(cookie, 'GET', '/api/v1/auth/me')).status).toBe(401);
    });

    test('a role change applies at once; disabling an account closes its sessions', async () => {
      const user = await createUser('vic', 'viewer');
      const cookie = sessionCookie(await login('vic'));
      await app.request('PATCH', `/api/v1/users/${user._id}`, { body: { role: 'operator' } });
      expect((await asBrowser(cookie, 'POST', '/api/v1/ips', entry)).status).toBe(201);
      await app.request('PATCH', `/api/v1/users/${user._id}`, { body: { disabled: true } });
      expect((await asBrowser(cookie, 'GET', '/api/v1/ips')).status).toBe(401);
    });

    test('changing the password keeps this session and closes the others', async () => {
      await createUser('vic', 'viewer');
      const first = sessionCookie(await login('vic'));
      const second = sessionCookie(await login('vic'));

      const wrong = await asBrowser(first, 'PUT', '/api/v1/auth/password', {
        currentPassword: 'not it at all',
        newPassword: 'a brand new password',
      });
      expect(wrong.json.code).toBe('auth.wrong_password');
      const changed = await asBrowser(first, 'PUT', '/api/v1/auth/password', {
        currentPassword: PASSWORD,
        newPassword: 'a brand new password',
      });
      expect(changed.status).toBe(204);
      const renewed = sessionCookie(changed);

      expect((await asBrowser(renewed, 'GET', '/api/v1/auth/me')).status).toBe(200);
      expect((await asBrowser(first, 'GET', '/api/v1/auth/me')).status).toBe(401);
      expect((await asBrowser(second, 'GET', '/api/v1/auth/me')).status).toBe(401);
      expect((await login('vic', 'a brand new password')).status).toBe(200);
    });

    test('an API token takes precedence over a session cookie and must be valid', async () => {
      await createUser('olga', 'operator');
      const cookie = sessionCookie(await login('olga'));
      const res = await app.request('GET', '/api/v1/ips', { key: 'not-a-token', headers: { cookie } });
      expect(res.json.code).toBe('auth.invalid_credential');
    });
  });

  describe('administration of accounts', () => {
    test('the last enabled administrator cannot be demoted, disabled or deleted; nobody deletes themselves', async () => {
      const admin = await createUser('root-admin', 'admin');
      for (const body of [{ role: 'operator' }, { disabled: true }]) {
        expect((await app.request('PATCH', `/api/v1/users/${admin._id}`, { body })).json.code).toBe('user.last_admin');
      }
      expect((await app.request('DELETE', `/api/v1/users/${admin._id}`)).json.code).toBe('user.last_admin');

      const second = await createUser('second-admin', 'admin');
      const cookie = sessionCookie(await login('second-admin'));
      expect((await asBrowser(cookie, 'DELETE', `/api/v1/users/${second._id}`)).json.code).toBe('user.self');
      expect((await asBrowser(cookie, 'DELETE', `/api/v1/users/${admin._id}`)).status).toBe(204);
    });

    test('usernames are unique, case-insensitive; passwords are never returned', async () => {
      await createUser('frank', 'viewer');
      const duplicate = await app.request('POST', '/api/v1/users', {
        body: { username: 'FRANK', role: 'viewer', password: PASSWORD },
      });
      expect(duplicate.json.code).toBe('user.duplicate');
      const short = await app.request('POST', '/api/v1/users', {
        body: { username: 'gina', role: 'viewer', password: 'short' },
      });
      expect(short.status).toBe(400);
      const listed = await app.request('GET', '/api/v1/users');
      expect(JSON.stringify(listed.json)).not.toMatch(/passwordHash|argon2/);
    });
  });
});
