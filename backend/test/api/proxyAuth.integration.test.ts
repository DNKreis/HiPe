import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

// The test requests come from the loopback, which the test app trusts as a reverse proxy.
describe('sign-in through a trusted reverse proxy', () => {
  let app: TestApp;
  let resetConfig: () => void;

  beforeAll(async () => {
    process.env.HIPE_AUTH_PROXY_USER_HEADER = 'Remote-User';
    process.env.HIPE_AUTH_PROXY_GROUPS_HEADER = 'Remote-Groups';
    process.env.HIPE_AUTH_PROXY_NAME_HEADER = 'Remote-Name';
    process.env.HIPE_AUTH_ADMIN_GROUPS = 'hipe-admins';
    process.env.HIPE_AUTH_OPERATOR_GROUPS = 'hipe-ops, netops';
    app = await startTestApp('proxyauth');
    ({ _resetConfigForTests: resetConfig } = await import('../../src/config/env.ts'));
  });
  afterAll(async () => {
    for (const name of [
      'HIPE_AUTH_PROXY_USER_HEADER',
      'HIPE_AUTH_PROXY_GROUPS_HEADER',
      'HIPE_AUTH_PROXY_NAME_HEADER',
      'HIPE_AUTH_ADMIN_GROUPS',
      'HIPE_AUTH_OPERATOR_GROUPS',
    ]) {
      delete process.env[name];
    }
    resetConfig();
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  const entry = { value: '192.0.2.1', list: 'blacklist', source: 'manual' };

  function viaProxy(user: string, groups: string, method = 'GET', path = '/api/v1/auth/me', body?: unknown) {
    return app.request(method, path, {
      key: null,
      body,
      headers: {
        'remote-user': user,
        'remote-groups': groups,
        'remote-name': 'Alice Liddell',
        'sec-fetch-site': 'same-origin',
      },
    });
  }

  test('the proxy identity signs in, with the role of its groups, and creates the account', async () => {
    expect((await app.request('GET', '/api/v1/auth/status', { key: null })).json.data.methods.proxy).toBe(true);

    const me = await viaProxy('Alice', 'staff, NetOps');
    expect(me.status).toBe(200);
    expect(me.json.data.user).toMatchObject({
      username: 'alice',
      displayName: 'Alice Liddell',
      role: 'operator',
      source: 'proxy',
      createdBy: 'auth:proxy',
    });

    const created = await viaProxy('alice', 'netops', 'POST', '/api/v1/ips', entry);
    expect(created.json.data.addedBy).toBe('alice');

    // Groups change at the provider: the role follows.
    expect((await viaProxy('alice', 'hipe-admins')).json.data.user.role).toBe('admin');
    expect((await viaProxy('alice', 'staff')).json.code).toBe('auth.no_role');
  });

  test('without a matching group, HIPE_AUTH_DEFAULT_ROLE applies', async () => {
    process.env.HIPE_AUTH_DEFAULT_ROLE = 'viewer';
    resetConfig();
    try {
      expect((await viaProxy('bob', '')).json.data.user.role).toBe('viewer');
    } finally {
      delete process.env.HIPE_AUTH_DEFAULT_ROLE;
      resetConfig();
    }
  });

  test('the headers are ignored when the sender is not a trusted proxy', async () => {
    process.env.HIPE_TRUSTED_PROXIES = '10.0.0.0/8';
    resetConfig();
    try {
      expect((await viaProxy('alice', 'hipe-admins')).json.code).toBe('auth.required');
    } finally {
      process.env.HIPE_TRUSTED_PROXIES = '127.0.0.1/32, ::1/128';
      resetConfig();
    }
  });

  test('an API token wins over the proxy headers', async () => {
    const res = await app.request('GET', '/api/v1/auth/me', {
      headers: { 'remote-user': 'alice', 'remote-groups': 'hipe-admins' },
    });
    expect(res.json.data).toMatchObject({ user: null, actor: 'root' });
  });

  test('never takes over a local account, refuses disabled accounts and invalid names', async () => {
    await app.request('POST', '/api/v1/users', {
      body: { username: 'carol', role: 'viewer', password: 'correct horse battery' },
    });
    expect((await viaProxy('carol', 'hipe-admins')).json.code).toBe('auth.account_conflict');

    const dave = (await viaProxy('dave', 'hipe-ops')).json.data.user;
    await app.request('PATCH', `/api/v1/users/${dave._id}`, { body: { disabled: true } });
    expect((await viaProxy('dave', 'hipe-ops')).json.code).toBe('auth.account_disabled');

    expect((await viaProxy('not a name', 'hipe-ops')).json.code).toBe('auth.invalid_proxy_user');
  });

  test('changes from another site are refused, as with a session', async () => {
    const res = await app.request('POST', '/api/v1/ips', {
      key: null,
      body: entry,
      headers: { 'remote-user': 'alice', 'remote-groups': 'hipe-ops', 'sec-fetch-site': 'cross-site' },
    });
    expect(res.json.code).toBe('auth.cross_site');
  });

  test('a public route never reads the proxy headers', async () => {
    const res = await app.request('GET', '/api/v1/forward-auth/check', {
      key: null,
      headers: { 'remote-user': 'not a name', 'x-forwarded-for': '192.0.2.50' },
    });
    expect(res.status).toBe(403); // forward-auth's own answer, not an authentication error
    expect(res.json?.code).not.toBe('auth.invalid_proxy_user');
  });
});
