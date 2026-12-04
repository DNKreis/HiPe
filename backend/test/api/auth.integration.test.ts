import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('API credentials and permissions', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startTestApp('auth');
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  const entry = { value: '192.0.2.1', list: 'blacklist', source: 'manual' };

  test('public endpoints need no credential', async () => {
    expect((await app.request('GET', '/health', { key: null })).status).toBe(200);
    expect((await app.request('GET', '/api/v1/forward-auth/check', { key: null })).status).toBe(403);
  });

  test('a missing or unknown credential is rejected with 401 and a bearer challenge', async () => {
    const missing = await app.request('GET', '/api/v1/ips', { key: null });
    expect(missing.status).toBe(401);
    expect(missing.headers.get('www-authenticate')).toBe('Bearer realm="hipe"');
    expect((await app.request('GET', '/api/v1/ips', { key: 'nope' })).status).toBe(401);
  });

  test('a public route ignores the credentials of the protected application', async () => {
    // Traefik forwards the client's own headers to forward-auth: they are not HiPe credentials.
    const res = await app.request('GET', '/api/v1/forward-auth/check', {
      key: null,
      headers: { authorization: 'Bearer some-application-token', 'x-forwarded-for': '192.0.2.50' },
    });
    expect(res.status).toBe(403);
  });

  test('the root key holds every permission', async () => {
    expect((await app.request('GET', '/api/v1/ips')).status).toBe(200);
    expect((await app.request('GET', '/api/v1/credentials')).status).toBe(200);
  });

  test('the token is accepted as a bearer token, in x-api-key, or as a basic auth password', async () => {
    const { token } = await app.credential(['ips:read']);
    const basic = Buffer.from(`script:${token}`).toString('base64');
    const variants: Record<string, string>[] = [
      { authorization: `Bearer ${token}` },
      { 'x-api-key': token },
      { authorization: `Basic ${basic}` },
    ];
    for (const headers of variants) {
      expect((await app.request('GET', '/api/v1/ips', { key: null, headers })).status).toBe(200);
    }
  });

  test('ips:read can read and look up, not write', async () => {
    const { token } = await app.credential(['ips:read']);
    expect((await app.request('GET', '/api/v1/ips', { key: token })).status).toBe(200);
    expect((await app.request('GET', '/api/v1/ips/lookup/192.0.2.1', { key: token })).status).toBe(200);
    const write = await app.request('POST', '/api/v1/ips', { key: token, body: entry });
    expect(write.status).toBe(403);
    expect(write.json).toMatchObject({ code: 'auth.forbidden', permission: 'ips:write' });
  });

  test('lookup alone can only look up', async () => {
    const { token } = await app.credential(['lookup']);
    expect((await app.request('GET', '/api/v1/ips/lookup/192.0.2.1', { key: token })).status).toBe(200);
    expect((await app.request('GET', '/api/v1/ips', { key: token })).status).toBe(403);
  });

  test('ips:write can change IP entries', async () => {
    const { token } = await app.credential(['ips:write']);
    expect((await app.request('POST', '/api/v1/ips', { key: token, body: entry })).status).toBe(201);
  });

  test('administration needs the admin permission, which no credential scope grants', async () => {
    const { token } = await app.credential(['ips:read', 'ips:write', 'lookup', 'feed:read', 'metrics:scrape']);
    for (const path of ['/api/v1/credentials', '/api/v1/threat-feeds', '/api/v1/metrics/status']) {
      expect((await app.request('GET', path, { key: token })).status, path).toBe(403);
    }
    expect((await app.request('GET', '/api/v1/crowdsec/status', { key: token })).status).toBe(200);
  });

  test('credentials are listed without their secret and can be revoked once', async () => {
    const created = await app.request('POST', '/api/v1/credentials', {
      body: { name: 'to-revoke', scopes: ['ips:read', 'ips:read'] },
    });
    const { credential, token } = created.json.data;
    expect(token).toMatch(/^hipe_[A-Za-z0-9_-]{43}$/);
    expect(credential).toMatchObject({ name: 'to-revoke', scopes: ['ips:read'], createdBy: 'root', revokedAt: null });

    const listed = (await app.request('GET', '/api/v1/credentials')).json.data;
    expect(listed).toHaveLength(1);
    expect(listed[0].tokenPrefix).toBe(token.slice(0, 13));
    expect(JSON.stringify(listed)).not.toContain(token);
    expect(listed[0].tokenHash).toBeUndefined();

    const revoked = await app.request('DELETE', `/api/v1/credentials/${credential._id}`);
    expect(revoked.json.data).toMatchObject({ revokedBy: 'root' });
    expect((await app.request('GET', '/api/v1/ips', { key: token })).status).toBe(401);
    expect((await app.request('DELETE', `/api/v1/credentials/${credential._id}`)).json.code).toBe(
      'credential.already_revoked'
    );
  });

  test('revoked credentials can be purged, the others stay', async () => {
    const kept = await app.credential(['lookup'], 'kept');
    const gone = await app.credential(['lookup'], 'gone');
    await app.request('DELETE', `/api/v1/credentials/${gone.id}`);

    const purged = await app.request('DELETE', '/api/v1/credentials/revoked');
    expect(purged.json.data).toEqual({ deleted: 1 });
    const listed = (await app.request('GET', '/api/v1/credentials')).json.data;
    expect(listed.map((c: { _id: string }) => c._id)).toEqual([kept.id]);
    expect((await app.request('DELETE', '/api/v1/credentials/revoked')).json.data).toEqual({ deleted: 0 });
  });

  test('an expired credential is refused; an expiry in the past is invalid', async () => {
    const past = new Date(Date.now() - 60_000).toISOString();
    expect(
      (await app.request('POST', '/api/v1/credentials', { body: { name: 'x', scopes: ['lookup'], expiresAt: past } }))
        .status
    ).toBe(400);

    const soon = new Date(Date.now() + 1_000).toISOString();
    const res = await app.request('POST', '/api/v1/credentials', {
      body: { name: 'short', scopes: ['ips:read'], expiresAt: soon },
    });
    const { token } = res.json.data;
    expect((await app.request('GET', '/api/v1/ips', { key: token })).status).toBe(200);
    await new Promise((resolve) => setTimeout(resolve, 1_100));
    expect((await app.request('GET', '/api/v1/ips', { key: token })).status).toBe(401);
  });
});
