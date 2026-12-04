import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('external integrations: forward-auth and firewall feed', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startTestApp('integrations');
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  async function create(value: string, list: string, extra: Record<string, unknown> = {}) {
    const res = await app.request('POST', '/api/v1/ips', { body: { value, list, source: 'manual', ...extra } });
    expect(res.status, res.text).toBe(201);
    return res.json.data;
  }

  function check(xForwardedFor?: string) {
    return app.request('GET', '/api/v1/forward-auth/check', {
      key: null,
      headers: xForwardedFor ? { 'x-forwarded-for': xForwardedFor } : {},
    });
  }

  describe('forward-auth (fail-closed)', () => {
    test('allows only an active whitelisted IP', async () => {
      await create('192.0.2.0/24', 'whitelist');
      const res = await check('192.0.2.10');
      expect(res.status).toBe(200);
      expect(res.text).toBe('OK');
    });

    test('denies blacklisted, greylisted, unknown and inactive IPs with the HTML block page', async () => {
      await create('192.0.2.0/24', 'whitelist');
      await create('192.0.2.50', 'blacklist');
      await create('198.51.100.0/24', 'greylist');
      const inactive = await create('203.0.113.0/24', 'whitelist');
      await app.request('PUT', `/api/v1/ips/${inactive._id}`, { body: { active: false } });

      for (const ip of ['192.0.2.50', '198.51.100.1', '8.8.8.8', '203.0.113.1']) {
        const res = await check(ip);
        expect(res.status, ip).toBe(403);
        expect(res.headers.get('content-type')).toContain('text/html');
      }
    });

    test('denies a request without a client IP', async () => {
      expect((await check()).status).toBe(403);
    });

    // The proxy appends the real client address; whatever the client sent before it is ignored.
    test('a client cannot claim a whitelisted address through X-Forwarded-For', async () => {
      await create('192.0.2.0/24', 'whitelist');
      expect((await check('192.0.2.10, 203.0.113.9')).status).toBe(403);
      expect((await check('203.0.113.9, 192.0.2.10')).status).toBe(200);
    });
  });

  describe('firewall feed', () => {
    let FEED_TOKEN: string;
    beforeEach(async () => {
      FEED_TOKEN = (await app.credential(['feed:read'], 'firewall')).token;
    });

    test('an invalid token looks like an unknown route (404)', async () => {
      const res = await app.request('GET', '/api/v1/firewall-feed/wrong-token/blacklist', { key: null });
      expect(res.status).toBe(404);
      expect(res.text).toBe('');
    });

    test('a credential without the feed:read scope, or revoked, looks like a wrong token', async () => {
      const reader = await app.credential(['ips:read']);
      expect((await app.request('GET', `/api/v1/firewall-feed/${reader.token}/blacklist`, { key: null })).status).toBe(
        404
      );
      const feed = await app.credential(['feed:read'], 'revoked');
      await app.request('DELETE', `/api/v1/credentials/${feed.id}`);
      expect((await app.request('GET', `/api/v1/firewall-feed/${feed.token}/blacklist`, { key: null })).status).toBe(
        404
      );
    });

    test('accepts the token in a header: bearer, or basic auth with the token as password', async () => {
      await create('192.0.2.0/24', 'blacklist');
      const bearer = await app.request('GET', '/api/v1/firewall-feed/blacklist', {
        key: null,
        headers: { authorization: `Bearer ${FEED_TOKEN}` },
      });
      expect(bearer.text).toBe('192.0.2.0/24');
      const basic = Buffer.from(`fortigate:${FEED_TOKEN}`).toString('base64');
      const res = await app.request('GET', '/api/v1/firewall-feed/blacklist', {
        key: null,
        headers: { authorization: `Basic ${basic}` },
      });
      expect(res.status).toBe(200);
      expect(res.text).toBe('192.0.2.0/24');
    });

    test('without credentials, the header form challenges for basic auth', async () => {
      const res = await app.request('GET', '/api/v1/firewall-feed/blacklist', { key: null });
      expect(res.status).toBe(401);
      expect(res.headers.get('www-authenticate')).toBe('Basic realm="hipe"');
    });

    test('an unknown list is a 400', async () => {
      expect((await app.request('GET', `/api/v1/firewall-feed/${FEED_TOKEN}/pinklist`, { key: null })).status).toBe(
        400
      );
    });

    test('returns the active CIDRs of one list, one per line, as text', async () => {
      await create('192.0.2.0/24', 'blacklist');
      await create('198.51.100.7', 'blacklist');
      await create('203.0.113.0/24', 'whitelist');
      const inactive = await create('192.0.2.200', 'blacklist');
      await app.request('PUT', `/api/v1/ips/${inactive._id}`, { body: { active: false } });

      const res = await app.request('GET', `/api/v1/firewall-feed/${FEED_TOKEN}/blacklist`, { key: null });
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toContain('text/plain');
      expect(res.text.split('\n').sort()).toEqual(['192.0.2.0/24', '198.51.100.7/32']);
    });

    test('leaves out expired entries', async () => {
      await create('192.0.2.0/24', 'blacklist');
      await create('198.51.100.7', 'blacklist', { expiresAt: new Date(Date.now() - 60_000).toISOString() });
      const res = await app.request('GET', `/api/v1/firewall-feed/${FEED_TOKEN}/blacklist`, { key: null });
      expect(res.text).toBe('192.0.2.0/24');
    });

    test('paginates with a stable order (offset / limit)', async () => {
      for (const ip of ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5']) await create(ip, 'blacklist');
      const page = (offset: number) =>
        app.request('GET', `/api/v1/firewall-feed/${FEED_TOKEN}/blacklist?offset=${offset}&limit=2`, { key: null });
      const lines = [
        ...(await page(0)).text.split('\n'),
        ...(await page(2)).text.split('\n'),
        ...(await page(4)).text.split('\n'),
      ];
      expect(lines).toHaveLength(5);
      expect(new Set(lines).size).toBe(5);
    });
  });
});
