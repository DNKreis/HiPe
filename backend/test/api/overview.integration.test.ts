import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('overview', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startTestApp('overview');
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  async function create(value: string, list: string, extra: Record<string, unknown> = {}) {
    const res = await app.request('POST', '/api/v1/ips', { body: { value, list, source: 'manual', ...extra } });
    expect(res.status).toBe(201);
  }

  test('counts active, unexpired entries per list and version, and those expiring within 24 hours', async () => {
    await create('192.0.2.1', 'blacklist');
    await create('192.0.2.0/30', 'blacklist'); // covers the previous one: its addresses count once
    await create('2001:db8::/32', 'blacklist');
    await create('198.51.100.0/24', 'whitelist', { expiresAt: new Date(Date.now() + 3_600_000).toISOString() });
    await create('203.0.113.9', 'greylist');
    const inactive = await app.request('GET', '/api/v1/ips?list=greylist');
    await app.request('PUT', `/api/v1/ips/${inactive.json.data[0]._id}`, { body: { active: false } });

    const { data } = (await app.request('GET', '/api/v1/overview')).json;
    expect(data.lists).toEqual({
      whitelist: { total: 1, v4: 1, v6: 0, addresses: { v4: 256, v6: '0' } },
      blacklist: { total: 3, v4: 2, v6: 1, addresses: { v4: 4, v6: String(2n ** 96n) } },
      greylist: { total: 0, v4: 0, v6: 0, addresses: { v4: 0, v6: '0' } },
    });
    expect(data.expiringWithin24h).toBe(1);
  });

  test('counts forward-auth decisions of the current hour', async () => {
    await create('192.0.2.50', 'whitelist');
    const check = (ip: string) =>
      app.request('GET', '/api/v1/forward-auth/check', { key: null, headers: { 'x-forwarded-for': ip } });
    expect((await check('192.0.2.50')).status).toBe(200);
    expect((await check('198.51.100.1')).status).toBe(403);
    expect((await check('198.51.100.2')).status).toBe(403);
    await new Promise((resolve) => setTimeout(resolve, 100)); // counting is fire and forget

    const { forwardAuth } = (await app.request('GET', '/api/v1/overview')).json.data;
    expect(forwardAuth.hours).toHaveLength(24);
    expect(forwardAuth.hours.at(-1)).toMatchObject({ allowed: 1, denied: 2 });
    expect(forwardAuth).toMatchObject({ allowed: 1, denied: 2 });
  });

  test('operations are for administrators: last job outcome, expiring credentials', async () => {
    const reader = await app.credential(['ips:read']);
    expect((await app.request('GET', '/api/v1/overview', { key: reader.token })).json.data.operations).toBeNull();

    await app.request('POST', '/api/v1/credentials', {
      body: {
        name: 'expires-soon',
        scopes: ['lookup'],
        expiresAt: new Date(Date.now() + 2 * 86_400_000).toISOString(),
      },
    });
    expect((await app.request('POST', '/api/v1/maintenance/supernet')).status).toBe(200);

    const { operations } = (await app.request('GET', '/api/v1/overview')).json.data;
    const supernet = operations.jobs.find((j: { name: string }) => j.name === 'supernet');
    expect(supernet.last).toMatchObject({ ok: true });
    expect(operations.attention).toEqual([
      expect.objectContaining({ kind: 'credential_expiring', name: 'expires-soon' }),
    ]);
  });
});
