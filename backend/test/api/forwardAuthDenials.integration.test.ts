import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('journal of refused access', () => {
  let app: TestApp;
  let flush: () => Promise<void>;

  beforeAll(async () => {
    app = await startTestApp('denials');
    ({ flushForwardAuthDenials: flush } = await import('../../src/services/forwardAuthDenial.service.ts'));
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  const check = (ip: string, headers: Record<string, string> = {}) =>
    app.request('GET', '/api/v1/forward-auth/check', { key: null, headers: { 'x-forwarded-for': ip, ...headers } });

  async function create(value: string, list: string) {
    const res = await app.request('POST', '/api/v1/ips', { body: { value, list, source: 'manual' } });
    expect(res.status).toBe(201);
  }

  test('records one line per refused address, with its attempts, reasons, hosts and last requests', async () => {
    await create('192.0.2.50', 'whitelist');
    await create('198.51.100.0/24', 'blacklist');
    expect((await check('192.0.2.50')).status).toBe(200);
    await check('203.0.113.7', { 'x-forwarded-host': 'app.example.org', 'x-forwarded-uri': '/login?next=/' });
    await check('203.0.113.7', { 'x-forwarded-host': 'git.example.org', 'x-forwarded-method': 'POST' });
    await check('198.51.100.9', { 'x-forwarded-host': '$hosts', 'x-forwarded-uri': '$recent' });
    await flush();
    await check('203.0.113.7', { 'x-forwarded-host': 'app.example.org', 'user-agent': 'curl/8' });
    await flush();

    const list = await app.request('GET', '/api/v1/forward-auth-denials?sort=attempts');
    expect(list.status).toBe(200);
    expect(list.json.pagination.total).toBe(2);
    const [first, second] = list.json.data;
    expect(first).toMatchObject({
      ip: '203.0.113.7',
      version: 4,
      attempts: 3,
      reasons: { unknown: 3, blacklist: 0 },
      lastReason: 'unknown',
      matchedCidr: null,
      hosts: ['app.example.org', 'git.example.org'],
    });
    expect(first.recent).toBeUndefined(); // only in the detail
    // Values starting with "$" are stored as text, never read as field paths.
    expect(second).toMatchObject({
      ip: '198.51.100.9',
      lastReason: 'blacklist',
      matchedCidr: '198.51.100.0/24',
      matchedList: 'blacklist',
      hosts: ['$hosts'],
    });

    const detail = await app.request('GET', `/api/v1/forward-auth-denials/${first._id}`);
    expect(detail.json.data.recent).toEqual([
      expect.objectContaining({ host: 'app.example.org', uri: '', userAgent: 'curl/8' }),
      expect.objectContaining({ host: 'git.example.org', method: 'POST' }),
      expect.objectContaining({ host: 'app.example.org', uri: '/login?next=/' }),
    ]);
    const other = await app.request('GET', `/api/v1/forward-auth-denials/${second._id}`);
    expect(other.json.data.recent[0]).toMatchObject({ host: '$hosts', uri: '$recent' });
  });

  test('filters by address, CIDR, reason and period', async () => {
    await create('198.51.100.0/24', 'greylist');
    await check('198.51.100.1');
    await check('2001:db8::1');
    await check('203.0.113.7');
    await flush();
    const ips = async (query: string) =>
      (await app.request('GET', `/api/v1/forward-auth-denials?${query}`)).json.data.map((d: { ip: string }) => d.ip);

    expect(await ips('search=203.0.113.0/24')).toEqual(['203.0.113.7']);
    expect(await ips('search=2001:db8::/32')).toEqual(['2001:db8::1']);
    expect(await ips('search=198.51')).toEqual(['198.51.100.1']);
    expect(await ips('reason=greylist')).toEqual(['198.51.100.1']);
    expect((await ips('period=24h')).sort()).toEqual(['198.51.100.1', '2001:db8::1', '203.0.113.7']);
  });

  test('is for administrators; forgetting an address or everything is audited', async () => {
    await check('203.0.113.7');
    await check('203.0.113.8');
    await flush();
    const reader = await app.credential(['ips:read']);
    expect((await app.request('GET', '/api/v1/forward-auth-denials', { key: reader.token })).status).toBe(403);

    const [one] = (await app.request('GET', '/api/v1/forward-auth-denials')).json.data;
    expect((await app.request('DELETE', `/api/v1/forward-auth-denials/${one._id}`)).status).toBe(204);
    expect((await app.request('DELETE', `/api/v1/forward-auth-denials/${one._id}`)).status).toBe(404);
    expect((await app.request('DELETE', '/api/v1/forward-auth-denials')).json.data).toEqual({ deleted: 1 });
    expect((await app.request('GET', '/api/v1/forward-auth-denials')).json.pagination.total).toBe(0);

    const actions = (await app.request('GET', '/api/v1/audit?action=forward_auth_denial')).json.data.map(
      (e: { action: string }) => e.action
    );
    expect(actions).toEqual(['forward_auth_denial.clear', 'forward_auth_denial.delete']);
  });

  test('the overview lists the most refused addresses; the setting turns recording off', async () => {
    for (let i = 0; i < 3; i++) await check('203.0.113.7');
    await check('203.0.113.8');
    await flush();
    const { topDenials } = (await app.request('GET', '/api/v1/overview')).json.data.operations;
    expect(topDenials.map((d: { ip: string; attempts: number }) => [d.ip, d.attempts])).toEqual([
      ['203.0.113.7', 3],
      ['203.0.113.8', 1],
    ]);

    await app.request('PUT', '/api/v1/settings', { body: { values: { 'observability.forwardAuthDenialLog': false } } });
    try {
      expect((await check('203.0.113.9')).status).toBe(403); // still refused, not recorded
      await flush();
      expect((await app.request('GET', '/api/v1/forward-auth-denials?search=203.0.113.9')).json.data).toEqual([]);
    } finally {
      await app.request('PUT', '/api/v1/settings', {
        body: { values: { 'observability.forwardAuthDenialLog': null } },
      });
    }
  });

  test('the retention job forgets the addresses not refused for the retention period', async () => {
    const { ForwardAuthDenialModel } = await import('../../src/models/forwardAuthDenial.model.ts');
    await check('203.0.113.7');
    await check('203.0.113.8');
    await flush();
    await ForwardAuthDenialModel.updateOne(
      { ip: '203.0.113.7' },
      { $set: { lastSeenAt: new Date(Date.now() - 31 * 86_400_000) } }
    );
    const res = await app.request('POST', '/api/v1/maintenance/retention');
    expect(res.json.data.forwardAuthDenials).toBe(1);
    expect(await ForwardAuthDenialModel.distinct('ip')).toEqual(['203.0.113.8']);
  });

  test('a refused address shows the list it is in now', async () => {
    await check('198.51.100.7');
    await check('198.51.100.8');
    await flush();
    const rows = async () =>
      Object.fromEntries(
        (await app.request('GET', '/api/v1/forward-auth-denials')).json.data.map(
          (d: { ip: string; listed: unknown }) => [d.ip, d.listed]
        )
      );
    expect(await rows()).toEqual({ '198.51.100.7': null, '198.51.100.8': null });

    await create('198.51.100.0/29', 'whitelist'); // allowed since
    await create('198.51.100.8', 'blacklist'); // more specific: wins
    expect(await rows()).toEqual({
      '198.51.100.7': { list: 'whitelist', cidr: '198.51.100.0/29' },
      '198.51.100.8': { list: 'blacklist', cidr: '198.51.100.8/32' },
    });
    const top = (await app.request('GET', '/api/v1/overview')).json.data.operations.topDenials;
    expect(top.find((d: { ip: string }) => d.ip === '198.51.100.7').listed).toEqual({
      list: 'whitelist',
      cidr: '198.51.100.0/29',
    });
  });
});
