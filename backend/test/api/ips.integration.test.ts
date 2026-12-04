import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('IP entries API', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startTestApp('ips');
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  async function create(value: string, list = 'blacklist', extra: Record<string, unknown> = {}) {
    const res = await app.request('POST', '/api/v1/ips', { body: { value, list, source: 'manual', ...extra } });
    expect(res.status, res.text).toBe(201);
    return res.json.data;
  }

  async function lookup(ip: string) {
    const res = await app.request('GET', `/api/v1/ips/lookup/${encodeURIComponent(ip)}`);
    expect(res.status).toBe(200);
    return res.json.data;
  }

  describe('create / read / update / delete', () => {
    test('stores a single IP as a normalised /32 with its bounds', async () => {
      const entry = await create('192.0.2.7', 'blacklist', { categories: ['spam'], notes: 'n' });
      expect(entry).toMatchObject({
        cidr: '192.0.2.7/32',
        prefixLength: 32,
        version: 4,
        list: 'blacklist',
        source: 'manual',
        categories: ['spam'],
        notes: 'n',
        active: true,
      });

      const read = await app.request('GET', `/api/v1/ips/${entry._id}`);
      expect(read.status).toBe(200);
      expect(read.json.data.cidr).toBe('192.0.2.7/32');
    });

    test('normalises a CIDR to its network address', async () => {
      expect((await create('198.51.100.77/24')).cidr).toBe('198.51.100.0/24');
    });

    test('rejects an invalid value with 400 and a duplicate CIDR with 409', async () => {
      const invalid = await app.request('POST', '/api/v1/ips', {
        body: { value: 'not-an-ip', list: 'blacklist', source: 'manual' },
      });
      expect(invalid.status).toBe(400);

      await create('192.0.2.0/24');
      const dup = await app.request('POST', '/api/v1/ips', {
        body: { value: '192.0.2.99/24', list: 'whitelist', source: 'manual' },
      });
      expect(dup.status).toBe(409);
    });

    test('rejects an unknown list', async () => {
      const res = await app.request('POST', '/api/v1/ips', {
        body: { value: '192.0.2.1', list: 'pinklist', source: 'manual' },
      });
      expect(res.status).toBe(400);
    });

    test('updates only the allowed fields', async () => {
      const entry = await create('192.0.2.7');
      const res = await app.request('PUT', `/api/v1/ips/${entry._id}`, {
        body: { list: 'greylist', notes: 'moved', cidr: '10.0.0.0/8', source: 'script' },
      });
      expect(res.status).toBe(200);
      expect(res.json.data).toMatchObject({ list: 'greylist', notes: 'moved', cidr: '192.0.2.7/32', source: 'manual' });
    });

    test('deletes an entry, then 404', async () => {
      const entry = await create('192.0.2.7');
      expect((await app.request('DELETE', `/api/v1/ips/${entry._id}`)).status).toBe(204);
      expect((await app.request('GET', `/api/v1/ips/${entry._id}`)).status).toBe(404);
      expect((await app.request('DELETE', `/api/v1/ips/${entry._id}`)).status).toBe(404);
    });

    test('a malformed id is a 400', async () => {
      expect((await app.request('GET', '/api/v1/ips/123')).status).toBe(400);
    });
  });

  describe('history', () => {
    test('records create, update and delete, newest first', async () => {
      const entry = await create('192.0.2.7');
      await app.request('PUT', `/api/v1/ips/${entry._id}`, { body: { list: 'greylist' } });
      await app.request('PUT', `/api/v1/ips/${entry._id}`, { body: { list: 'greylist' } }); // no change: no row
      await app.request('DELETE', `/api/v1/ips/${entry._id}`);

      const res = await app.request('GET', `/api/v1/history/${entry._id}`);
      expect(res.status).toBe(200);
      expect(res.json.data.map((h: { action: string }) => h.action)).toEqual(['delete', 'update', 'create']);
      expect(res.json.data[1].changes).toEqual({ list: { before: 'blacklist', after: 'greylist' } });
      expect(res.json.data[1].performedBy).toBe('root');
    });

    test('every change is attributed to the authenticated caller, with its kind', async () => {
      const entry = await create('192.0.2.7');
      expect(entry.addedBy).toBe('root');
      const history = await app.request('GET', `/api/v1/history/${entry._id}`);
      expect(history.json.data[0]).toMatchObject({ action: 'create', performedBy: 'root', actorKind: 'root' });
    });

    test('an API credential is the author of its changes; a client cannot claim another author', async () => {
      const { token: key } = await app.credential(['ips:read', 'ips:write'], 'ansible');
      const res = await app.request('POST', '/api/v1/ips', {
        key,
        body: { value: '192.0.2.8', list: 'blacklist', source: 'manual', addedBy: 'someone-else' },
      });
      expect(res.json.data.addedBy).toBe('ansible');
      await app.request('PUT', `/api/v1/ips/${res.json.data._id}`, { key, body: { notes: 'x' } });
      const history = await app.request('GET', `/api/v1/history/${res.json.data._id}`);
      expect(
        history.json.data.map((h: { performedBy: string; actorKind: string }) => [h.performedBy, h.actorKind])
      ).toEqual([
        ['ansible', 'credential'],
        ['ansible', 'credential'],
      ]);
    });
  });

  describe('list, filters and search', () => {
    beforeEach(async () => {
      await create('192.0.2.0/24', 'whitelist');
      await create('192.0.2.50', 'blacklist', { categories: ['spam'] });
      await create('198.51.100.0/24', 'greylist');
      await create('2001:db8::/32', 'blacklist');
    });

    test('paginates with totals', async () => {
      const res = await app.request('GET', '/api/v1/ips?limit=2&page=1');
      expect(res.json.pagination).toEqual({ page: 1, limit: 2, total: 4, totalPages: 2 });
      expect(res.json.data).toHaveLength(2);
    });

    test('filters by list, version and category', async () => {
      const byList = await app.request('GET', '/api/v1/ips?list=blacklist');
      expect(byList.json.data.map((e: { cidr: string }) => e.cidr).sort()).toEqual(['192.0.2.50/32', '2001:db8::/32']);
      expect((await app.request('GET', '/api/v1/ips?version=6')).json.pagination.total).toBe(1);
      expect((await app.request('GET', '/api/v1/ips?category=spam')).json.data[0].cidr).toBe('192.0.2.50/32');
    });

    test('searching an IP returns every entry whose range contains it', async () => {
      const res = await app.request('GET', '/api/v1/ips?search=192.0.2.50');
      expect(res.json.data.map((e: { cidr: string }) => e.cidr).sort()).toEqual(['192.0.2.0/24', '192.0.2.50/32']);
    });

    test('searching a non-IP string is a prefix match on the CIDR', async () => {
      const res = await app.request('GET', '/api/v1/ips?search=198.51');
      expect(res.json.data.map((e: { cidr: string }) => e.cidr)).toEqual(['198.51.100.0/24']);
    });

    test('sorts newest first by default, oldest first on demand', async () => {
      const newest = await app.request('GET', '/api/v1/ips');
      const oldest = await app.request('GET', '/api/v1/ips?sort=oldest');
      expect(newest.json.data[0].cidr).toBe('2001:db8::/32');
      expect(oldest.json.data[0].cidr).toBe('192.0.2.0/24');
    });

    test('sorts by address: numeric, IPv4 before IPv6, the wider range first', async () => {
      await create('9.9.9.9', 'blacklist'); // "9" > "1" as text, but 9.9.9.9 < 192.0.2.0 as a number
      const cidrs = async (sort: string) =>
        (await app.request('GET', `/api/v1/ips?sort=${sort}`)).json.data.map((e: { cidr: string }) => e.cidr);
      const ascending = ['9.9.9.9/32', '192.0.2.0/24', '192.0.2.50/32', '198.51.100.0/24', '2001:db8::/32'];
      expect(await cidrs('ip_asc')).toEqual(ascending);
      expect(await cidrs('ip_desc')).toEqual([...ascending].reverse());
    });
  });

  describe('bulk update', () => {
    test('changes the list of selected ids and records history', async () => {
      const a = await create('192.0.2.1');
      const b = await create('192.0.2.2');
      const res = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { ids: [a._id, b._id], changes: { list: 'greylist' } },
      });
      expect(res.status).toBe(200);
      expect(res.json.data).toMatchObject({ matched: 2, modified: 2, unchanged: 0, promotedToManual: 0, errors: [] });
      const history = await app.request('GET', `/api/v1/history/${a._id}`);
      expect(history.json.data[0].changes.list).toEqual({ before: 'blacklist', after: 'greylist' });
    });

    test('adds and removes categories, counting unchanged entries', async () => {
      const a = await create('192.0.2.1', 'blacklist', { categories: ['spam'] });
      const b = await create('192.0.2.2', 'blacklist', { categories: ['botnet'] });
      const add = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { ids: [a._id, b._id], changes: { categories: { mode: 'add', values: ['spam'] } } },
      });
      expect(add.json.data).toMatchObject({ modified: 1, unchanged: 1 });

      const remove = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { ids: [a._id, b._id], changes: { categories: { mode: 'remove', values: ['spam'] } } },
      });
      expect(remove.json.data.modified).toBe(2);
      expect((await app.request('GET', `/api/v1/ips/${b._id}`)).json.data.categories).toEqual(['botnet']);
    });

    test('disables and enables entries, records history and refreshes lookups', async () => {
      const a = await create('192.0.2.1', 'whitelist');
      const b = await create('192.0.2.2', 'whitelist');
      const covered = async () => {
        const res = (await app.request('GET', '/api/v1/ips/lookup/192.0.2.1')).json.data;
        return res.matched === true && res.entry?.active === true;
      };
      expect(await covered()).toBe(true); // cached now

      const off = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { ids: [a._id, b._id], changes: { active: false } },
      });
      expect(off.json.data).toMatchObject({ matched: 2, modified: 2, unchanged: 0 });
      expect((await app.request('GET', `/api/v1/ips/${a._id}`)).json.data.active).toBe(false);
      expect(await covered()).toBe(false); // the cache was invalidated
      const history = await app.request('GET', `/api/v1/history/${a._id}`);
      expect(history.json.data[0].changes.active).toEqual({ before: true, after: false });

      const on = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { ids: [a._id, b._id], changes: { active: true } },
      });
      expect(on.json.data.modified).toBe(2);
      expect(await covered()).toBe(true);
    });

    test('targets every entry matching the filters', async () => {
      await create('192.0.2.1', 'blacklist');
      await create('192.0.2.2', 'blacklist');
      await create('192.0.2.3', 'whitelist');
      const res = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { filters: { list: 'blacklist' }, changes: { list: 'greylist' } },
      });
      expect(res.json.data.matched).toBe(2);
    });

    test('a manual change promotes a threat-feed entry to manual and clears its expiry', async () => {
      const feed = await create('192.0.2.1', 'blacklist', {
        source: 'external_feed',
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      });
      const res = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { ids: [feed._id], changes: { categories: { mode: 'add', values: ['scanner'] } } },
      });
      expect(res.json.data.promotedToManual).toBe(1);
      expect((await app.request('GET', `/api/v1/ips/${feed._id}`)).json.data).toMatchObject({
        source: 'manual',
        expiresAt: null,
      });
    });

    test('switching a threat-feed entry off and on keeps its source and expiry', async () => {
      const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
      const feed = await create('192.0.2.1', 'blacklist', { source: 'external_feed', expiresAt });
      const off = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { ids: [feed._id], changes: { active: false } },
      });
      expect(off.json.data).toMatchObject({ modified: 1, promotedToManual: 0 });
      expect((await app.request('GET', `/api/v1/ips/${feed._id}`)).json.data).toMatchObject({
        active: false,
        source: 'external_feed',
        expiresAt,
      });
    });

    test('ids and filters are mutually exclusive, and one of them is required', async () => {
      const both = await app.request('PATCH', '/api/v1/ips/bulk', {
        body: { ids: ['5f0000000000000000000000'], filters: {}, changes: { list: 'greylist' } },
      });
      expect(both.status).toBe(400);
      const none = await app.request('PATCH', '/api/v1/ips/bulk', { body: { changes: { list: 'greylist' } } });
      expect(none.status).toBe(400);
    });
  });

  describe('single update of a threat-feed entry', () => {
    test('a real change makes it manual and permanent; resending the same values does not', async () => {
      const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
      const feed = await create('192.0.2.1', 'blacklist', { source: 'external_feed', expiresAt });
      const same = await app.request('PUT', `/api/v1/ips/${feed._id}`, { body: { list: 'blacklist', notes: '' } });
      expect(same.json.data).toMatchObject({ source: 'external_feed', expiresAt });

      const changed = await app.request('PUT', `/api/v1/ips/${feed._id}`, { body: { list: 'greylist' } });
      expect(changed.json.data).toMatchObject({ source: 'manual', expiresAt: null, list: 'greylist' });
    });

    test('switching it off and on keeps its source and expiry', async () => {
      const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
      const feed = await create('192.0.2.1', 'blacklist', { source: 'external_feed', expiresAt });
      const off = await app.request('PUT', `/api/v1/ips/${feed._id}`, { body: { active: false } });
      expect(off.json.data).toMatchObject({ active: false, source: 'external_feed', expiresAt });
      const on = await app.request('PUT', `/api/v1/ips/${feed._id}`, { body: { active: true } });
      expect(on.json.data).toMatchObject({ active: true, source: 'external_feed', expiresAt });
    });
  });

  describe('bulk delete', () => {
    test('deletes the selected ids, records a deletion each, and forgets cached lookups', async () => {
      const a = await create('192.0.2.1');
      const b = await create('192.0.2.2');
      const kept = await create('192.0.2.3');
      expect((await app.request('GET', '/api/v1/ips/lookup/192.0.2.1')).json.data.matched).toBe(true);

      const res = await app.request('POST', '/api/v1/ips/bulk-delete', { body: { ids: [a._id, b._id] } });
      expect(res.json.data).toEqual({ deleted: 2 });
      expect((await app.request('GET', '/api/v1/ips/lookup/192.0.2.1')).json.data.matched).toBe(false);
      expect((await app.request('GET', `/api/v1/ips/${kept._id}`)).status).toBe(200);
      const history = await app.request('GET', `/api/v1/history/${a._id}`);
      expect(history.json.data[0]).toMatchObject({ action: 'delete', performedBy: 'root' });
    });

    test('targets every entry matching the filters; needs ips:write', async () => {
      await create('192.0.2.1', 'blacklist');
      await create('192.0.2.2', 'whitelist');
      const { token } = await app.credential(['ips:read']);
      const refused = await app.request('POST', '/api/v1/ips/bulk-delete', {
        key: token,
        body: { filters: { list: 'blacklist' } },
      });
      expect(refused.status).toBe(403);
      const res = await app.request('POST', '/api/v1/ips/bulk-delete', { body: { filters: { list: 'blacklist' } } });
      expect(res.json.data.deleted).toBe(1);
      expect((await app.request('GET', '/api/v1/ips')).json.pagination.total).toBe(1);
    });
  });

  describe('lookup (longest prefix match)', () => {
    test('the most specific active range wins', async () => {
      await create('192.0.2.0/24', 'whitelist');
      await create('192.0.2.50', 'blacklist');

      expect(await lookup('192.0.2.10')).toMatchObject({
        matched: true,
        entry: { cidr: '192.0.2.0/24', list: 'whitelist' },
      });
      expect(await lookup('192.0.2.50')).toMatchObject({
        matched: true,
        entry: { cidr: '192.0.2.50/32', list: 'blacklist' },
      });
      expect(await lookup('203.0.113.1')).toEqual({ ip: '203.0.113.1', matched: false, geo: null }); // geo: no GeoIP data here
    });

    test('inactive entries are ignored', async () => {
      await create('192.0.2.0/24', 'whitelist');
      const specific = await create('192.0.2.50', 'blacklist');
      await app.request('PUT', `/api/v1/ips/${specific._id}`, { body: { active: false } });
      expect((await lookup('192.0.2.50')).entry.list).toBe('whitelist');
    });

    test('a CIDR is matched by the most specific entry covering all of it', async () => {
      await create('192.0.2.0/24', 'whitelist');
      await create('192.0.2.128/25', 'blacklist');

      expect(await lookup('192.0.2.0/25')).toMatchObject({ matched: true, entry: { cidr: '192.0.2.0/24' } });
      expect(await lookup('192.0.2.128/26')).toMatchObject({ matched: true, entry: { cidr: '192.0.2.128/25' } });
      expect((await lookup('192.0.0.0/16')).matched).toBe(false); // wider than any entry
    });

    test('works for IPv6', async () => {
      await create('2001:db8::/32', 'blacklist');
      expect((await lookup('2001:db8::abcd')).matched).toBe(true);
      expect((await lookup('2001:db9::1')).matched).toBe(false);
    });

    test('a cached result is invalidated by any write', async () => {
      expect((await lookup('192.0.2.10')).matched).toBe(false); // now cached
      await create('192.0.2.0/24', 'whitelist');
      expect((await lookup('192.0.2.10')).matched).toBe(true);
    });

    test('an invalid IP is a 400', async () => {
      expect((await app.request('GET', '/api/v1/ips/lookup/not-an-ip')).status).toBe(400);
    });

    test('an expired entry never matches, even before the TTL monitor removes it', async () => {
      await create('192.0.2.0/24', 'whitelist', { expiresAt: new Date(Date.now() - 60_000).toISOString() });
      expect((await lookup('192.0.2.10')).matched).toBe(false);
    });

    test('a cached result does not outlive the entry it holds', async () => {
      await create('192.0.2.0/24', 'whitelist', { expiresAt: new Date(Date.now() + 2_000).toISOString() });
      expect((await lookup('192.0.2.10')).matched).toBe(true); // cached for at most ~2 s
      await new Promise((resolve) => setTimeout(resolve, 2_500));
      expect((await lookup('192.0.2.10')).matched).toBe(false);
    });
  });
});
