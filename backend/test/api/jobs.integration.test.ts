import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('scheduled jobs (triggered through the maintenance API)', () => {
  let app: TestApp;
  let IpEntryModel: typeof import('../../src/models/ip.model.ts').IpEntryModel;
  let ThreatFeedSourceModel: typeof import('../../src/models/threatFeedSource.model.ts').ThreatFeedSourceModel;

  beforeAll(async () => {
    app = await startTestApp('jobs');
    ({ IpEntryModel } = await import('../../src/models/ip.model.ts'));
    ({ ThreatFeedSourceModel } = await import('../../src/models/threatFeedSource.model.ts'));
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

  async function cidrs(list: string): Promise<string[]> {
    const res = await app.request('GET', `/api/v1/ips?list=${list}&limit=500`);
    return res.json.data.map((e: { cidr: string }) => e.cidr).sort();
  }

  describe('supernet', () => {
    async function runSupernet() {
      const res = await app.request('POST', '/api/v1/maintenance/supernet');
      expect(res.status, res.text).toBe(200);
      return res.json.data;
    }

    test('merges aligned siblings of the same list into their parent', async () => {
      await create('203.0.113.0/25', 'blacklist', { categories: ['spam'] });
      await create('203.0.113.128/25', 'blacklist', { categories: ['botnet'] });

      const result = await runSupernet();
      expect(result).toMatchObject({ mergesApplied: 1, entriesRemoved: 2, errors: [] });
      expect(await cidrs('blacklist')).toEqual(['203.0.113.0/24']);

      const parent = (await app.request('GET', '/api/v1/ips?search=203.0.113.0/24')).json.data[0];
      expect(parent).toMatchObject({ source: 'script', addedBy: 'supernet-job' });
      expect(parent.categories.sort()).toEqual(['botnet', 'spam']);
    });

    test('does not merge across lists', async () => {
      await create('203.0.113.0/25', 'blacklist');
      await create('203.0.113.128/25', 'greylist');
      expect((await runSupernet()).mergesApplied).toBe(0);
    });

    test('never touches RFC1918 ranges', async () => {
      await create('10.0.0.0/25', 'blacklist');
      await create('10.0.0.128/25', 'blacklist');
      expect((await runSupernet()).mergesApplied).toBe(0);
      expect(await cidrs('blacklist')).toEqual(['10.0.0.0/25', '10.0.0.128/25']);
    });

    test('skips a merge whose parent already exists in another list', async () => {
      await create('203.0.113.0/25', 'blacklist');
      await create('203.0.113.128/25', 'blacklist');
      await create('203.0.113.0/24', 'whitelist');
      const result = await runSupernet();
      expect(result).toMatchObject({ mergesApplied: 0, skipped: 1 });
      expect(await cidrs('blacklist')).toEqual(['203.0.113.0/25', '203.0.113.128/25']);
    });

    test('leaves entries managed by a connector alone', async () => {
      await create('203.0.113.0/25', 'blacklist');
      const managed = await create('203.0.113.128/25', 'blacklist');
      await IpEntryModel.updateOne(
        { _id: managed._id },
        {
          $set: {
            source: 'script',
            origins: [
              {
                kind: 'crowdsec',
                instanceId: 'i1',
                decisionUuid: 'u1',
                expiresAt: new Date(Date.now() + 3_600_000),
              },
            ],
          },
        }
      );
      expect((await runSupernet()).mergesApplied).toBe(0);
    });

    // The entries of a feed are merged within that feed only (see below); those of an unknown feed (here created
    // through the API, attributed to the caller) are left alone.
    test('does not merge feed entries of an unknown feed', async () => {
      const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
      await create('203.0.113.0/25', 'blacklist', { source: 'external_feed', expiresAt });
      await create('203.0.113.128/25', 'blacklist', { source: 'external_feed', expiresAt });
      expect((await runSupernet()).mergesApplied).toBe(0);
      expect(await cidrs('blacklist')).toEqual(['203.0.113.0/25', '203.0.113.128/25']);

      // The run report says why nothing was merged.
      const [report] = (await app.request('GET', '/api/v1/job-reports?job=supernet')).json.data;
      const detail = await app.request('GET', `/api/v1/job-reports/${report._id}`);
      const line = '[blacklist IPv4] 2 active entries, 0 eligible (left out: 2 from threat feeds), 0 merges possible';
      expect(detail.json.data.lines.some((l: string) => l.endsWith(line))).toBe(true);
    });
  });

  describe('supernet and threat feeds', () => {
    const expiresAt = () => new Date(Date.now() + 3_600_000).toISOString();

    async function createFeedEntry(value: string, feed: string, expires = expiresAt()) {
      const entry = await create(value, 'blacklist', { source: 'external_feed', expiresAt: expires });
      await IpEntryModel.updateOne({ _id: entry._id }, { $set: { addedBy: `threat-feed:${feed}` } });
    }

    async function runSupernet() {
      const res = await app.request('POST', '/api/v1/maintenance/supernet');
      expect(res.status, res.text).toBe(200);
      return res.json.data;
    }

    test('merges the entries of one feed into a parent that stays an entry of that feed', async () => {
      const later = new Date(Date.now() + 7_200_000).toISOString();
      await createFeedEntry('203.0.113.0/25', 'feed-a');
      await createFeedEntry('203.0.113.128/25', 'feed-a', later);

      expect(await runSupernet()).toMatchObject({ mergesApplied: 1, entriesRemoved: 2, errors: [] });
      expect(await cidrs('blacklist')).toEqual(['203.0.113.0/24']);
      const parent = await IpEntryModel.findOne({ cidr: '203.0.113.0/24' }).lean();
      expect(parent).toMatchObject({ source: 'external_feed', addedBy: 'threat-feed:feed-a' });
      expect(parent?.expiresAt?.toISOString()).toBe(later);
    });

    test('never merges entries of two different feeds', async () => {
      await createFeedEntry('203.0.113.0/25', 'feed-a');
      await createFeedEntry('203.0.113.128/25', 'feed-b');
      expect((await runSupernet()).mergesApplied).toBe(0);
      expect(await cidrs('blacklist')).toEqual(['203.0.113.0/25', '203.0.113.128/25']);
    });

    test('keeps a feed parent that already exists a feed entry, without making it manual', async () => {
      await createFeedEntry('203.0.113.0/24', 'feed-a');
      await createFeedEntry('203.0.113.0/25', 'feed-a');
      await createFeedEntry('203.0.113.128/25', 'feed-a');
      expect(await runSupernet()).toMatchObject({ mergesApplied: 1, entriesRemoved: 2, errors: [] });
      const parent = await IpEntryModel.findOne({ cidr: '203.0.113.0/24' }).lean();
      expect(parent).toMatchObject({ source: 'external_feed', addedBy: 'threat-feed:feed-a' });
      expect(parent?.expiresAt).toBeTruthy();
    });
  });

  describe('threat feed sync', () => {
    let feedServer: http.Server;
    let feedBody = '';
    let feedUrl = '';

    beforeAll(async () => {
      feedServer = http.createServer((req, res) => {
        if (req.url === '/moved') res.writeHead(302, { location: '/feed.txt' }).end();
        else res.writeHead(200, { 'content-type': 'text/plain' }).end(feedBody);
      });
      await new Promise<void>((resolve) => feedServer.listen(0, '127.0.0.1', () => resolve()));
      feedUrl = `http://127.0.0.1:${(feedServer.address() as AddressInfo).port}/feed.txt`;
    });
    afterAll(async () => {
      await new Promise<void>((resolve) => feedServer.close(() => resolve()));
    });

    // The test feed server listens on 127.0.0.1, which the outbound guard refuses unless an administrator allows it.
    async function allowLoopback(hosts: string[] = ['127.0.0.1']) {
      const res = await app.request('PUT', '/api/v1/settings', {
        body: { values: { 'network.allowedPrivateHosts': hosts } },
      });
      expect(res.status, res.text).toBe(200);
    }
    beforeEach(async () => {
      await allowLoopback();
    });

    async function addSource() {
      return ThreatFeedSourceModel.create({
        name: 'test-feed',
        url: feedUrl,
        format: 'plain',
        commentPrefix: '#',
        category: 'spam',
        list: 'blacklist',
        active: true,
      });
    }

    async function sync(id: string) {
      const res = await app.request('POST', `/api/v1/maintenance/threat-feeds/sync/${id}`);
      expect(res.status, res.text).toBe(200);
      return res.json.data;
    }

    test('imports new entries and skips private, invalid, existing and covered ones', async () => {
      await create('203.0.113.5', 'whitelist'); // existing manual entry: never touched
      await create('192.0.2.0/24', 'whitelist'); // covers 192.0.2.1
      feedBody = ['# test feed', '192.0.2.1', '198.51.100.0/24', '10.1.2.3', 'garbage', '203.0.113.5'].join('\n');
      const source = await addSource();

      const summary = await sync(String(source._id));
      expect(summary).toMatchObject({
        name: 'test-feed',
        fetched: 5,
        created: 1,
        refreshed: 0,
        skippedExisting: 1,
        skippedInvalid: 1,
        skippedRfc1918: 1,
        skippedCovered: 1,
      });

      const imported = (await app.request('GET', '/api/v1/ips?search=198.51.100.0/24')).json.data[0];
      expect(imported).toMatchObject({
        cidr: '198.51.100.0/24',
        list: 'blacklist',
        source: 'external_feed',
        categories: ['spam'],
        addedBy: 'threat-feed:test-feed',
      });
      expect(new Date(imported.expiresAt).getTime()).toBeGreaterThan(Date.now());
      expect((await app.request('GET', '/api/v1/ips?search=203.0.113.5')).json.data[0].list).toBe('whitelist');
    });

    test('a second sync refreshes the expiry of entries still listed', async () => {
      feedBody = '198.51.100.0/24';
      const source = await addSource();
      await sync(String(source._id));
      const first = await IpEntryModel.findOne({ cidr: '198.51.100.0/24' }).lean();

      await new Promise((resolve) => setTimeout(resolve, 20));
      const summary = await sync(String(source._id));
      expect(summary).toMatchObject({ created: 0, refreshed: 1 });
      const second = await IpEntryModel.findOne({ cidr: '198.51.100.0/24' }).lean();
      expect(new Date(second?.expiresAt ?? 0).getTime()).toBeGreaterThan(new Date(first?.expiresAt ?? 0).getTime());
    });

    // The supernet job turns two listed entries into their parent: the sync must keep that parent alive, and must not
    // import the children again (they are covered by it).
    test('refreshes a parent merged by the supernet job and does not import its children again', async () => {
      feedBody = '203.0.113.0/25\n203.0.113.128/25';
      const source = await addSource();
      expect(await sync(String(source._id))).toMatchObject({ created: 2 });

      const run = await app.request('POST', '/api/v1/maintenance/supernet');
      expect(run.json.data).toMatchObject({ mergesApplied: 1, entriesRemoved: 2 });
      const soon = new Date(Date.now() + 60_000);
      await IpEntryModel.updateOne({ cidr: '203.0.113.0/24' }, { $set: { expiresAt: soon } });

      const summary = await sync(String(source._id));
      expect(summary).toMatchObject({ created: 0, refreshed: 1 });
      expect(await cidrs('blacklist')).toEqual(['203.0.113.0/24']);
      const parent = await IpEntryModel.findOne({ cidr: '203.0.113.0/24' }).lean();
      expect(new Date(parent?.expiresAt ?? 0).getTime()).toBeGreaterThan(soon.getTime());
    });

    test('lets a merged parent expire once its addresses leave the feed', async () => {
      feedBody = '203.0.113.0/25\n203.0.113.128/25';
      const source = await addSource();
      await sync(String(source._id));
      await app.request('POST', '/api/v1/maintenance/supernet');
      const soon = new Date(Date.now() + 60_000);
      await IpEntryModel.updateOne({ cidr: '203.0.113.0/24' }, { $set: { expiresAt: soon } });

      feedBody = '203.0.113.0/25'; // half of it is gone
      const summary = await sync(String(source._id));
      expect(summary.refreshed).toBe(0);
      const parent = await IpEntryModel.findOne({ cidr: '203.0.113.0/24' }).lean();
      expect(new Date(parent?.expiresAt ?? 0).getTime()).toBe(soon.getTime());
    });

    test('a failing source is reported, not thrown', async () => {
      const source = await ThreatFeedSourceModel.create({
        name: 'unreachable',
        url: 'http://127.0.0.1:9/feed.txt',
        format: 'plain',
        category: 'spam',
      });
      const summary = await sync(String(source._id));
      expect(summary.created).toBe(0);
      expect(summary.error).toBeTruthy();
    });

    test('feed downloads go through the outbound network guard', async () => {
      await allowLoopback([]);
      feedBody = '198.51.100.0/24';
      const source = await addSource();
      const summary = await sync(String(source._id));
      expect(summary.created).toBe(0);
      expect(summary.error).toMatch(/Private address not allowed/);
    });

    test('redirects are followed, each hop being checked', async () => {
      feedBody = '198.51.100.0/24';
      const source = await ThreatFeedSourceModel.create({
        name: 'moved-feed',
        url: feedUrl.replace('/feed.txt', '/moved'),
        format: 'plain',
        category: 'spam',
      });
      expect((await sync(String(source._id))).created).toBe(1);
    });

    test('imported entries have a history line attributed to their source', async () => {
      feedBody = '198.51.100.0/24';
      const source = await addSource();
      await sync(String(source._id));
      const entry = (await app.request('GET', '/api/v1/ips?search=198.51.100.0/24')).json.data[0];
      const history = await app.request('GET', `/api/v1/history/${entry._id}`);
      expect(history.json.data[0]).toMatchObject({
        action: 'create',
        performedBy: 'threat-feed:test-feed',
        actorKind: 'connector',
      });
    });
  });
});
