import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

// The catalog URL is fetched through the outbound guard, which refuses the loopback and plain HTTP: the download
// itself is replaced here, the guard has its own tests.
const remote = vi.hoisted(() => ({ fetch: vi.fn<(url: string) => Promise<string>>() }));
vi.mock('../../src/services/threatFeedSync.service.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/services/threatFeedSync.service.ts')>()),
  fetchFeedText: (url: string) => remote.fetch(url),
}));

describe('threat feed catalog', () => {
  let app: TestApp;
  let redis: typeof import('../../src/config/redis.ts').default;
  let env: typeof import('../../src/config/env.ts');
  let settings: typeof import('../../src/services/settings.service.ts');

  beforeAll(async () => {
    app = await startTestApp('feed_catalog');
    ({ default: redis } = await import('../../src/config/redis.ts'));
    env = await import('../../src/config/env.ts');
    settings = await import('../../src/services/settings.service.ts');
  });
  afterAll(async () => {
    await settings.stopSettingsSync();
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
    await settings.loadSettings();
    remote.fetch.mockReset();
    // The default catalog URL is the public repository: these tests use the bundled catalog unless they set one.
    await app.request('PUT', '/api/v1/settings', { body: { values: { 'network.threatFeedCatalogUrl': '' } } });
  });

  const catalog = () => app.request('GET', '/api/v1/threat-feeds/catalog');
  const statuses = async () =>
    Object.fromEntries(
      (await catalog()).json.data.entries.map((e: { name: string; status: string }) => [e.name, e.status])
    );

  async function withEnv(vars: Record<string, string>, run: () => Promise<void>) {
    Object.assign(process.env, vars);
    env._resetConfigForTests();
    try {
      await run();
    } finally {
      for (const name of Object.keys(vars)) delete process.env[name];
      env._resetConfigForTests();
    }
  }

  test('nothing is added on its own; the bundled catalog is offered', async () => {
    expect((await app.request('GET', '/api/v1/threat-feeds')).json.data).toEqual([]);
    const res = await catalog();
    expect(res.status).toBe(200);
    expect(res.json.data).toMatchObject({ origin: 'builtin', revision: '2026-10-27', url: null, remoteError: null });
    expect(res.json.data.entries.map((e: { name: string }) => e.name)).toEqual([
      'blocklist.de',
      'blocklist.de_ssh',
      'bruteforceblocker',
      'abuseipdb_s100_30d',
      'firehol_level1',
      'emerging_threats',
      'emerging_threats_compromised',
      'cins_army',
      'binary_defense',
      'tor_exits',
      'spamhaus_drop',
    ]);
    expect(new Set(Object.values(await statuses()))).toEqual(new Set(['available']));

    const { token } = await app.credential(['ips:read', 'ips:write']);
    expect((await app.request('GET', '/api/v1/threat-feeds/catalog', { key: token })).status).toBe(403);
  });

  test('adds the chosen sources, flags the changed ones and applies the catalog without touching activation', async () => {
    const applied = await app.request('POST', '/api/v1/threat-feeds/catalog/apply', {
      body: { names: ['blocklist.de', 'spamhaus_drop'] },
    });
    expect(applied.json.data).toEqual({ created: ['blocklist.de', 'spamhaus_drop'], updated: [], unchanged: [] });
    const sources = (await app.request('GET', '/api/v1/threat-feeds')).json.data;
    expect(sources.find((s: { name: string }) => s.name === 'spamhaus_drop')).toMatchObject({
      url: 'https://www.spamhaus.org/drop/drop.txt',
      commentPrefix: ';',
      list: 'blacklist',
      active: true,
    });
    expect(await statuses()).toMatchObject({ 'blocklist.de': 'installed', cins_army: 'available' });

    // Changed by an administrator, then disabled: flagged, never changed by the catalog on its own.
    const blocklist = sources.find((s: { name: string }) => s.name === 'blocklist.de');
    await app.request('PUT', `/api/v1/threat-feeds/${blocklist._id}`, {
      body: { url: 'https://mirror.example/ipblocklist.txt', active: false },
    });
    expect((await statuses())['blocklist.de']).toBe('update');

    const again = await app.request('POST', '/api/v1/threat-feeds/catalog/apply', {
      body: { names: ['blocklist.de', 'spamhaus_drop'] },
    });
    expect(again.json.data).toEqual({ created: [], updated: ['blocklist.de'], unchanged: ['spamhaus_drop'] });
    const updated = (await app.request('GET', '/api/v1/threat-feeds')).json.data.find(
      (s: { name: string }) => s.name === 'blocklist.de'
    );
    expect(updated).toMatchObject({ url: 'https://lists.blocklist.de/lists/all.txt', active: false });

    const audit = (await app.request('GET', '/api/v1/audit?action=threat_feed.catalog')).json.data;
    expect(audit.map((e: { action: string }) => e.action).sort()).toEqual([
      'threat_feed.catalog_add',
      'threat_feed.catalog_update',
    ]);

    const unknown = await app.request('POST', '/api/v1/threat-feeds/catalog/apply', { body: { names: ['nope'] } });
    expect(unknown.status).toBe(400);
    expect(unknown.json.code).toBe('threat_feed.not_in_catalog');
  });

  test('a source deleted by an administrator stays deleted', async () => {
    await app.request('POST', '/api/v1/threat-feeds/catalog/apply', { body: { names: ['cins_army'] } });
    const [source] = (await app.request('GET', '/api/v1/threat-feeds')).json.data;
    await app.request('DELETE', `/api/v1/threat-feeds/${source._id}`);
    const { prepareFirstRun } = await import('../../src/services/user.service.ts');
    await prepareFirstRun(); // what a restart does
    expect((await app.request('GET', '/api/v1/threat-feeds')).json.data).toEqual([]);
  });

  test('the first-run setup adds the catalog only when asked', async () => {
    const setup = async (addThreatFeeds?: boolean) => {
      const setupCode = await redis.get('hipe:setup-code');
      return app.request('POST', '/api/v1/auth/setup', {
        key: null,
        body: { setupCode, username: 'admin', password: 'correct horse battery', addThreatFeeds },
      });
    };
    await app.request('GET', '/api/v1/auth/status', { key: null }); // writes the setup code
    expect((await setup()).status).toBe(201);
    expect((await app.request('GET', '/api/v1/threat-feeds')).json.data).toEqual([]);

    await app.reset();
    await app.request('GET', '/api/v1/auth/status', { key: null });
    expect((await setup(true)).status).toBe(201);
    expect((await app.request('GET', '/api/v1/threat-feeds')).json.data).toHaveLength(11);
  });

  test('HIPE_INIT_THREAT_FEEDS=default adds the catalog while no account exists', async () => {
    const { prepareFirstRun } = await import('../../src/services/user.service.ts');
    await withEnv({ HIPE_INIT_THREAT_FEEDS: 'default' }, async () => {
      await prepareFirstRun();
      expect((await app.request('GET', '/api/v1/threat-feeds')).json.data).toHaveLength(11);
    });
  });

  test('HIPE_THREAT_FEEDS (or _FILE) replaces the catalog', async () => {
    const file = {
      version: 1,
      sources: [{ name: 'internal', url: 'https://feeds.example/bad.txt', format: 'plain', category: 'scanner' }],
    };
    await withEnv({ HIPE_THREAT_FEEDS: JSON.stringify(file), HIPE_INIT_THREAT_FEEDS: 'default' }, async () => {
      const res = await catalog();
      expect(res.json.data.origin).toBe('file');
      expect(res.json.data.entries).toEqual([{ ...file.sources[0], status: 'available', unsupportedReason: null }]);
      const { prepareFirstRun } = await import('../../src/services/user.service.ts');
      await prepareFirstRun();
      const sources = (await app.request('GET', '/api/v1/threat-feeds')).json.data;
      expect(sources.map((s: { name: string }) => s.name)).toEqual(['internal']);
    });
  });

  test('the catalog URL is downloaded, cached, and replaced by the bundled catalog when unreadable', async () => {
    const url = 'https://catalog.example/v1/threat-feeds.json';
    const file = {
      version: 1,
      revision: '2026-11-02',
      sources: [{ name: 'newfeed', url: 'https://feeds.example/new.txt', format: 'plain', category: 'malware' }],
    };
    remote.fetch.mockResolvedValue(JSON.stringify(file));
    await app.request('PUT', '/api/v1/settings', { body: { values: { 'network.threatFeedCatalogUrl': url } } });

    const first = await catalog();
    expect(first.json.data).toMatchObject({ origin: 'remote', revision: '2026-11-02', url, remoteError: null });
    expect(first.json.data.entries.map((e: { name: string }) => e.name)).toEqual(['newfeed']);
    await catalog();
    expect(remote.fetch).toHaveBeenCalledTimes(1); // cached
    await app.request('GET', '/api/v1/threat-feeds/catalog?refresh=true');
    expect(remote.fetch).toHaveBeenCalledTimes(2);

    remote.fetch.mockResolvedValue('{"version": 1, "sources": []}');
    const broken = await app.request('GET', '/api/v1/threat-feeds/catalog?refresh=true');
    expect(broken.json.data).toMatchObject({ origin: 'builtin', url });
    expect(broken.json.data.remoteError).toMatch(/invalid catalog/);
    expect(broken.json.data.entries).toHaveLength(11);

    // A new structure is published at another path: an instance never reads a version it does not know.
    remote.fetch.mockResolvedValue(JSON.stringify({ ...file, version: 2 }));
    const newer = await app.request('GET', '/api/v1/threat-feeds/catalog?refresh=true');
    expect(newer.json.data).toMatchObject({ origin: 'builtin' });
    expect(newer.json.data.remoteError).toMatch(/catalog version 2 is not supported/);

    const plainHttp = await app.request('PUT', '/api/v1/settings', {
      body: { values: { 'network.threatFeedCatalogUrl': 'http://catalog.example/feeds.json' } },
    });
    expect(plainHttp.status).toBe(400);
  });

  test('sources made for a newer HiPe are shown as unsupported, the others stay usable', async () => {
    const file = {
      version: 1,
      sources: [
        { name: 'today', url: 'https://feeds.example/a.txt', format: 'plain', category: 'malware' },
        { name: 'csvfeed', url: 'https://feeds.example/b.csv', format: 'csv', category: 'malware', column: 2 },
        { name: 'iotfeed', url: 'https://feeds.example/c.txt', format: 'plain', category: 'iot' },
        {
          name: 'later',
          url: 'https://feeds.example/d.txt',
          format: 'plain',
          category: 'spam',
          minHipeVersion: '99.0.0',
        },
        { name: 'now', url: 'https://feeds.example/e.txt', format: 'plain', category: 'spam', minHipeVersion: '2.0.0' },
      ],
    };
    remote.fetch.mockResolvedValue(JSON.stringify(file));
    await app.request('PUT', '/api/v1/settings', {
      body: { values: { 'network.threatFeedCatalogUrl': 'https://catalog.example/v1/threat-feeds.json' } },
    });

    const res = await catalog();
    expect(res.json.data.remoteError).toBeNull();
    const byName = Object.fromEntries(
      res.json.data.entries.map((e: { name: string; status: string; unsupportedReason: string | null }) => [e.name, e])
    );
    expect(byName.today).toMatchObject({ status: 'available', unsupportedReason: null });
    expect(byName.now).toMatchObject({ status: 'available', unsupportedReason: null });
    expect(byName.csvfeed).toMatchObject({ status: 'unsupported', format: 'csv', url: 'https://feeds.example/b.csv' });
    expect(byName.csvfeed.unsupportedReason).toMatch(/^format "csv" is not supported by HiPe /);
    expect(byName.iotfeed.unsupportedReason).toMatch(/^category "iot" is not supported/);
    expect(byName.later).toMatchObject({ status: 'unsupported', unsupportedReason: 'needs HiPe 99.0.0 or later' });

    const refused = await app.request('POST', '/api/v1/threat-feeds/catalog/apply', {
      body: { names: ['today', 'csvfeed'] },
    });
    expect(refused.status).toBe(400);
    expect(refused.json.code).toBe('threat_feed.unsupported');
    expect((await app.request('GET', '/api/v1/threat-feeds')).json.data).toEqual([]);

    // The first run takes what this version supports.
    const { prepareFirstRun } = await import('../../src/services/user.service.ts');
    await withEnv({ HIPE_INIT_THREAT_FEEDS: 'default' }, async () => {
      await prepareFirstRun();
    });
    const added = (await app.request('GET', '/api/v1/threat-feeds')).json.data.map((s: { name: string }) => s.name);
    expect(added.sort()).toEqual(['now', 'today']);
  });
});
