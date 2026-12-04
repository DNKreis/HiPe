import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { CreateCrowdSecInstanceInput } from '@hipe/shared/types/crowdsec.types.ts';
import mongoose from 'mongoose';
import { afterAll, beforeAll, beforeEach, describe, test } from 'vitest';
import { ROOT_ACTOR } from '../../auth/actor.ts';
import { AppError } from '../../errors.ts';

// Allowlists against real MongoDB and Redis (see test/containers.ts), a fake LAPI (/v1/allowlists, shapes of v1.8.2)
// and a fake relay mounted under /relay on the same server.
const MONGO = process.env.TEST_MONGO_URI ?? '';
process.env.HIPE_REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6380';
process.env.HIPE_SECRET_PASSPHRASE = 'allowlist integration test passphrase';

const RELAY_TOKEN = 'relay-token-for-the-integration-test-0123';
const NEVER = '0001-01-01T00:00:00.000Z';

interface RelayCall {
  path: string;
  auth: string | undefined;
  body: Record<string, unknown>;
}

describe.skipIf(!MONGO)('CrowdSec allowlists (real MongoDB + Redis, fake LAPI and relay)', () => {
  let svc: typeof import('./allowlist.service.ts');
  let instances: typeof import('./instance.service.ts');
  let settings: typeof import('../settings.service.ts');
  let vault: typeof import('../secrets/vault.service.ts');
  let IpEntryModel: typeof import('../../models/ip.model.ts').IpEntryModel;
  let CrowdSecInstanceModel: typeof import('../../models/crowdSecInstance.model.ts').CrowdSecInstanceModel;

  let fake: http.Server;
  let base: string;
  let lists: unknown[] = [];
  let relayCalls: RelayCall[] = [];
  let relayAnswer: { status: number; body: unknown } = { status: 200, body: { ok: true } };

  beforeAll(async () => {
    await mongoose.connect(MONGO, { dbName: `hipe_allowlists_${Date.now()}` });
    svc = await import('./allowlist.service.ts');
    instances = await import('./instance.service.ts');
    settings = await import('../settings.service.ts');
    vault = await import('../secrets/vault.service.ts');
    ({ IpEntryModel } = await import('../../models/ip.model.ts'));
    ({ CrowdSecInstanceModel } = await import('../../models/crowdSecInstance.model.ts'));
    await Promise.all([
      IpEntryModel.init(),
      CrowdSecInstanceModel.init(),
      (await import('../../models/secretKeyring.model.ts')).SecretKeyringModel.init(),
      (await import('../../models/history.model.ts')).HistoryEntryModel.init(),
    ]);
    await vault.initSecretVault({ requireVault: false });

    fake = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (c) => {
        raw += c;
      });
      req.on('end', () => {
        res.setHeader('Content-Type', 'application/json');
        const url = new URL(req.url ?? '/', 'http://x');
        if (url.pathname === '/v1/watchers/login') {
          return res.end(JSON.stringify({ code: 200, token: 'jwt', expire: new Date(Date.now() + 3600_000) }));
        }
        if (url.pathname === '/v1/allowlists') {
          // A bouncer key is refused on this route by the real LAPI: only the machine JWT is accepted.
          if (req.headers.authorization !== 'Bearer jwt') return res.writeHead(401).end('{}');
          return res.end(JSON.stringify(lists));
        }
        if (url.pathname.startsWith('/relay/')) {
          relayCalls.push({
            path: url.pathname.slice('/relay'.length),
            auth: req.headers.authorization,
            body: raw ? JSON.parse(raw) : {},
          });
          return res.writeHead(relayAnswer.status).end(JSON.stringify(relayAnswer.body));
        }
        res.writeHead(404).end('{}');
      });
    });
    await new Promise<void>((r) => fake.listen(0, '127.0.0.1', () => r()));
    base = `http://127.0.0.1:${(fake.address() as AddressInfo).port}`;
    await settings.updateSettings({ 'network.allowedPrivateHosts': ['127.0.0.1'] }, ROOT_ACTOR);
  });

  afterAll(async () => {
    fake?.closeAllConnections?.();
    fake?.close();
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
    const { default: redis } = await import('../../config/redis.ts');
    redis.disconnect();
  });

  beforeEach(async () => {
    relayCalls = [];
    relayAnswer = { status: 200, body: { ok: true } };
    lists = [
      {
        name: 'hipe-whitelist',
        description: 'HiPe',
        items: [
          { value: '203.0.113.7', description: 'office', expiration: NEVER, created_at: '2026-11-18T20:34:10Z' },
          { value: '198.51.100.0/24', description: 'partner', expiration: NEVER },
          { value: '192.0.2.9', expiration: new Date(Date.now() + 3600_000).toISOString() },
          { value: '192.0.2.10', expiration: new Date(Date.now() - 60_000).toISOString() }, // expired
        ],
      },
      { name: 'console', console_managed: true, items: [{ value: '192.0.2.200', expiration: NEVER }] },
    ];
    await IpEntryModel.deleteMany({});
    await CrowdSecInstanceModel.deleteMany({});
  });

  async function makeInstance(name: string, extra: Partial<CreateCrowdSecInstanceInput> = {}) {
    const inst = await instances.createInstance(
      {
        name,
        lapiUrl: base,
        allowInsecureHttp: true,
        bouncerKey: 'bouncer-key',
        machineId: 'machine',
        machinePassword: 'pass',
        active: true,
        relayUrl: `${base}/relay`,
        relayAllowInsecureHttp: true,
        relayToken: RELAY_TOKEN,
        ...extra,
      },
      ROOT_ACTOR
    );
    assert.ok(inst._id);
    return inst as typeof inst & { _id: string };
  }

  const addEntry = (cidr: string, list: 'blacklist' | 'whitelist') => {
    const [ip, p] = cidr.split('/');
    const n = ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
    const size = 2 ** (32 - Number(p ?? 32));
    const start = Math.floor(n / size) * size;
    return IpEntryModel.create({
      cidr: `${ip}/${p ?? 32}`,
      ipStart: String(start).padStart(10, '0'),
      ipEnd: String(start + size - 1).padStart(10, '0'),
      prefixLength: Number(p ?? 32),
      version: 4,
      list,
      source: 'manual',
      active: true,
    });
  };

  async function rejects(promise: Promise<unknown>, status: number, code: string, reason?: string) {
    await assert.rejects(promise, (err: unknown) => {
      assert.ok(err instanceof AppError, String(err));
      assert.equal(err.status, status);
      assert.equal(err.code, code);
      if (reason) assert.equal(err.extensions.reason, reason);
      return true;
    });
  }

  test('lists the entries with their HiPe state; expired entries are left out', async () => {
    const inst = await makeInstance('edge');
    await addEntry('203.0.113.7', 'whitelist');
    await addEntry('198.51.100.0/16', 'whitelist'); // covers the /24
    await addEntry('192.0.2.9', 'blacklist');

    const page = await svc.listAllowlists({});
    assert.deepEqual(
      page.data.map((d) => [d.allowlist, d.value, d.hipeWhitelist, d.inHipeBlacklist, d.consoleManaged]),
      [
        ['console', '192.0.2.200', null, false, true],
        ['hipe-whitelist', '192.0.2.9', null, true, false],
        ['hipe-whitelist', '198.51.100.0/24', 'covered', false, false],
        ['hipe-whitelist', '203.0.113.7', 'exact', false, false],
      ]
    );
    const office = page.data.find((d) => d.value === '203.0.113.7');
    assert.equal(office?.expiresAt, null);
    assert.equal(office?.description, 'office');
    assert.ok(page.data.find((d) => d.value === '192.0.2.9')?.expiresAt);
    assert.deepEqual(page.instances, [
      {
        instanceId: inst._id,
        instanceName: 'edge',
        ok: true,
        writable: true,
        managedList: 'hipe-whitelist',
        lists: [
          { name: 'hipe-whitelist', description: 'HiPe', consoleManaged: false, count: 3 },
          { name: 'console', description: null, consoleManaged: true, count: 1 },
        ],
      },
    ]);
  });

  test('without machine account the instance reports it; without relay it is read-only', async () => {
    await makeInstance('nomachine', { machineId: undefined, machinePassword: undefined });
    await makeInstance('norelay', { relayUrl: null, relayToken: undefined });
    const page = await svc.listAllowlists({});
    const byName = Object.fromEntries(page.instances.map((i) => [i.instanceName, i]));
    assert.equal(byName.nomachine.ok, false);
    assert.equal(byName.nomachine.error, 'no_machine_credentials');
    assert.equal(byName.norelay.ok, true);
    assert.equal(byName.norelay.writable, false);
  });

  test('remove: goes through the relay with the stored spelling, optionally out of the HiPe whitelist', async () => {
    const inst = await makeInstance('edge');
    await addEntry('203.0.113.7', 'whitelist');
    const r = await svc.removeAllowlistEntry(
      { instanceId: inst._id, allowlist: 'hipe-whitelist', value: '203.0.113.7', removeHipeWhitelist: true },
      ROOT_ACTOR
    );
    assert.equal(r.hipeWhitelistEntryRemoved, true);
    assert.deepEqual(relayCalls, [
      {
        path: '/v1/allowlists/hipe-whitelist/remove',
        auth: `Bearer ${RELAY_TOKEN}`,
        body: { values: ['203.0.113.7'] },
      },
    ]);
    assert.equal(await IpEntryModel.findOne({ cidr: '203.0.113.7/32' }), null);
  });

  test('remove: a console-managed list is refused before the relay is called', async () => {
    const inst = await makeInstance('edge');
    await rejects(
      svc.removeAllowlistEntry({ instanceId: inst._id, allowlist: 'console', value: '192.0.2.200' }, ROOT_ACTOR),
      409,
      'crowdsec.allowlist_console_managed'
    );
    assert.deepEqual(relayCalls, []);
  });

  test('add: default list, expiry and comment; checks and relay errors', async () => {
    const inst = await makeInstance('edge');
    await svc.addAllowlistEntry(
      { instanceId: inst._id, value: '192.0.2.50/32', durationSeconds: 3600, comment: 'vpn\nexit' },
      ROOT_ACTOR
    );
    assert.deepEqual(relayCalls[0], {
      path: '/v1/allowlists/hipe-whitelist/add',
      auth: `Bearer ${RELAY_TOKEN}`,
      body: { values: ['192.0.2.50'], expirationSeconds: 3600, comment: 'vpn exit' },
    });

    await rejects(
      svc.addAllowlistEntry({ instanceId: inst._id, value: '10.0.0.0/8' }, ROOT_ACTOR),
      400,
      'crowdsec.range_too_broad'
    );

    relayAnswer = { status: 404, body: { error: 'allowlist_not_found' } };
    await rejects(
      svc.addAllowlistEntry({ instanceId: inst._id, allowlist: 'missing', value: '192.0.2.51' }, ROOT_ACTOR),
      404,
      'crowdsec.allowlist_failed',
      'allowlist_not_found'
    );

    relayAnswer = { status: 401, body: { error: 'unauthorized' } };
    await rejects(
      svc.addAllowlistEntry({ instanceId: inst._id, value: '192.0.2.52' }, ROOT_ACTOR),
      502,
      'crowdsec.allowlist_failed',
      'auth_failed'
    );

    const readOnly = await makeInstance('norelay', { relayUrl: null, relayToken: undefined });
    await rejects(
      svc.addAllowlistEntry({ instanceId: readOnly._id, value: '192.0.2.53' }, ROOT_ACTOR),
      409,
      'crowdsec.no_relay'
    );
  });

  test('create: the managed list by default', async () => {
    const inst = await makeInstance('edge', { allowlistName: 'from-hipe' });
    relayAnswer = { status: 201, body: { ok: true, name: 'from-hipe' } };
    assert.deepEqual(await svc.createAllowlist({ instanceId: inst._id }, ROOT_ACTOR), { name: 'from-hipe' });
    assert.deepEqual(relayCalls[0].body, { name: 'from-hipe', description: 'Managed from HiPe' });
  });

  test('instance test: reports the relay separately', async () => {
    const inst = await makeInstance('edge');
    relayAnswer = { status: 200, body: { ok: true, relay: 1, cscli: 'v1.8.2-3d369d64' } };
    // The fake LAPI has no decisions route: only the relay part matters here.
    const r = await instances.testInstance(inst._id, ROOT_ACTOR);
    assert.equal(r.relayAuth, 'ok');
    assert.equal(r.relayVersion, 'v1.8.2-3d369d64');

    relayAnswer = { status: 401, body: { error: 'unauthorized' } };
    assert.equal((await instances.testInstance(inst._id, ROOT_ACTOR)).relayAuth, 'failed');
  });
});
