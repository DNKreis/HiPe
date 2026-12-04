import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { CreateCrowdSecInstanceInput } from '@hipe/shared/types/crowdsec.types.ts';
import mongoose from 'mongoose';
import { afterAll, beforeAll, beforeEach, describe, test } from 'vitest';
import { ROOT_ACTOR } from '../../auth/actor.ts';

// Whole pipeline (LAPI stream -> HiPe entries) against real MongoDB and Redis (see test/containers.ts) and a fake LAPI.
const MONGO = process.env.TEST_MONGO_URI ?? '';
process.env.HIPE_REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6380';
process.env.HIPE_SECRET_PASSPHRASE = 'sync integration test passphrase';

interface Dec {
  id: number;
  uuid: string;
  origin: string;
  scenario: string;
  scope: string;
  type: string;
  value: string;
  duration: string;
}
const dec = (id: number, value: string, o: Partial<Dec> = {}): Dec => ({
  id,
  uuid: `uuid-${id}`,
  origin: 'crowdsec',
  scenario: 'crowdsecurity/ssh-bf',
  scope: 'Ip',
  type: 'ban',
  value,
  duration: '2h0m0s',
  ...o,
});

const hoursUntil = (date: Date | string | null | undefined) => (new Date(date ?? 0).getTime() - Date.now()) / 3_600_000;

describe.skipIf(!MONGO)('CrowdSec synchronisation (real MongoDB + Redis, fake LAPI)', () => {
  let svc: typeof import('./instance.service.ts');
  let worker: typeof import('./syncWorker.ts');
  let settings: typeof import('../settings.service.ts');
  let vault: typeof import('../secrets/vault.service.ts');
  let ipService: typeof import('../ip.service.ts');
  let IpEntryModel: typeof import('../../models/ip.model.ts').IpEntryModel;
  let CrowdSecInstanceModel: typeof import('../../models/crowdSecInstance.model.ts').CrowdSecInstanceModel;

  // Fake LAPI, driven by the tests
  let fake: http.Server;
  let base: string;
  let streamQueue: { new: Dec[]; deleted: Dec[] }[] = [];
  let streamRequests: string[] = [];
  let deleted: string[] = [];
  let loginCount = 0;

  beforeAll(async () => {
    await mongoose.connect(MONGO, { dbName: `hipe_sync_${Date.now()}` });
    svc = await import('./instance.service.ts');
    worker = await import('./syncWorker.ts');
    settings = await import('../settings.service.ts');
    vault = await import('../secrets/vault.service.ts');
    ipService = await import('../ip.service.ts');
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
      res.setHeader('Content-Type', 'application/json');
      const url = req.url ?? '';
      if (url.startsWith('/v1/decisions/stream')) {
        streamRequests.push(url);
        if (req.headers['x-api-key'] !== 'bouncer-key') return res.writeHead(403).end('{}');
        return res.end(JSON.stringify(streamQueue.shift() ?? { new: [], deleted: [] }));
      }
      if (url === '/v1/watchers/login') {
        loginCount += 1;
        return res.end(
          JSON.stringify({ code: 200, token: 'jwt-token', expire: new Date(Date.now() + 3600_000).toISOString() })
        );
      }
      if (req.method === 'DELETE' && url.startsWith('/v1/decisions/')) {
        if (req.headers.authorization !== 'Bearer jwt-token') return res.writeHead(401).end('{}');
        deleted.push(url.split('/').pop() ?? '');
        return res.end('{"nbDeleted":"1"}');
      }
      res.writeHead(404).end('{}');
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
    streamQueue = [];
    streamRequests = [];
    deleted = [];
    loginCount = 0;
    await IpEntryModel.deleteMany({});
    await CrowdSecInstanceModel.deleteMany({});
  });

  async function makeInstance(name: string, extra: Partial<CreateCrowdSecInstanceInput> = {}) {
    const inst = await svc.createInstance(
      {
        name,
        lapiUrl: base,
        allowInsecureHttp: true,
        bouncerKey: 'bouncer-key',
        machineId: 'machine',
        machinePassword: 'machine-pass',
        active: true,
        ...extra,
      },
      ROOT_ACTOR
    );
    assert.ok(inst._id);
    return { ...inst, _id: inst._id };
  }
  const cycle = (id: string, state = worker.newWorkerState()) => worker.runInstanceCycle(id, state);
  const entry = (cidr: string) => IpEntryModel.findOne({ cidr });
  async function existing(cidr: string) {
    const e = await entry(cidr);
    assert.ok(e, `${cidr} should exist`);
    return e;
  }

  test('import: blacklist entry created with origin, expiry, category and author', async () => {
    const inst = await makeInstance('prod', { categoryMapping: [{ scenario: 'custom/scenario', category: 'botnet' }] });
    streamQueue.push({
      new: [
        dec(1, '203.0.113.5'),
        dec(2, '203.0.113.6', { scenario: 'custom/scenario' }),
        dec(3, '203.0.113.7', { scenario: 'http-probing' }),
      ],
      deleted: [],
    });
    const out = await cycle(inst._id);
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.created, 3);
    assert.equal(out.summary.mode, 'full'); // first cycle = full state

    const e = await existing('203.0.113.5/32');
    assert.equal(e.list, 'blacklist');
    assert.equal(e.source, 'script');
    assert.equal(e.addedBy, 'crowdsec:prod');
    assert.deepEqual([...(e.categories ?? [])], ['brute_force']); // heuristic on the scenario name
    assert.equal(e.origins?.length, 1);
    assert.equal(e.origins?.[0]?.decisionUuid, 'uuid-1');
    const remainingHours = hoursUntil(e.expiresAt);
    assert.ok(remainingHours > 119 / 60 && remainingHours <= 2);

    assert.deepEqual([...((await existing('203.0.113.6/32')).categories ?? [])], ['botnet']); // explicit mapping
    assert.deepEqual([...((await existing('203.0.113.7/32')).categories ?? [])], ['scanner']);

    const after = await svc.getInstance(inst._id);
    assert.equal(after.lastError, null);
    assert.equal(after.lapiReachable, true);
    assert.equal(after.lastSyncSummary?.created, 3);
    // the stream parameters carry the origin filter and the full mode
    assert.match(streamRequests[0], /startup=true/);
    assert.match(streamRequests[0], /origins=crowdsec%2Ccscli/);
  });

  test('filters: type, scope, origin, duration, private, range too wide', async () => {
    const inst = await makeInstance('prod', { minDecisionSeconds: 3600 });
    streamQueue.push({
      new: [
        dec(1, '203.0.113.10', { type: 'captcha' }),
        dec(2, 'FR', { scope: 'Country' }),
        dec(3, '203.0.113.11', { origin: 'hipe' }), // loop guard
        dec(4, '203.0.113.12', { origin: 'CAPI' }), // origin not imported
        dec(5, '203.0.113.13', { duration: '10m0s' }), // below the minimum duration
        dec(6, '10.1.2.3'), // private
        dec(7, '198.51.0.0/8', { scope: 'Range' }), // too wide
        dec(8, '203.0.113.14', { uuid: '' }), // no uuid: no idempotency key
        dec(9, 'not-an-ip'),
        dec(10, '203.0.113.15'), // the only valid one
      ],
      deleted: [],
    });
    const out = await cycle(inst._id);
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.received, 10);
    assert.equal(out.summary.created, 1);
    assert.equal(out.summary.skippedFiltered, 9);
    assert.equal(await IpEntryModel.countDocuments(), 1);
  });

  test('whitelisted IP: never imported, decision deleted on the CrowdSec side', async () => {
    const inst = await makeInstance('prod');
    await IpEntryModel.create({
      cidr: '203.0.113.0/24',
      ipStart: '3405803776',
      ipEnd: '3405804031',
      prefixLength: 24,
      version: 4,
      list: 'whitelist',
      source: 'manual',
      active: true,
    });
    streamQueue.push({ new: [dec(41, '203.0.113.99'), dec(42, '198.51.100.9')], deleted: [] });

    const out = await cycle(inst._id);
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.whitelistedDeleted, 1);
    assert.deepEqual(deleted, ['41']);
    assert.equal(loginCount, 1);
    assert.equal(await entry('203.0.113.99/32'), null);
    assert.ok(await entry('198.51.100.9/32'));
  });

  test('whitelisted IP without a machine account: reported as pending, nothing imported', async () => {
    const inst = await svc.createInstance(
      { name: 'ro', lapiUrl: base, allowInsecureHttp: true, bouncerKey: 'bouncer-key', active: true },
      ROOT_ACTOR
    );
    assert.ok(inst._id);
    await IpEntryModel.create({
      cidr: '203.0.113.99/32',
      ipStart: '3405803875',
      ipEnd: '3405803875',
      prefixLength: 32,
      version: 4,
      list: 'whitelist',
      source: 'manual',
      active: true,
    });
    streamQueue.push({ new: [dec(51, '203.0.113.99')], deleted: [] });
    const out = await cycle(inst._id);
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.whitelistedPending, 1);
    assert.equal(out.summary.whitelistedDeleted, 0);
    assert.deepEqual(deleted, []);
    assert.equal(await IpEntryModel.countDocuments({ list: 'blacklist' }), 0);
  });

  test('a manual entry is never modified nor deleted', async () => {
    const inst = await makeInstance('prod');
    await IpEntryModel.create({
      cidr: '203.0.113.20/32',
      ipStart: '3405803796',
      ipEnd: '3405803796',
      prefixLength: 32,
      version: 4,
      list: 'blacklist',
      source: 'manual',
      notes: 'blocked by hand',
      active: true,
      expiresAt: null,
    });
    streamQueue.push({ new: [dec(61, '203.0.113.20')], deleted: [] });
    const out = await cycle(inst._id);
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.skippedManual, 1);

    // not even a "deleted" decision may remove the manual entry
    streamQueue.push({ new: [], deleted: [dec(61, '203.0.113.20')] });
    await cycle(inst._id, { ...worker.newWorkerState(), needsFull: false, lastFullAt: Date.now() });
    const e = await existing('203.0.113.20/32');
    assert.equal(e.notes, 'blocked by hand');
    assert.equal(e.origins?.length, 0);
    assert.equal(e.expiresAt, null);
  });

  test('delta stream: deleting the decision removes the entry', async () => {
    const inst = await makeInstance('prod');
    streamQueue.push({ new: [dec(71, '203.0.113.30')], deleted: [] });
    const state = worker.newWorkerState();
    await cycle(inst._id, state);
    assert.ok(await entry('203.0.113.30/32'));
    assert.equal(state.needsFull, false);

    streamQueue.push({ new: [], deleted: [dec(71, '203.0.113.30', { duration: '0s' })] });
    const out = await cycle(inst._id, state);
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.mode, 'delta');
    assert.match(streamRequests[1], /startup=false/);
    assert.equal(out.summary.removed, 1);
    assert.equal(await entry('203.0.113.30/32'), null);
  });

  test('two instances on the same IP: the entry lives while an origin remains, expiry = the latest', async () => {
    const a = await makeInstance('site-a');
    const b = await makeInstance('site-b');
    streamQueue.push({ new: [dec(81, '203.0.113.40', { uuid: 'a-1', duration: '1h0m0s' })], deleted: [] });
    await cycle(a._id);
    streamQueue.push({ new: [dec(82, '203.0.113.40', { uuid: 'b-1', duration: '5h0m0s' })], deleted: [] });
    await cycle(b._id);

    let e = await existing('203.0.113.40/32');
    assert.equal(e.origins?.length, 2);
    const hours = hoursUntil(e.expiresAt);
    assert.ok(hours > 4.9 && hours <= 5);

    // instance B withdraws its decision: the entry stays, held by A, with A's expiry
    streamQueue.push({ new: [], deleted: [dec(82, '203.0.113.40', { uuid: 'b-1', duration: '0s' })] });
    await cycle(b._id, { ...worker.newWorkerState(), needsFull: false, lastFullAt: Date.now() });
    e = await existing('203.0.113.40/32');
    assert.equal(e.origins?.length, 1);
    assert.equal(e.origins?.[0]?.instanceId, a._id);
    assert.ok(hoursUntil(e.expiresAt) <= 1);

    // then A: no origin left, the entry goes away
    streamQueue.push({ new: [], deleted: [dec(81, '203.0.113.40', { uuid: 'a-1', duration: '0s' })] });
    await cycle(a._id, { ...worker.newWorkerState(), needsFull: false, lastFullAt: Date.now() });
    assert.equal(await entry('203.0.113.40/32'), null);
  });

  test('full reconciliation: a decision that disappeared while stopped is removed', async () => {
    const inst = await makeInstance('prod');
    streamQueue.push({ new: [dec(91, '203.0.113.50'), dec(92, '203.0.113.51')], deleted: [] });
    await cycle(inst._id);
    assert.ok(await entry('203.0.113.50/32'));

    // the worker restarts: the full state only holds the second decision
    streamQueue.push({ new: [dec(92, '203.0.113.51')], deleted: [] });
    const out = await cycle(inst._id, worker.newWorkerState());
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.removed, 1);
    assert.equal(await entry('203.0.113.50/32'), null);
    assert.ok(await entry('203.0.113.51/32'));
  });

  test('cap per cycle: decisions over the cap are counted, not imported', async () => {
    const inst = await makeInstance('prod', { maxEntriesPerCycle: 2 });
    streamQueue.push({
      new: [dec(101, '203.0.113.61'), dec(102, '203.0.113.62'), dec(103, '203.0.113.63'), dec(104, '203.0.113.64')],
      deleted: [],
    });
    const out = await cycle(inst._id);
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.created, 2);
    assert.equal(out.summary.skippedCapped, 2);
    assert.equal(await IpEntryModel.countDocuments(), 2);
  });

  test('entry taken over by an admin (list changed): kept, no longer managed', async () => {
    const inst = await makeInstance('prod');
    streamQueue.push({ new: [dec(111, '203.0.113.70')], deleted: [] });
    const state = worker.newWorkerState();
    await cycle(inst._id, state);

    const e = await existing('203.0.113.70/32');
    await ipService.updateIpEntry(String(e._id), { list: 'greylist' }, ROOT_ACTOR); // the admin moves it

    streamQueue.push({ new: [], deleted: [dec(111, '203.0.113.70', { duration: '0s' })] });
    await cycle(inst._id, state);
    const kept = await existing('203.0.113.70/32');
    assert.equal(kept.list, 'greylist');
    assert.equal(kept.origins?.length, 0);
  });

  test('the update API cannot write "origins" (nor "source")', async () => {
    const e = await IpEntryModel.create({
      cidr: '203.0.113.80/32',
      ipStart: '3405803856',
      ipEnd: '3405803856',
      prefixLength: 32,
      version: 4,
      list: 'blacklist',
      source: 'manual',
      active: true,
    });
    await ipService.updateIpEntry(
      String(e._id),
      {
        notes: 'ok',
        origins: [{ kind: 'crowdsec', instanceId: 'x', decisionUuid: 'y', expiresAt: new Date().toISOString() }],
        source: 'script',
        // biome-ignore lint/suspicious/noExplicitAny: deliberately sends fields the input type does not allow
      } as any,
      ROOT_ACTOR
    );
    const after = await IpEntryModel.findById(e._id);
    assert.ok(after);
    assert.equal(after.notes, 'ok');
    assert.equal(after.origins?.length, 0);
    assert.equal(after.source, 'manual');
  });

  test('errors: LAPI unreachable -> error code stored, back to the full state', async () => {
    const inst = await makeInstance('prod');
    await CrowdSecInstanceModel.updateOne({ _id: inst._id }, { $set: { lapiUrl: 'http://127.0.0.1:1' } }); // closed port
    const state = { ...worker.newWorkerState(), needsFull: false, lastFullAt: Date.now() };
    const out = await cycle(inst._id, state);
    assert.deepEqual(out, { status: 'error', code: 'connection_refused' });
    assert.equal(state.needsFull, true);
    const after = await svc.getInstance(inst._id);
    assert.equal(after.lastError, 'connection_refused');
    assert.equal(after.lapiReachable, false);
  });

  test('wrong bouncer key: auth_failed', async () => {
    const inst = await makeInstance('prod', { bouncerKey: 'wrong-key' });
    const out = await cycle(inst._id);
    assert.deepEqual(out, { status: 'error', code: 'auth_failed' });
  });

  test('supervisor: starts a worker on the fly for an active instance, stops it when deactivated', async () => {
    const lock = { acquire: async () => 'token', release: async () => {} };
    const sup = worker.startCrowdSecSync({ superviseEveryMs: 3_600_000, lock });
    try {
      await sup.reconcile();
      assert.deepEqual(sup.workerIds(), []); // no instance: no worker

      streamQueue.push({ new: [dec(121, '203.0.113.90')], deleted: [] });
      const inst = await makeInstance('prod', { pollIntervalSeconds: 3600 });
      await sup.reconcile();
      assert.deepEqual(sup.workerIds(), [inst._id]);

      // the first cycle starts right away: the entry shows up
      for (let i = 0; i < 50 && !(await entry('203.0.113.90/32')); i++) await new Promise((r) => setTimeout(r, 100));
      assert.ok(await entry('203.0.113.90/32'));

      await svc.updateInstance(inst._id, { active: false }, ROOT_ACTOR);
      await sup.reconcile();
      assert.deepEqual(sup.workerIds(), []);
    } finally {
      sup.stop();
    }
  });

  test('lock held by another replica: the cycle is skipped', async () => {
    const lock = { acquire: async () => null, release: async () => {} };
    const inst = await makeInstance('prod', { pollIntervalSeconds: 3600 });
    streamQueue.push({ new: [dec(131, '203.0.113.95')], deleted: [] });
    const sup = worker.startCrowdSecSync({ superviseEveryMs: 3_600_000, lock });
    try {
      await sup.reconcile();
      await new Promise((r) => setTimeout(r, 400));
      assert.equal(streamRequests.length, 0);
      assert.equal(await entry('203.0.113.95/32'), null);
      assert.ok(inst);
    } finally {
      sup.stop();
    }
  });

  test('metrics: cycles feed the CrowdSec counters, with no IP nor secret', async () => {
    const { registry } = await import('../../config/metrics.ts');
    const inst = await makeInstance('metrics-inst');
    streamQueue.push({ new: [dec(901, '203.0.113.201')], deleted: [] });
    await cycle(inst._id);

    let text = await registry.metrics();
    assert.match(text, /hipe_crowdsec_sync_runs_total{instance="metrics-inst",outcome="ok",mode="full"} 1/);
    assert.match(text, /hipe_crowdsec_sync_entries_total{instance="metrics-inst",kind="created"} 1/);
    assert.match(text, /hipe_crowdsec_sync_last_success_timestamp_seconds{instance="metrics-inst"} \d+/);

    await CrowdSecInstanceModel.updateOne({ _id: inst._id }, { $set: { lapiUrl: 'http://127.0.0.1:1' } });
    await cycle(inst._id);
    text = await registry.metrics();
    assert.match(text, /hipe_crowdsec_sync_runs_total{instance="metrics-inst",outcome="failed",mode="unknown"} 1/);
    assert.match(text, /hipe_crowdsec_sync_errors_total{instance="metrics-inst",code="connection_refused"} 1/);

    assert.ok(!text.includes('203.0.113.201'), 'no IP in the metrics');
    assert.ok(!text.includes('bouncer-key'), 'no secret in the metrics');
  });
});
