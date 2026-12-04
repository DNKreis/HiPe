import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { CreateCrowdSecInstanceInput } from '@hipe/shared/types/crowdsec.types.ts';
import mongoose from 'mongoose';
import { afterAll, beforeAll, beforeEach, describe, test } from 'vitest';
import { ROOT_ACTOR } from '../../auth/actor.ts';

// Control actions (unblock / ban) against real MongoDB and Redis (see test/containers.ts) and a fake LAPI.
const MONGO = process.env.TEST_MONGO_URI ?? '';
process.env.HIPE_REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6380';
process.env.HIPE_SECRET_PASSPHRASE = 'actions integration test passphrase';

interface FakeDecision {
  id: number;
  scope: 'Ip' | 'Range';
  value: string;
  origin: string;
}

// Body of a POST /v1/alerts, as far as the tests read it.
type AlertsPayload = { decisions: { origin: string; duration: string; scope: string; value: string }[] }[];

function must<T>(value: T, what = 'value'): NonNullable<T> {
  assert.ok(value, `${what} should exist`);
  return value;
}

const msUntil = (date: Date | string | null | undefined) => new Date(date ?? 0).getTime() - Date.now();

describe.skipIf(!MONGO)('control actions (real MongoDB + Redis, fake LAPI)', () => {
  let actions: typeof import('./controlActions.service.ts');
  let svc: typeof import('./instance.service.ts');
  let worker: typeof import('./syncWorker.ts');
  let settings: typeof import('../settings.service.ts');
  let vault: typeof import('../secrets/vault.service.ts');
  let IpEntryModel: typeof import('../../models/ip.model.ts').IpEntryModel;
  let CrowdSecInstanceModel: typeof import('../../models/crowdSecInstance.model.ts').CrowdSecInstanceModel;

  let fake: http.Server;
  let base: string;
  let decisions: FakeDecision[] = [];
  let alerts: AlertsPayload[] = [];
  let deleted: number[] = [];
  let streamPayload: { new: unknown[]; deleted: unknown[] } = { new: [], deleted: [] };

  beforeAll(async () => {
    await mongoose.connect(MONGO, { dbName: `hipe_actions_${Date.now()}` });
    actions = await import('./controlActions.service.ts');
    svc = await import('./instance.service.ts');
    worker = await import('./syncWorker.ts');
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
      let body = '';
      req.on('data', (c) => {
        body += c;
      });
      req.on('end', () => {
        res.setHeader('Content-Type', 'application/json');
        const url = new URL(req.url ?? '/', 'http://x');
        if (url.pathname === '/v1/watchers/login') {
          if (!req.headers['user-agent']) return res.writeHead(401).end('{}');
          return res.end(
            JSON.stringify({ code: 200, token: 'jwt', expire: new Date(Date.now() + 3600_000).toISOString() })
          );
        }
        if (url.pathname === '/v1/decisions' && req.method === 'GET') {
          if (req.headers['x-api-key'] !== 'bouncer-key') return res.writeHead(403).end('{}');
          const scopeParam = url.searchParams.get('scope');
          if (scopeParam) {
            const listed = decisions.filter((d) => d.scope.toLowerCase() === scopeParam);
            return res.end(
              listed.length
                ? JSON.stringify(listed.map((d) => ({ ...d, type: 'ban', scenario: 'scn', duration: '1h0m0s' })))
                : 'null'
            );
          }
          const ip = url.searchParams.get('ip') ?? url.searchParams.get('range') ?? '';
          const prefix = `${ip.split('.').slice(0, 3).join('.')}.`;
          const hit = decisions.filter((d) => d.value === ip || (d.scope === 'Range' && d.value.startsWith(prefix)));
          return res.end(
            hit.length
              ? JSON.stringify(hit.map((d) => ({ ...d, type: 'ban', scenario: 's', duration: '1h0m0s' })))
              : 'null'
          );
        }
        if (url.pathname.startsWith('/v1/decisions/') && req.method === 'DELETE') {
          if (req.headers.authorization !== 'Bearer jwt') return res.writeHead(401).end('{}');
          const id = Number(url.pathname.split('/').pop());
          deleted.push(id);
          decisions = decisions.filter((d) => d.id !== id);
          return res.end('{"nbDeleted":"1"}');
        }
        if (url.pathname === '/v1/alerts' && req.method === 'POST') {
          if (req.headers.authorization !== 'Bearer jwt') return res.writeHead(401).end('{}');
          alerts.push(JSON.parse(body));
          return res.writeHead(201).end('["1"]');
        }
        if (url.pathname === '/v1/decisions/stream') {
          const out = streamPayload;
          streamPayload = { new: [], deleted: [] };
          return res.end(JSON.stringify(out));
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
    decisions = [];
    alerts = [];
    deleted = [];
    streamPayload = { new: [], deleted: [] };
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
        machinePassword: 'pass',
        active: true,
        ...extra,
      },
      ROOT_ACTOR
    );
    return { ...inst, _id: must(inst._id, 'instance id') };
  }
  const entry = (cidr: string) => IpEntryModel.findOne({ cidr });
  const existing = async (cidr: string) => must(await entry(cidr), cidr);
  const addEntry = (
    cidr: string,
    list: 'blacklist' | 'whitelist' | 'greylist',
    extra: { expiresAt?: Date | null } = {}
  ) => {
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
      ...extra,
    });
  };

  // --- unblock ---

  test('unblock: removes the HiPe entry and the exact decisions on every active instance', async () => {
    await makeInstance('a');
    await makeInstance('b');
    await addEntry('198.51.100.7', 'blacklist');
    decisions = [
      { id: 1, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' },
      { id: 2, scope: 'Ip', value: '198.51.100.8', origin: 'crowdsec' }, // other IP: must stay
    ];
    const r = await actions.unblockTarget({ target: '198.51.100.7' }, ROOT_ACTOR);
    assert.equal(r.complete, true);
    assert.equal(r.hipe.blacklistEntryRemoved, true);
    assert.equal(await entry('198.51.100.7/32'), null);
    assert.equal(r.instances.length, 2);
    assert.deepEqual(deleted, [1]); // the fake LAPI shares its decisions between instances: deleted once
    assert.ok(decisions.some((d) => d.id === 2));
  });

  test('unblock: a covering range decision is reported, deleted only with includeRanges', async () => {
    await makeInstance('a');
    decisions = [
      { id: 1, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' },
      { id: 2, scope: 'Range', value: '198.51.100.0/24', origin: 'crowdsec' },
    ];
    const first = await actions.unblockTarget({ target: '198.51.100.7' }, ROOT_ACTOR);
    assert.equal(first.instances[0].decisionsDeleted, 1);
    assert.equal(first.instances[0].coveringRangeDecisions, 1);
    assert.ok(
      decisions.some((d) => d.id === 2),
      'the covering range must not be deleted'
    );

    const second = await actions.unblockTarget({ target: '198.51.100.7', includeRanges: true }, ROOT_ACTOR);
    assert.equal(second.instances[0].decisionsDeleted, 1);
    assert.equal(decisions.length, 0);
  });

  test('unblock: partial failure (one instance refuses the key) -> complete=false, HiPe and other instances done', async () => {
    await makeInstance('a');
    await makeInstance('bad', { bouncerKey: 'wrong-key' });
    await addEntry('198.51.100.7', 'blacklist');
    decisions = [{ id: 1, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' }];

    const r = await actions.unblockTarget({ target: '198.51.100.7' }, ROOT_ACTOR);
    assert.equal(r.complete, false);
    assert.equal(r.hipe.blacklistEntryRemoved, true);
    const a = must(r.instances.find((i) => i.instanceName === 'a'));
    const bad = must(r.instances.find((i) => i.instanceName === 'bad'));
    assert.equal(a.ok, true);
    assert.equal(a.decisionsDeleted, 1);
    assert.equal(bad.ok, false);
    assert.equal(bad.error, 'auth_failed');
  });

  test('unblock: no machine account and a decision to delete -> no_machine_credentials', async () => {
    await svc.createInstance(
      { name: 'ro', lapiUrl: base, allowInsecureHttp: true, bouncerKey: 'bouncer-key', active: true },
      ROOT_ACTOR
    );
    decisions = [{ id: 1, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' }];
    const r = await actions.unblockTarget({ target: '198.51.100.7' }, ROOT_ACTOR);
    assert.equal(r.complete, false);
    assert.equal(r.instances[0].error, 'no_machine_credentials');
    assert.deepEqual(deleted, []);
  });

  test('unblock + temporary whitelist: the next re-ban is deleted by the worker', async () => {
    const inst = await makeInstance('a');
    await addEntry('198.51.100.7', 'blacklist');
    decisions = [{ id: 1, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' }];

    const r = await actions.unblockTarget({ target: '198.51.100.7', whitelistTtlSeconds: 3600 }, ROOT_ACTOR);
    assert.equal(r.hipe.whitelisted, true);
    const wl = await existing('198.51.100.7/32');
    assert.equal(wl.list, 'whitelist');
    assert.ok(msUntil(wl.expiresAt) > 3500_000);

    // the agent bans again: on the next cycle, the decision on the whitelisted IP is deleted, not imported
    streamPayload = {
      new: [
        {
          id: 9,
          uuid: 'u-9',
          origin: 'crowdsec',
          scenario: 'crowdsecurity/ssh-bf',
          scope: 'Ip',
          type: 'ban',
          value: '198.51.100.7',
          duration: '4h0m0s',
        },
      ],
      deleted: [],
    };
    decisions = [{ id: 9, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' }];
    const out = await worker.runInstanceCycle(inst._id, worker.newWorkerState());
    assert.equal(out.status, 'ok');
    if (out.status !== 'ok') return;
    assert.equal(out.summary.whitelistedDeleted, 1);
    assert.deepEqual(deleted.slice(-1), [9]);
    assert.equal((await existing('198.51.100.7/32')).list, 'whitelist');
  });

  test('unblock: greylist + whitelist requested -> 409 and nothing changes', async () => {
    await makeInstance('a');
    await addEntry('198.51.100.7', 'greylist');
    decisions = [{ id: 1, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' }];
    await assert.rejects(actions.unblockTarget({ target: '198.51.100.7', whitelistTtlSeconds: 600 }, ROOT_ACTOR), {
      code: 'crowdsec.target_in_other_list',
    });
    assert.deepEqual(deleted, []);
    assert.equal((await existing('198.51.100.7/32')).list, 'greylist');
  });

  test('unblock: a greylist/whitelist entry is not removed without the option', async () => {
    await makeInstance('a');
    await addEntry('198.51.100.7', 'greylist');
    const r = await actions.unblockTarget({ target: '198.51.100.7' }, ROOT_ACTOR);
    assert.equal(r.hipe.blacklistEntryRemoved, false);
    assert.ok(await entry('198.51.100.7/32'));
  });

  test('unblock: a larger entry that still blocks is reported, left untouched', async () => {
    await makeInstance('a');
    await addEntry('198.51.100.0/24', 'blacklist');
    await addEntry('198.51.100.7', 'blacklist');
    const r = await actions.unblockTarget({ target: '198.51.100.7' }, ROOT_ACTOR);
    assert.equal(r.hipe.blacklistEntryRemoved, true);
    assert.equal(r.hipe.coveredByLargerEntry, '198.51.100.0/24');
    assert.ok(await entry('198.51.100.0/24'));
  });

  // --- ban ---

  test('ban: expiring manual HiPe entry + a ban of origin hipe on every instance', async () => {
    await makeInstance('a');
    await makeInstance('b');
    const r = await actions.banTarget(
      { target: '203.0.113.9', durationSeconds: 3600, reason: 'aggressive scan', category: 'scanner' },
      ROOT_ACTOR
    );
    assert.equal(r.complete, true);
    assert.equal(r.hipe.created, true);
    assert.equal(r.instances.length, 2);

    const e = await existing('203.0.113.9/32');
    assert.equal(e.list, 'blacklist');
    assert.equal(e.source, 'manual');
    assert.equal(e.origins?.length, 0); // never managed by the worker
    assert.deepEqual([...(e.categories ?? [])], ['scanner']);
    assert.match(e.notes ?? '', /aggressive scan/);
    const remaining = msUntil(e.expiresAt);
    assert.ok(remaining > 3590_000 && remaining <= 3600_000);

    assert.equal(alerts.length, 2);
    const d = alerts[0][0].decisions[0];
    assert.equal(d.origin, 'hipe');
    assert.equal(d.duration, '3600s');
    assert.equal(d.scope, 'Ip');
    assert.equal(d.value, '203.0.113.9');
  });

  test('ban a range: Range scope', async () => {
    await makeInstance('a');
    await actions.banTarget({ target: '203.0.113.0/24', durationSeconds: 600 }, ROOT_ACTOR);
    const d = alerts[0][0].decisions[0];
    assert.equal(d.scope, 'Range');
    assert.equal(d.value, '203.0.113.0/24');
  });

  test('ban: refused when whitelisted, private, too wide, or greylisted', async () => {
    await makeInstance('a');
    await addEntry('203.0.113.0/24', 'whitelist');
    await assert.rejects(actions.banTarget({ target: '203.0.113.9', durationSeconds: 600 }, ROOT_ACTOR), {
      code: 'crowdsec.target_whitelisted',
    });
    await assert.rejects(actions.banTarget({ target: '10.1.2.3', durationSeconds: 600 }, ROOT_ACTOR), {
      code: 'crowdsec.private_range',
    });
    await assert.rejects(actions.banTarget({ target: '198.0.0.0/8', durationSeconds: 600 }, ROOT_ACTOR), {
      code: 'crowdsec.range_too_broad',
    });
    await addEntry('198.51.100.5', 'greylist');
    await assert.rejects(actions.banTarget({ target: '198.51.100.5', durationSeconds: 600 }, ROOT_ACTOR), {
      code: 'crowdsec.target_in_other_list',
    });
    await assert.rejects(actions.banTarget({ target: 'not-an-ip', durationSeconds: 600 }, ROOT_ACTOR));
    await assert.rejects(actions.banTarget({ target: '203.1.1.1', durationSeconds: 5 }, ROOT_ACTOR), /durationSeconds/);
    assert.equal(alerts.length, 0, 'no ban should have been pushed');
  });

  test('ban: extends an existing entry, never shortens it', async () => {
    await makeInstance('a');
    const soon = new Date(Date.now() + 600_000);
    const later = new Date(Date.now() + 86_400_000);
    await addEntry('203.0.113.20', 'blacklist', { expiresAt: soon });
    await addEntry('203.0.113.21', 'blacklist', { expiresAt: later });
    await addEntry('203.0.113.22', 'blacklist', { expiresAt: null }); // permanent

    const a = await actions.banTarget({ target: '203.0.113.20', durationSeconds: 7200 }, ROOT_ACTOR);
    assert.equal(a.hipe.extended, true);
    const b = await actions.banTarget({ target: '203.0.113.21', durationSeconds: 7200 }, ROOT_ACTOR);
    assert.equal(b.hipe.extended, false);
    const c = await actions.banTarget({ target: '203.0.113.22', durationSeconds: 7200 }, ROOT_ACTOR);
    assert.equal(c.hipe.extended, false);

    assert.ok(msUntil((await existing('203.0.113.20/32')).expiresAt) > 7000_000);
    assert.ok(new Date((await existing('203.0.113.21/32')).expiresAt ?? 0).getTime() < later.getTime() + 1000);
    assert.equal((await existing('203.0.113.22/32')).expiresAt, null);
  });

  test('ban: instance without a machine account -> complete=false, HiPe blocks anyway', async () => {
    await svc.createInstance(
      { name: 'ro', lapiUrl: base, allowInsecureHttp: true, bouncerKey: 'bouncer-key', active: true },
      ROOT_ACTOR
    );
    const r = await actions.banTarget({ target: '203.0.113.30', durationSeconds: 600 }, ROOT_ACTOR);
    assert.equal(r.complete, false);
    assert.equal(r.instances[0].error, 'no_machine_credentials');
    assert.equal(r.hipe.created, true);
    assert.ok(await entry('203.0.113.30/32'));
  });

  test('ban / unblock: no active instance -> 409; unknown instanceIds -> 400', async () => {
    await assert.rejects(actions.banTarget({ target: '203.0.113.40', durationSeconds: 600 }, ROOT_ACTOR), {
      code: 'crowdsec.no_active_instance',
    });
    await assert.rejects(actions.unblockTarget({ target: '203.0.113.40' }, ROOT_ACTOR), {
      code: 'crowdsec.no_active_instance',
    });
    await makeInstance('a');
    await assert.rejects(
      actions.banTarget(
        { target: '203.0.113.40', durationSeconds: 600, instanceIds: ['65f000000000000000000001'] },
        ROOT_ACTOR
      ),
      { code: 'crowdsec.instance_inactive' }
    );
    assert.equal(await entry('203.0.113.40/32'), null);
  });

  test('ban: the worker does not import back a ban of origin hipe', async () => {
    const inst = await makeInstance('a', { importOrigins: ['crowdsec', 'cscli', 'hipe'] }); // even when allowed
    await actions.banTarget({ target: '203.0.113.50', durationSeconds: 3600 }, ROOT_ACTOR);
    streamPayload = {
      new: [
        {
          id: 5,
          uuid: 'u-5',
          origin: 'hipe',
          scenario: 'hipe/manual-ban',
          scope: 'Ip',
          type: 'ban',
          value: '203.0.113.50',
          duration: '59m0s',
        },
      ],
      deleted: [],
    };
    const out = await worker.runInstanceCycle(inst._id, worker.newWorkerState());
    assert.equal(out.status, 'ok');
    const e = await existing('203.0.113.50/32');
    assert.equal(e.source, 'manual');
    assert.equal(e.origins?.length, 0);
  });

  // --- active decisions ---

  test('listing: default origins, HiPe enrichment, search and pagination', async () => {
    const mod = await import('./decisionView.service.ts');
    await makeInstance('a');
    await addEntry('198.51.100.7', 'blacklist');
    await addEntry('198.51.100.9', 'whitelist');
    decisions = [
      { id: 1, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' },
      { id: 2, scope: 'Ip', value: '198.51.100.8', origin: 'cscli' },
      { id: 3, scope: 'Ip', value: '198.51.100.9', origin: 'crowdsec' }, // whitelisted
      { id: 4, scope: 'Ip', value: '203.0.113.1', origin: 'CAPI' }, // origin not imported
      { id: 5, scope: 'Range', value: '203.0.114.0/24', origin: 'hipe' },
    ];

    const page = await mod.listActiveDecisions({});
    assert.equal(page.pagination.total, 4); // CAPI left out by default
    assert.equal(page.instances[0].ok, true);
    const byId = new Map(page.data.map((d) => [d.id, d]));
    const decision = (id: number) => must(byId.get(id), `decision ${id}`);
    assert.equal(decision(1).inHipeBlacklist, true);
    assert.equal(decision(2).inHipeBlacklist, false);
    assert.equal(decision(3).coveredByWhitelist, true);
    assert.equal(decision(1).coveredByWhitelist, false);
    assert.ok((decision(1).remainingSeconds ?? 0) > 3590);
    assert.ok(!page.data.some((d) => d.origin === 'CAPI'));

    const all = await mod.listActiveDecisions({ origins: '*' });
    assert.equal(all.pagination.total, 5);

    const search = await mod.listActiveDecisions({ search: '198.51.100.8' });
    assert.deepEqual(
      search.data.map((d) => d.id),
      [2]
    );

    // A CIDR finds the decisions inside it and the ranges that overlap it
    const cidr = await mod.listActiveDecisions({ search: '198.51.100.0/24', origins: '*' });
    assert.deepEqual(cidr.data.map((d) => d.id).sort(), [1, 2, 3]);
    const inside = await mod.listActiveDecisions({ search: '203.0.114.42', origins: '*' });
    assert.deepEqual(
      inside.data.map((d) => d.id),
      [5]
    );

    const p1 = await mod.listActiveDecisions({ limit: 2, page: 1 });
    const p2 = await mod.listActiveDecisions({ limit: 2, page: 2 });
    assert.equal(p1.data.length, 2);
    assert.equal(p2.data.length, 2);
    assert.equal(p1.pagination.totalPages, 2);
    assert.equal(new Set([...p1.data, ...p2.data].map((d) => d.id)).size, 4);
  });

  test('listing: a failing instance does not hide the others', async () => {
    const mod = await import('./decisionView.service.ts');
    await makeInstance('a');
    await makeInstance('broken', { bouncerKey: 'wrong-key' });
    decisions = [{ id: 1, scope: 'Ip', value: '198.51.100.7', origin: 'crowdsec' }];

    const page = await mod.listActiveDecisions({});
    assert.equal(page.data.length, 1);
    const a = must(page.instances.find((i) => i.instanceName === 'a'));
    const broken = must(page.instances.find((i) => i.instanceName === 'broken'));
    assert.equal(a.ok, true);
    assert.equal(broken.ok, false);
    assert.equal(broken.error, 'auth_failed');
  });

  test('listing: no active instance, empty list (no error)', async () => {
    const mod = await import('./decisionView.service.ts');
    const page = await mod.listActiveDecisions({});
    assert.equal(page.data.length, 0);
    assert.equal(page.instances.length, 0);
  });
});
