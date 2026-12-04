import assert from 'node:assert/strict';
import net from 'node:net';
import type { CredentialScope } from '@hipe/shared/constants.ts';
import mongoose from 'mongoose';
import { afterAll, beforeAll, beforeEach, describe, test } from 'vitest';
import { ROOT_ACTOR } from '../../auth/actor.ts';
import { _resetConfigForTests } from '../../config/env.ts';

// Prometheus export: switched on and off at runtime, scraped with an API credential. Needs MongoDB (TEST_MONGO_URI).
const MONGO = process.env.TEST_MONGO_URI ?? '';
process.env.HIPE_REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6380';

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port;
      srv.close(() => resolve(port));
    });
  });
}

async function scrape(port: number, opts: { token?: string; path?: string; method?: string } = {}) {
  try {
    const res = await fetch(`http://127.0.0.1:${port}${opts.path ?? '/metrics'}`, {
      method: opts.method ?? 'GET',
      headers: opts.token ? { Authorization: `Bearer ${opts.token}` } : {},
    });
    return { status: res.status, body: await res.text(), type: res.headers.get('content-type') ?? '' };
  } catch {
    return { status: 0, body: '', type: '' }; // connection refused: port closed
  }
}

describe.skipIf(!MONGO)('Prometheus export (real MongoDB)', () => {
  let svc: typeof import('./metricsIntegration.service.ts');
  let credentials: typeof import('../credential.service.ts');
  let AppSettingModel: typeof import('../../models/appSetting.model.ts').AppSettingModel;
  let CredentialModel: typeof import('../../models/credential.model.ts').CredentialModel;

  beforeAll(async () => {
    await mongoose.connect(MONGO, { dbName: `hipe_metrics_${Date.now()}` });
    svc = await import('./metricsIntegration.service.ts');
    credentials = await import('../credential.service.ts');
    ({ AppSettingModel } = await import('../../models/appSetting.model.ts'));
    ({ CredentialModel } = await import('../../models/credential.model.ts'));
    await AppSettingModel.init();
    await CredentialModel.init();
    await (await import('../../models/auditEvent.model.ts')).AuditEventModel.init();
  });

  afterAll(async () => {
    await svc._resetMetricsIntegrationForTests();
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
    const { default: redis } = await import('../../config/redis.ts');
    redis.disconnect();
  });

  beforeEach(async () => {
    delete process.env.HIPE_METRICS_PORT;
    _resetConfigForTests();
    await svc._resetMetricsIntegrationForTests();
    await AppSettingModel.deleteMany({});
    await CredentialModel.deleteMany({});
  });

  async function credential(scopes: CredentialScope[] = ['metrics:scrape']) {
    return credentials.createCredential({ name: `c-${scopes.join('-')}`, scopes, expiresAt: null }, ROOT_ACTOR);
  }

  test('off by default: no port, no scrape credential', async () => {
    const status = await svc.getMetricsStatus();
    assert.equal(status.config.enabled, false);
    assert.equal(status.scrapeCredentials, 0);
    assert.equal(status.runtime.listening, false);
    assert.equal(status.locked, false);
  });

  test('full cycle: enable, authenticated scrape, disable', async () => {
    const port = await freePort();
    const { token } = await credential();
    assert.equal((await svc.getMetricsStatus()).scrapeCredentials, 1);

    const on = await svc.setMetricsConfig({ enabled: true, port }, ROOT_ACTOR);
    assert.equal(on.runtime.listening, true);
    assert.equal(on.runtime.port, port);

    assert.equal((await scrape(port)).status, 401);
    assert.equal((await scrape(port, { token: `hipe_${'0'.repeat(43)}` })).status, 401);
    const ok = await scrape(port, { token });
    assert.equal(ok.status, 200);
    assert.match(ok.type, /text\/plain/); // Prometheus exposition format
    assert.match(ok.body, /^# HELP /m);
    assert.match(ok.body, /^# TYPE hipe_http_requests_total counter/m);
    assert.match(ok.body, /^# TYPE hipe_crowdsec_sync_runs_total counter/m);
    assert.match(ok.body, /^# TYPE hipe_crowdsec_instances gauge/m);
    assert.match(ok.body, /^hipe_secret_vault_available 0/m); // vault not initialised in this test
    assert.match(ok.body, /process_cpu_user_seconds_total/);

    assert.equal((await scrape(port, { token, path: '/other' })).status, 404);
    assert.equal((await scrape(port, { token, method: 'POST' })).status, 405);
    assert.equal((await scrape(port, { token, path: '/metrics?x=1' })).status, 200);

    const running = await svc.getMetricsStatus();
    assert.ok(running.runtime.scrapeCount >= 2);
    assert.ok(running.runtime.lastScrapeAt);

    const off = await svc.setMetricsConfig({ enabled: false }, ROOT_ACTOR);
    assert.equal(off.runtime.listening, false);
    assert.equal((await scrape(port, { token })).status, 0);
  });

  test('only a credential with the metrics:scrape scope may scrape, until it is revoked', async () => {
    const port = await freePort();
    const reader = await credential(['ips:read']);
    const scraper = await credential();
    await svc.setMetricsConfig({ enabled: true, port }, ROOT_ACTOR);
    assert.equal((await scrape(port, { token: reader.token })).status, 401);
    assert.equal((await scrape(port, { token: scraper.token })).status, 200);

    await credentials.revokeCredential(scraper.credential._id, ROOT_ACTOR);
    assert.equal((await scrape(port, { token: scraper.token })).status, 401);
  });

  test('changing the port at runtime closes the old one and opens the new one', async () => {
    const [p1, p2] = [await freePort(), await freePort()];
    const { token } = await credential();
    await svc.setMetricsConfig({ enabled: true, port: p1 }, ROOT_ACTOR);
    assert.equal((await scrape(p1, { token })).status, 200);

    await svc.setMetricsConfig({ port: p2 }, ROOT_ACTOR);
    assert.equal((await scrape(p1, { token })).status, 0);
    assert.equal((await scrape(p2, { token })).status, 200);
  });

  test('operator lock HIPE_METRICS_PORT=0: enabling is refused', async () => {
    process.env.HIPE_METRICS_PORT = '0';
    _resetConfigForTests();
    const status = await svc.getMetricsStatus();
    assert.equal(status.locked, true);
    await assert.rejects(svc.setMetricsConfig({ enabled: true }, ROOT_ACTOR), { code: 'metrics.locked_by_operator' });
  });

  test('invalid port, application port, port in use', async () => {
    await assert.rejects(svc.setMetricsConfig({ port: 80 }, ROOT_ACTOR), { code: 'metrics.invalid_port' });
    await assert.rejects(svc.setMetricsConfig({ port: 3000 }, ROOT_ACTOR), { code: 'metrics.invalid_port' });

    // port in use: enabling is accepted, the state reports the error, nothing crashes
    const blocker = net.createServer();
    await new Promise<void>((r) => blocker.listen(0, () => r())); // same address family as the metrics server
    const busy = (blocker.address() as net.AddressInfo).port;
    try {
      const status = await svc.setMetricsConfig({ enabled: true, port: busy }, ROOT_ACTOR);
      assert.equal(status.runtime.listening, false);
      assert.equal(status.runtime.error, 'port_in_use');
    } finally {
      await new Promise<void>((r) => blocker.close(() => r()));
    }
  });

  test('follows a setting written by another replica: reconciliation opens then closes the port', async () => {
    const port = await freePort();
    const { token } = await credential();
    // another replica wrote the setting directly in the database
    await AppSettingModel.updateOne(
      { key: 'metrics.config' },
      { $set: { value: { enabled: true, port } } },
      { upsert: true }
    );
    await svc.reconcileMetricsServer();
    assert.equal((await scrape(port, { token })).status, 200);

    await AppSettingModel.updateOne({ key: 'metrics.config' }, { $set: { value: { enabled: false, port } } });
    await svc.reconcileMetricsServer();
    assert.equal((await scrape(port, { token })).status, 0);
  });
});
