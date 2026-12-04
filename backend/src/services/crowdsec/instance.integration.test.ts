import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import mongoose from 'mongoose';
import { afterAll, beforeAll, describe, test } from 'vitest';
import { ROOT_ACTOR } from '../../auth/actor.ts';
import { _resetConfigForTests } from '../../config/env.ts';

// Integration test against a real MongoDB (started by testcontainers: npm run test:integration).
const MONGO = process.env.TEST_MONGO_URI ?? '';
const PASSPHRASE = 'integration test passphrase 1';

// The configuration is cached once read: simulate a restart with another passphrase.
function setPassphrase(passphrase: string): void {
  process.env.HIPE_SECRET_PASSPHRASE = passphrase;
  _resetConfigForTests();
}

function must<T>(value: T, what = 'value'): NonNullable<T> {
  assert.ok(value, `${what} should exist`);
  return value;
}

describe.skipIf(!MONGO)('CrowdSec instances (real MongoDB)', () => {
  let svc: typeof import('./instance.service.ts');
  let settings: typeof import('../settings.service.ts');
  let vault: typeof import('../secrets/vault.service.ts');
  let CrowdSecInstanceModel: typeof import('../../models/crowdSecInstance.model.ts').CrowdSecInstanceModel;
  let AuditEventModel: typeof import('../../models/auditEvent.model.ts').AuditEventModel;
  let fake: http.Server;
  let fakePort: number;

  beforeAll(async () => {
    await mongoose.connect(MONGO, { dbName: `hipe_test_${Date.now()}` });
    setPassphrase(PASSPHRASE);
    delete process.env.HIPE_SECRET_PASSPHRASE_FILE;

    svc = await import('./instance.service.ts');
    settings = await import('../settings.service.ts');
    vault = await import('../secrets/vault.service.ts');
    ({ CrowdSecInstanceModel } = await import('../../models/crowdSecInstance.model.ts'));
    ({ AuditEventModel } = await import('../../models/auditEvent.model.ts'));
    await Promise.all([
      CrowdSecInstanceModel.init(),
      AuditEventModel.init(),
      (await import('../../models/secretKeyring.model.ts')).SecretKeyringModel.init(),
    ]);

    await vault.initSecretVault({ requireVault: false });

    fake = http.createServer((req, res) => {
      if (req.url?.startsWith('/v1/decisions')) {
        if (req.headers['x-api-key'] === 'bouncer-key-AAA') return res.end('null');
        return res.writeHead(403).end();
      }
      res.writeHead(404).end();
    });
    await new Promise<void>((r) => fake.listen(0, '127.0.0.1', r));
    fakePort = (fake.address() as AddressInfo).port;
  });

  afterAll(async () => {
    fake?.closeAllConnections?.();
    fake?.close();
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  });

  const base = { lapiUrl: 'https://lapi.example.com:8080', tlsVerify: true };
  const rawInstances = () => must(mongoose.connection.db, 'database').collection('crowdsecinstances');
  const idOf = (inst: { _id?: string }) => must(inst._id, 'instance id');

  test('the vault is created then unlocked; a wrong passphrase refuses to start', async () => {
    assert.equal(vault.isVaultAvailable(), true);

    setPassphrase('definitely the wrong passphrase');
    await assert.rejects(vault.initSecretVault({ requireVault: true }), /Incorrect passphrase/);
    setPassphrase(PASSPHRASE);
    await vault.initSecretVault({ requireVault: true }); // OK again
  });

  test('creation: secrets encrypted in the database, never returned', async () => {
    const created = await svc.createInstance(
      {
        ...base,
        name: 'prod',
        machineId: 'machine-ID-111',
        machinePassword: 'machine-PW-222',
        bouncerKey: 'bouncer-key-AAA',
      },
      ROOT_ACTOR
    );

    assert.equal(created.hasMachineCredentials, true);
    assert.equal(created.hasBouncerKey, true);
    assert.equal(created.active, false); // inactive by default
    const json = JSON.stringify(created);
    for (const secret of ['machine-ID-111', 'machine-PW-222', 'bouncer-key-AAA']) {
      assert.ok(!json.includes(secret), `${secret} must not be in the response`);
    }

    // In the database: present, but encrypted
    const raw = must(await rawInstances().findOne({ name: 'prod' }), 'raw document');
    const rawJson = JSON.stringify(raw);
    for (const secret of ['machine-ID-111', 'machine-PW-222', 'bouncer-key-AAA']) {
      assert.ok(!rawJson.includes(secret), `${secret} must not be stored in clear`);
    }
    assert.match(raw.credentials.bouncerKey, /^v1\./);

    // A plain find() does not load the credentials (select: false)
    const plain = must(await CrowdSecInstanceModel.findOne({ name: 'prod' }));
    assert.equal(plain.get('credentials'), undefined);

    // Lists and reads: no secret either
    assert.ok(!JSON.stringify(await svc.listInstances()).includes('v1.'));
  });

  test('a secret copied to another instance does not decrypt (AAD)', async () => {
    const [prod] = await CrowdSecInstanceModel.find({ name: 'prod' }).select('+credentials');
    const other = await svc.createInstance({ ...base, name: 'other', bouncerKey: 'other-key' }, ROOT_ACTOR);

    // Attacker with database access: pastes the encrypted secret of "prod" into "other"
    await rawInstances().updateOne(
      { name: 'other' },
      { $set: { 'credentials.bouncerKey': prod.credentials?.bouncerKey } }
    );

    const result = await svc.testInstance(idOf(other), ROOT_ACTOR).catch((e) => e);
    assert.ok(result instanceof Error, 'decryption must fail');
    assert.ok(!String(result.message).includes('bouncer-key-AAA'));
  });

  test('unique name, machineId/machinePassword pairing, URL validation', async () => {
    await assert.rejects(svc.createInstance({ ...base, name: 'prod' }, ROOT_ACTOR), {
      code: 'crowdsec.instance_duplicate_name',
    });
    await assert.rejects(svc.createInstance({ ...base, name: 'half', machineId: 'only-id' }, ROOT_ACTOR), {
      code: 'crowdsec.incomplete_machine_credentials',
    });
    await assert.rejects(svc.createInstance({ name: 'http', lapiUrl: 'http://lapi.example.com' }, ROOT_ACTOR), {
      code: 'crowdsec.invalid_url',
    });
    await assert.rejects(svc.createInstance({ name: 'meta', lapiUrl: 'https://169.254.169.254' }, ROOT_ACTOR), {
      code: 'crowdsec.blocked_address',
    });
    await assert.rejects(svc.createInstance({ name: 'lan', lapiUrl: 'https://10.0.0.5:8080' }, ROOT_ACTOR), {
      code: 'crowdsec.blocked_address',
    });
  });

  test('activation: refused without credentials or without any flow', async () => {
    await assert.rejects(svc.createInstance({ ...base, name: 'noauth', active: true }, ROOT_ACTOR), {
      code: 'crowdsec.not_activatable',
    });

    const id = idOf(await svc.createInstance({ ...base, name: 'flows', bouncerKey: 'k' }, ROOT_ACTOR));
    await assert.rejects(
      svc.updateInstance(id, { active: true, syncWhitelist: false, importDecisions: false }, ROOT_ACTOR),
      { code: 'crowdsec.not_activatable' }
    );
    const active = await svc.updateInstance(id, { active: true }, ROOT_ACTOR);
    assert.equal(active.active, true);

    // removing the credentials of an active instance is refused
    await assert.rejects(svc.updateInstance(id, { clearCredentials: ['bouncer'] }, ROOT_ACTOR), {
      code: 'crowdsec.not_activatable',
    });
  });

  test('update: a missing secret is left unchanged, clearCredentials removes it', async () => {
    const id = idOf(
      await svc.createInstance(
        { ...base, name: 'upd', bouncerKey: 'k1', machineId: 'm', machinePassword: 'p' },
        ROOT_ACTOR
      )
    );
    const renamed = await svc.updateInstance(id, { allowlistName: 'custom-list' }, ROOT_ACTOR);
    assert.equal(renamed.hasBouncerKey, true);
    assert.equal(renamed.hasMachineCredentials, true);

    const cleared = await svc.updateInstance(id, { clearCredentials: ['machine'] }, ROOT_ACTOR);
    assert.equal(cleared.hasMachineCredentials, false);
    assert.equal(cleared.hasBouncerKey, true);
  });

  test('connection test: private host refused, then accepted once an admin allows it', async () => {
    const inst = await svc
      .createInstance(
        {
          name: 'local',
          lapiUrl: `http://127.0.0.1:${fakePort}`,
          allowInsecureHttp: true,
          bouncerKey: 'bouncer-key-AAA',
        },
        ROOT_ACTOR
      )
      .catch((e) => e);
    // Private literal IP: refused as soon as it is saved, until it is allowed
    assert.ok(inst instanceof Error);
    assert.match(inst.message, /Private address not allowed/);

    await settings.updateSettings({ 'network.allowedPrivateHosts': ['127.0.0.1'] }, ROOT_ACTOR);
    const id = idOf(
      await svc.createInstance(
        {
          name: 'local',
          lapiUrl: `http://127.0.0.1:${fakePort}`,
          allowInsecureHttp: true,
          bouncerKey: 'bouncer-key-AAA',
        },
        ROOT_ACTOR
      )
    );

    const ok = await svc.testInstance(id, ROOT_ACTOR);
    assert.equal(ok.reachable, true);
    assert.equal(ok.bouncerAuth, 'ok');
    assert.equal((await svc.getInstance(id)).lapiReachable, true);

    // permission withdrawn: the next test is blocked (checked again on every call)
    await settings.updateSettings({ 'network.allowedPrivateHosts': [] }, ROOT_ACTOR);
    const blocked = await svc.testInstance(id, ROOT_ACTOR);
    assert.equal(blocked.reachable, false);
    assert.equal(blocked.error, 'blocked_address');
    assert.equal((await svc.getInstance(id)).lapiReachable, false);
  });

  test('passphrase rotation: secrets stay readable with the new one', async () => {
    const inst = await svc.createInstance({ ...base, name: 'rot', bouncerKey: 'bouncer-key-AAA' }, ROOT_ACTOR);
    const newPass = 'a rotated integration passphrase';

    await assert.rejects(vault.rotatePassphrase('wrong current passphrase', newPass), {
      code: 'vault.passphrase_invalid',
    });
    await vault.rotatePassphrase(PASSPHRASE, newPass);

    // simulated restart: old passphrase refused, new one accepted
    setPassphrase(PASSPHRASE);
    await assert.rejects(vault.initSecretVault({ requireVault: true }), /Incorrect passphrase/);
    setPassphrase(newPass);
    await vault.initSecretVault({ requireVault: true });

    const doc = must(await CrowdSecInstanceModel.findById(inst._id).select('+credentials'));
    const { decryptForContext } = vault;
    assert.equal(
      decryptForContext(must(doc.credentials?.bouncerKey), `crowdsec-instance:${inst._id}:bouncerKey`),
      'bouncer-key-AAA'
    );
  });

  test('deletion and audit: no secret value in the journal', async () => {
    const id = idOf(await svc.createInstance({ ...base, name: 'todel', bouncerKey: 'audit-secret-ZZZ' }, ROOT_ACTOR));
    await svc.deleteInstance(id, ROOT_ACTOR);
    await assert.rejects(svc.getInstance(id), { code: 'crowdsec.instance_not_found' });

    const events = await AuditEventModel.find().lean();
    assert.ok(events.length > 0);
    assert.ok(events.some((e) => e.action === 'crowdsec.instance.delete'));
    assert.ok(!JSON.stringify(events).includes('audit-secret-ZZZ'));
    assert.ok(!JSON.stringify(events).includes('bouncer-key-AAA'));
  });
});
