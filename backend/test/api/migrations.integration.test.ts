import { createHash } from 'node:crypto';
import { parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import mongoose from 'mongoose';
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

// Raw driver access, to write documents in their pre-migration shape.
function rawDb() {
  const db = mongoose.connection.db;
  if (!db) throw new Error('not connected to MongoDB');
  return db;
}

describe('data migrations', () => {
  let app: TestApp;
  let IpEntryModel: typeof import('../../src/models/ip.model.ts').IpEntryModel;
  let MigrationModel: typeof import('../../src/models/migration.model.ts').MigrationModel;
  let migrations: typeof import('../../src/migrations/index.ts');
  let createMemoryLock: typeof import('../../src/scheduler/lock.ts').createMemoryLock;

  beforeAll(async () => {
    app = await startTestApp('migrations');
    ({ IpEntryModel } = await import('../../src/models/ip.model.ts'));
    ({ MigrationModel } = await import('../../src/models/migration.model.ts'));
    migrations = await import('../../src/migrations/index.ts');
    ({ createMemoryLock } = await import('../../src/scheduler/lock.ts'));
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  // An entry as written before IPv6 CIDRs were canonical.
  async function legacyEntry(expandedCidr: string) {
    const p = parseToCidr(expandedCidr);
    await IpEntryModel.collection.insertOne({
      cidr: expandedCidr,
      ipStart: p.ipStart,
      ipEnd: p.ipEnd,
      prefixLength: p.prefixLength,
      version: 6,
      list: 'blacklist',
      source: 'manual',
      categories: [],
      active: true,
      notes: '',
      addedBy: 'root',
      expiresAt: null,
      origins: [],
    });
  }

  test('001 rewrites expanded IPv6 CIDRs in canonical form, once', async () => {
    await legacyEntry('2001:db8:0:0:0:0:0:1/128');
    await legacyEntry('2001:db8:4:0:0:0:0:0/48');
    await app.request('POST', '/api/v1/ips', { body: { value: '192.0.2.1', list: 'blacklist', source: 'manual' } });

    expect(await migrations.runMigrations(createMemoryLock())).toEqual({
      applied: [
        '001-ipv6-canonical-cidr',
        '002-unified-credentials',
        '003-revoke-frontend-read-key',
        '004-allowed-private-hosts-setting',
      ],
    });
    const cidrs = (await IpEntryModel.find().lean()).map((e) => e.cidr).sort();
    expect(cidrs).toEqual(['192.0.2.1/32', '2001:db8:4::/48', '2001:db8::1/128']);

    const record = await MigrationModel.findById('001-ipv6-canonical-cidr').lean();
    expect(record?.summary).toBe('2 of 2 IPv6 entries rewritten');
    expect(await migrations.runMigrations(createMemoryLock())).toEqual({ applied: [] });
  });

  test('a prefix search written in canonical form finds migrated entries', async () => {
    await legacyEntry('2001:db8:0:0:0:0:0:1/128');
    await migrations.runMigrations(createMemoryLock());
    // "2001:db8::1/" is not a valid CIDR, so it is a prefix search, which the expanded form would not match.
    const res = await app.request('GET', `/api/v1/ips?search=${encodeURIComponent('2001:db8::1/')}`);
    expect(res.json.data.map((e: { cidr: string }) => e.cidr)).toEqual(['2001:db8::1/128']);
  });

  test('002 turns API keys and the metrics token into credentials that keep working', async () => {
    const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
    const readKey = 'a'.repeat(64);
    const writeKey = 'b'.repeat(64);
    const revokedKey = 'c'.repeat(64);
    const metricsToken = `hipem_${'d'.repeat(64)}`;
    const legacy = (name: string, scope: string, plain: string, active = true) => ({
      name,
      scope,
      keyPrefix: plain.slice(0, 8),
      hashedKey: sha256(plain),
      active,
      createdAt: new Date('2025-01-01'),
      lastUsedAt: null,
    });
    const db = rawDb();
    await db
      .collection('apikeys')
      .insertMany([
        legacy('reader', 'read', readKey),
        legacy('writer', 'write', writeKey),
        legacy('old', 'read', revokedKey, false),
      ]);
    await db.collection('appsettings').insertOne({
      key: 'metrics.token',
      value: {
        hash: sha256(metricsToken),
        prefix: 'hipem_dddddd',
        createdAt: '2025-02-01T00:00:00.000Z',
        createdBy: 'root',
      },
    });

    await migrations.runMigrations(createMemoryLock());
    const record = await MigrationModel.findById('002-unified-credentials').lean();
    expect(record?.summary).toBe('3 API keys and 1 metrics token converted');
    expect(await db.listCollections({ name: 'apikeys' }).toArray()).toEqual([]);
    expect(await db.collection('appsettings').countDocuments({ key: 'metrics.token' })).toBe(0);

    const listed = (await app.request('GET', '/api/v1/credentials')).json.data;
    expect(
      listed
        .map((c: { name: string; scopes: string[]; revokedAt: string | null }) => [
          c.name,
          c.scopes,
          c.revokedAt !== null,
        ])
        .sort()
    ).toEqual([
      ['old', ['ips:read'], true],
      ['prometheus', ['metrics:scrape'], false],
      ['reader', ['ips:read'], false],
      ['writer', ['ips:read', 'ips:write'], false],
    ]);
    const entry = { value: '192.0.2.1', list: 'blacklist', source: 'manual' };
    expect((await app.request('GET', '/api/v1/ips', { key: readKey })).status).toBe(200);
    expect((await app.request('POST', '/api/v1/ips', { key: readKey, body: entry })).status).toBe(403);
    expect((await app.request('POST', '/api/v1/ips', { key: writeKey, body: entry })).status).toBe(201);
    expect((await app.request('GET', '/api/v1/ips', { key: revokedKey })).status).toBe(401);
  });

  test('004 moves the allowed private hosts to the network setting', async () => {
    const db = rawDb();
    await db.collection('appsettings').insertOne({
      key: 'crowdsec.allowedPrivateHosts',
      value: ['crowdsec.lan'],
      updatedBy: 'root',
    });
    await migrations.runMigrations(createMemoryLock());
    const keys = (await db.collection('appsettings').find().toArray()).map((d) => [d.key, d.value]);
    expect(keys).toEqual([['network.allowedPrivateHosts', ['crowdsec.lan']]]);
  });

  test('two instances starting together apply each migration once', async () => {
    const lock = createMemoryLock();
    let runs = 0;
    const counting = [{ id: '900-test', up: async () => `run ${++runs}` }];
    const results = await Promise.all([
      migrations.runMigrations(lock, counting),
      migrations.runMigrations(lock, counting),
    ]);
    expect(runs).toBe(1);
    expect(results.flatMap((r) => r.applied)).toEqual(['900-test']);
  });
});
