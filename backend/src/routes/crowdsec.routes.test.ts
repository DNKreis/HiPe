import assert from 'node:assert/strict';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, test } from 'vitest';

// These tests do not touch MongoDB: they cover authentication, validation and the refusal of a locked vault,
// which all happen before the first database access.
const ROOT_KEY = 'crowdsec-routes-test-root-key';
process.env.HIPE_ROOT_API_KEY = ROOT_KEY;

let server: Server;
let origin: string;

beforeAll(async () => {
  const { default: app } = await import('../app.ts');
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => resolve());
  });
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  server.closeAllConnections?.();
  server.close();
  // Importing the app opens a Redis connection that would keep the test process alive.
  const { default: redis } = await import('../config/redis.ts');
  redis.disconnect();
});

const call = (path: string, init: RequestInit & { key?: string } = {}) =>
  fetch(`${origin}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init.key ? { 'x-api-key': init.key } : {}),
    },
  });

test('every CrowdSec and secrets route requires the root key', async () => {
  for (const [method, path] of [
    ['GET', '/api/v1/crowdsec/instances'],
    ['POST', '/api/v1/crowdsec/instances'],
    ['POST', '/api/v1/secrets/rotate-passphrase'],
    ['POST', '/api/v1/crowdsec/actions/unblock'],
    ['POST', '/api/v1/crowdsec/actions/ban'],
    ['POST', '/api/v1/crowdsec/instances/65f000000000000000000001/sync'],
  ] as const) {
    const noKey = await call(path, { method });
    assert.equal(noKey.status, 401, `${method} ${path} without key`);
    const wrongKey = await call(path, { method, key: 'not-the-root-key' });
    assert.equal(wrongKey.status, 401, `${method} ${path} wrong key`);
  }
});

test('creation: required fields and types validated', async () => {
  const res = await call('/api/v1/crowdsec/instances', {
    method: 'POST',
    key: ROOT_KEY,
    body: JSON.stringify({ name: 'prod' }), // missing lapiUrl
  });
  assert.equal(res.status, 400);

  const badMapping = await call('/api/v1/crowdsec/instances', {
    method: 'POST',
    key: ROOT_KEY,
    body: JSON.stringify({
      name: 'prod',
      lapiUrl: 'https://lapi.example.com',
      categoryMapping: [{ scenario: 'x', category: 'not-a-category' }],
    }),
  });
  assert.equal(badMapping.status, 400);
});

test('credentials sent while the vault is locked: 503, nothing written in clear', async () => {
  const res = await call('/api/v1/crowdsec/instances', {
    method: 'POST',
    key: ROOT_KEY,
    body: JSON.stringify({
      name: 'prod',
      lapiUrl: 'https://lapi.example.com',
      bouncerKey: 'super-secret-bouncer-key',
    }),
  });
  assert.equal(res.status, 503);
  const text = await res.text();
  assert.ok(!text.includes('super-secret-bouncer-key'));
});

test('passphrase rotation: a new passphrase that is too short is refused before anything else', async () => {
  const res = await call('/api/v1/secrets/rotate-passphrase', {
    method: 'POST',
    key: ROOT_KEY,
    body: JSON.stringify({ currentPassphrase: 'whatever', newPassphrase: 'short' }),
  });
  assert.equal(res.status, 400);
});

test('actions: invalid parameters refused before anything else', async () => {
  const post = (path: string, payload: unknown) =>
    call(path, { method: 'POST', key: ROOT_KEY, body: JSON.stringify(payload) });

  assert.equal((await post('/api/v1/crowdsec/actions/ban', {})).status, 400); // missing target
  assert.equal((await post('/api/v1/crowdsec/actions/ban', { target: '1.2.3.4' })).status, 400); // missing duration
  assert.equal((await post('/api/v1/crowdsec/actions/ban', { target: '1.2.3.4', durationSeconds: 5 })).status, 400);
  assert.equal(
    (await post('/api/v1/crowdsec/actions/ban', { target: '1.2.3.4', durationSeconds: 99999999 })).status,
    400
  );
  assert.equal(
    (await post('/api/v1/crowdsec/actions/ban', { target: '1.2.3.4', durationSeconds: 600, category: 'nope' })).status,
    400
  );
  assert.equal(
    (await post('/api/v1/crowdsec/actions/ban', { target: '1.2.3.4', durationSeconds: 600, instanceIds: ['x'] }))
      .status,
    400
  );
  assert.equal((await post('/api/v1/crowdsec/actions/unblock', {})).status, 400);
  assert.equal(
    (await post('/api/v1/crowdsec/actions/unblock', { target: '1.2.3.4', whitelistTtlSeconds: 1 })).status,
    400
  );
});
