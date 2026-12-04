import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, test } from 'vitest';
import { probeLapi } from './lapiClient.ts';
import { type AllowedHostEntry, parseAllowedHost } from './netGuard.ts';

// Fake LAPI: accepts the key "good-bouncer" and the machine pair "m1"/"good-pass".
let server: http.Server;
let base: URL;
const seen: { path: string; apiKey?: string; body?: string }[] = [];

beforeAll(async () => {
  server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ path: req.url ?? '', apiKey: req.headers['x-api-key'] as string | undefined, body });
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/health') {
        res.end('{"status":"ok"}');
      } else if (req.url?.startsWith('/v1/decisions')) {
        if (req.headers['x-api-key'] === 'good-bouncer') res.end('null');
        else res.writeHead(403).end('{"message":"access forbidden SECRET-LEAK-MARKER"}');
      } else if (req.url === '/v1/watchers/login') {
        const parsed = JSON.parse(body || '{}');
        // Actual behaviour of LAPI v1.8.1: without User-Agent, 401 even with good credentials.
        if (!req.headers['user-agent']) return res.writeHead(401).end('{"message":"incorrect Username or Password"}');
        if (parsed.machine_id === 'm1' && parsed.password === 'good-pass') res.end('{"code":200,"token":"t"}');
        else res.writeHead(401).end('{"message":"bad creds SECRET-LEAK-MARKER"}');
      } else if (req.url === '/boom') {
        res.writeHead(500).end();
      } else {
        res.writeHead(404).end();
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
});

afterAll(() => {
  server.closeAllConnections?.();
  server.close();
});

const allowed: AllowedHostEntry[] = [parseAllowedHost('127.0.0.1')].filter((e) => e !== null);

test('valid bouncer key and machine account', async () => {
  const r = await probeLapi({
    baseUrl: base,
    tlsVerify: true,
    allowedHosts: allowed,
    bouncerKey: 'good-bouncer',
    machine: { id: 'm1', password: 'good-pass' },
  });
  assert.deepEqual(r, { reachable: true, machineAuth: 'ok', bouncerAuth: 'ok' });
});

test('wrong credentials: failed + auth_failed, without copying the message of the target', async () => {
  const r = await probeLapi({
    baseUrl: base,
    tlsVerify: true,
    allowedHosts: allowed,
    bouncerKey: 'bad',
    machine: { id: 'm1', password: 'wrong' },
  });
  assert.equal(r.reachable, true);
  assert.equal(r.bouncerAuth, 'failed');
  assert.equal(r.machineAuth, 'failed');
  assert.equal(r.error, 'auth_failed');
  assert.ok(!JSON.stringify(r).includes('SECRET-LEAK-MARKER'));
});

test('no credentials: reachability check only', async () => {
  const r = await probeLapi({ baseUrl: base, tlsVerify: true, allowedHosts: allowed });
  assert.deepEqual(r, { reachable: true, machineAuth: 'not_configured', bouncerAuth: 'not_configured' });
});

test('private host not allowed: blocked_address, no request sent', async () => {
  const before = seen.length;
  const r = await probeLapi({ baseUrl: base, tlsVerify: true, allowedHosts: [], bouncerKey: 'good-bouncer' });
  assert.equal(r.reachable, false);
  assert.equal(r.error, 'blocked_address');
  assert.equal(seen.length, before);
});

test('the secret is sent to the target only, in the expected header', async () => {
  seen.length = 0;
  await probeLapi({ baseUrl: base, tlsVerify: true, allowedHosts: allowed, bouncerKey: 'good-bouncer' });
  assert.equal(seen[0].apiKey, 'good-bouncer');
  assert.ok(!seen[0].path.includes('good-bouncer')); // never in the URL
});
