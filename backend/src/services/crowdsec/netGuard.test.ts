import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, test } from 'vitest';
import {
  type AllowedHostEntry,
  classifyAddress,
  guardedRequest,
  NetGuardError,
  parseAllowedHost,
  parseIpBytes,
  parseLapiUrl,
} from './netGuard.ts';

// --- Address classification --------------------------------------------------------------------

test('classifyAddress: IPv4', () => {
  const cases: [string, 'public' | 'private' | 'denied'][] = [
    ['8.8.8.8', 'public'],
    ['1.1.1.1', 'public'],
    ['172.15.255.255', 'public'],
    ['172.32.0.1', 'public'],
    ['100.63.255.255', 'public'],
    ['10.0.0.1', 'private'],
    ['172.16.0.1', 'private'],
    ['172.31.255.255', 'private'],
    ['192.168.1.10', 'private'],
    ['127.0.0.1', 'private'],
    ['100.64.0.1', 'private'],
    ['100.127.255.255', 'private'],
    ['169.254.169.254', 'denied'],
    ['169.254.0.1', 'denied'],
    ['0.0.0.0', 'denied'],
    ['224.0.0.1', 'denied'],
    ['240.0.0.1', 'denied'],
    ['255.255.255.255', 'denied'],
  ];
  for (const [ip, expected] of cases) assert.equal(classifyAddress(ip), expected, ip);
});

test('classifyAddress: IPv6 and forms embedding IPv4', () => {
  const cases: [string, 'public' | 'private' | 'denied'][] = [
    ['2606:4700:4700::1111', 'public'],
    ['::1', 'private'],
    ['fd12:3456:789a::1', 'private'],
    ['fc00::1', 'private'],
    ['::', 'denied'],
    ['fe80::1', 'denied'],
    ['fe80::1%eth0', 'denied'],
    ['ff02::1', 'denied'],
    ['fd00:ec2::254', 'denied'],
    ['::ffff:169.254.169.254', 'denied'],
    ['::ffff:a9fe:a9fe', 'denied'],
    ['::ffff:10.0.0.1', 'private'],
    ['::ffff:8.8.8.8', 'public'],
    ['::127.0.0.1', 'private'],
    ['::169.254.169.254', 'denied'],
    ['64:ff9b::a9fe:a9fe', 'denied'],
    ['2002:a9fe:a9fe::1', 'denied'],
  ];
  for (const [ip, expected] of cases) assert.equal(classifyAddress(ip), expected, ip);
});

test('classifyAddress: a value that is not an IP is denied', () => {
  for (const v of ['', 'localhost', '999.1.1.1', 'not-an-ip', '1.2.3']) {
    assert.equal(classifyAddress(v), 'denied', v);
  }
});

test('parseIpBytes: compressed IPv6 forms', () => {
  assert.deepEqual(parseIpBytes('::1'), [...Array(15).fill(0), 1]);
  assert.deepEqual(parseIpBytes('1::'), [0, 1, ...Array(14).fill(0)]);
  assert.equal(parseIpBytes('1:2:3:4:5:6:7:8')?.length, 16);
  assert.equal(parseIpBytes('1::2::3'), null);
});

// --- Allowed private hosts ---------------------------------------------------------------------

test('parseAllowedHost: host, IP, CIDR, and invalid entries', () => {
  assert.deepEqual(parseAllowedHost('Crowdsec.LAN'), { kind: 'host', host: 'crowdsec.lan' });
  assert.deepEqual(parseAllowedHost('10.0.0.5'), { kind: 'cidr', bytes: [10, 0, 0, 5], prefix: 32 });
  assert.deepEqual(parseAllowedHost('10.0.0.0/8'), { kind: 'cidr', bytes: [10, 0, 0, 0], prefix: 8 });
  assert.equal(parseAllowedHost('10.0.0.0/33'), null);
  assert.equal(parseAllowedHost('exemple.lan/24'), null);
  assert.equal(parseAllowedHost('bad host!'), null);
  assert.equal(parseAllowedHost(''), null);
});

// --- LAPI URL ----------------------------------------------------------------------------------

test('parseLapiUrl: https by default, http only when explicit', () => {
  assert.equal(parseLapiUrl('https://lapi.example.com:8080/', { allowInsecureHttp: false }).url.pathname, '/');
  assert.equal(parseLapiUrl('https://lapi.example.com/base//', { allowInsecureHttp: false }).url.pathname, '/base');
  assert.throws(() => parseLapiUrl('http://lapi.example.com', { allowInsecureHttp: false }), NetGuardError);
  assert.equal(parseLapiUrl('http://lapi.example.com', { allowInsecureHttp: true }).secure, false);
});

test('parseLapiUrl: refuses exotic scheme, credentials, query, fragment', () => {
  const bad = [
    'ftp://x.example.com',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'https://user:pw@lapi.example.com',
    'https://lapi.example.com/?a=1',
    'https://lapi.example.com/#frag',
    'not a url',
  ];
  for (const u of bad) {
    assert.throws(() => parseLapiUrl(u, { allowInsecureHttp: true }), NetGuardError, u);
  }
});

// --- Guarded requests (real local server) -----------------------------------------------------

let server: http.Server;
let port: number;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    if (req.url === '/ok') {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ ok: true, key: req.headers['x-api-key'] ?? null }));
    } else if (req.url === '/redirect') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data' });
      res.end();
    } else if (req.url === '/big') {
      res.end('x'.repeat(2 * 1024 * 1024));
    } else if (req.url === '/slow') {
      // never answers
    } else {
      res.writeHead(404).end();
    }
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
});

afterAll(() => {
  server.closeAllConnections?.();
  server.close();
});

const allow = (...raw: string[]): AllowedHostEntry[] =>
  raw.map((r) => parseAllowedHost(r)).filter((e): e is AllowedHostEntry => e !== null);

async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return 'no_error';
  } catch (err) {
    return err instanceof NetGuardError ? err.code : `other:${String(err)}`;
  }
}

test('loopback (literal IP) refused without permission, accepted with it', async () => {
  const url = new URL(`http://127.0.0.1:${port}`);
  assert.equal(await codeOf(guardedRequest(url, '/ok', { allowedHosts: [] })), 'blocked_address');

  const res = await guardedRequest(url, '/ok', { allowedHosts: allow('127.0.0.0/8') });
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(res.body), { ok: true, key: null });
});

test('name resolving to a private IP: refused (DNS rebinding), accepted when the host is allowed', async () => {
  const url = new URL(`http://lapi.example.test:${port}`);
  const lookupAll = async () => [{ address: '127.0.0.1', family: 4 }];

  assert.equal(await codeOf(guardedRequest(url, '/ok', { allowedHosts: [], lookupAll })), 'blocked_address');

  const res = await guardedRequest(url, '/ok', { allowedHosts: allow('lapi.example.test'), lookupAll });
  assert.equal(res.status, 200);
});

test('a single denied address among several resolved ones is enough to refuse', async () => {
  const url = new URL(`http://lapi.example.test:${port}`);
  const lookupAll = async () => [
    { address: '127.0.0.1', family: 4 },
    { address: '169.254.169.254', family: 4 },
  ];
  assert.equal(
    await codeOf(guardedRequest(url, '/ok', { allowedHosts: allow('lapi.example.test', '127.0.0.1'), lookupAll })),
    'blocked_address'
  );
});

test('denied ranges can never be overridden by the admin list', async () => {
  const meta = new URL('http://169.254.169.254');
  assert.equal(
    await codeOf(
      guardedRequest(meta, '/latest/meta-data', { allowedHosts: allow('169.254.169.254', '169.254.0.0/16') })
    ),
    'blocked_address'
  );

  const viaDns = new URL(`http://metadata.example.test:${port}`);
  assert.equal(
    await codeOf(
      guardedRequest(viaDns, '/ok', {
        allowedHosts: allow('metadata.example.test', '169.254.0.0/16'),
        lookupAll: async () => [{ address: '169.254.169.254', family: 4 }],
      })
    ),
    'blocked_address'
  );
});

test('redirects are not followed', async () => {
  const url = new URL(`http://127.0.0.1:${port}`);
  const res = await guardedRequest(url, '/redirect', { allowedHosts: allow('127.0.0.1') });
  assert.equal(res.status, 302);
});

test('response too large: aborted', async () => {
  const url = new URL(`http://127.0.0.1:${port}`);
  const code = await codeOf(guardedRequest(url, '/big', { allowedHosts: allow('127.0.0.1'), maxBytes: 64 * 1024 }));
  assert.equal(code, 'response_too_large');
});

test('timeout exceeded', async () => {
  const url = new URL(`http://127.0.0.1:${port}`);
  const code = await codeOf(guardedRequest(url, '/slow', { allowedHosts: allow('127.0.0.1'), timeoutMs: 300 }));
  assert.equal(code, 'timeout');
});

test('headers (bouncer key) are sent', async () => {
  const url = new URL(`http://127.0.0.1:${port}`);
  const res = await guardedRequest(url, '/ok', {
    allowedHosts: allow('127.0.0.1'),
    headers: { 'X-Api-Key': 'abc' },
  });
  assert.equal(JSON.parse(res.body).key, 'abc');
});

test('unknown host: dns_error', async () => {
  const url = new URL(`http://absent.example.test:${port}`);
  const code = await codeOf(
    guardedRequest(url, '/ok', {
      allowedHosts: [],
      lookupAll: async () => {
        throw Object.assign(new Error('nope'), { code: 'ENOTFOUND' });
      },
    })
  );
  assert.equal(code, 'dns_error');
});
