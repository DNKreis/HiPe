import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import type { CscliResult } from './cscli.ts';
import { createRelayServer } from './server.ts';
import { parseAllowedLists, parseExpiration, parseListName, parseValue, parseValues } from './validate.ts';

const TOKEN = 'relay-test-token-0123456789-abcdefghij';

describe('input checks', () => {
  test('values are canonical IPs or CIDRs', () => {
    expect(parseValue('203.0.113.7')).toBe('203.0.113.7');
    expect(parseValue('203.0.113.7/32')).toBe('203.0.113.7');
    expect(parseValue('198.51.100.0/24')).toBe('198.51.100.0/24');
    expect(parseValue('2001:DB8::1')).toBe('2001:db8::1');
    expect(parseValues(['203.0.113.7', '203.0.113.7/32'])).toEqual(['203.0.113.7']);
  });

  test('invalid values, option-like values and broad ranges are refused', () => {
    for (const bad of ['not-an-ip', '-e', '--config=/x', '203.0.113.7/33', '1.2.3.4/24/1', '', 42]) {
      expect(() => parseValue(bad)).toThrow();
    }
    expect(() => parseValue('10.0.0.0/8')).toThrow(/too broad/);
    expect(() => parseValue('2001:db8::/16')).toThrow(/too broad/);
    expect(() => parseValues([])).toThrow();
  });

  test('list names never look like a cscli flag', () => {
    expect(parseListName('hipe-whitelist')).toBe('hipe-whitelist');
    for (const bad of ['-e', '--config', '.hidden', '', 'a/b', 'x'.repeat(65)]) {
      expect(() => parseListName(bad)).toThrow();
    }
    expect(() => parseAllowedLists('ok,--help')).toThrow();
  });

  test('expiration is a bounded number of seconds', () => {
    expect(parseExpiration(3600)).toBe('3600s');
    expect(parseExpiration(undefined)).toBeUndefined();
    expect(() => parseExpiration(10)).toThrow();
    expect(() => parseExpiration('1h')).toThrow();
  });
});

describe('relay server', () => {
  let base: string;
  let calls: string[][] = [];
  let next: CscliResult = { code: 0, stdout: '', stderr: '' };
  const logs: Record<string, unknown>[] = [];
  const server = createRelayServer({
    token: TOKEN,
    allowedLists: new Set(['hipe-whitelist', 'office']),
    cscli: async (args) => {
      calls.push(args);
      if (args[0] === 'version')
        return { code: 0, stdout: 'version: v1.8.2-3d369d64\nCodename: alphaga\n', stderr: '' };
      return next;
    },
    log: (entry) => logs.push(entry),
  });

  beforeAll(async () => {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));
  beforeEach(() => {
    calls = [];
    next = { code: 0, stdout: '', stderr: '' };
  });

  const post = (path: string, body: unknown, token = TOKEN) =>
    fetch(`${base}${path}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });

  test('health needs no token, the API does', async () => {
    expect((await fetch(`${base}/health`)).status).toBe(200);
    expect((await fetch(`${base}/v1/info`)).status).toBe(401);
    expect((await post('/v1/allowlists/office/add', { values: ['203.0.113.7'] }, 'wrong-token')).status).toBe(401);
    expect(calls).toEqual([]);
  });

  test('info reports the cscli version and the allowed lists', async () => {
    const res = await fetch(`${base}/v1/info`, { headers: { Authorization: `Bearer ${TOKEN}` } });
    expect(await res.json()).toEqual({
      ok: true,
      relay: 1,
      cscli: 'v1.8.2-3d369d64',
      allowedLists: ['hipe-whitelist', 'office'],
    });
  });

  test('add passes checked values, expiry and comment as separate arguments', async () => {
    const res = await post('/v1/allowlists/office/add', {
      values: ['203.0.113.7', '198.51.100.0/24'],
      expirationSeconds: 3600,
      comment: 'VPN\nlevel=error forged',
    });
    expect(res.status).toBe(200);
    expect(calls).toEqual([
      ['allowlists', 'add', 'office', '203.0.113.7', '198.51.100.0/24', '-e', '3600s', '-d', 'VPN level=error forged'],
    ]);
  });

  test('remove keeps the stored spelling and accepts broad ranges', async () => {
    const res = await post('/v1/allowlists/hipe-whitelist/remove', {
      values: ['203.0.113.7', '198.51.100.9/32', '10.0.0.0/8'],
    });
    expect(res.status).toBe(200);
    expect(calls).toEqual([['allowlists', 'remove', 'hipe-whitelist', '203.0.113.7', '198.51.100.9/32', '10.0.0.0/8']]);
    expect((await post('/v1/allowlists/hipe-whitelist/remove', { values: ['-e'] })).status).toBe(400);
  });

  test('create', async () => {
    const res = await post('/v1/allowlists', { name: 'office' });
    expect(res.status).toBe(201);
    expect(calls).toEqual([['allowlists', 'create', 'office', '-d', 'Managed from HiPe']]);
  });

  test('lists outside RELAY_ALLOWED_LISTS are refused before cscli runs', async () => {
    const res = await post('/v1/allowlists/other/remove', { values: ['203.0.113.7'] });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'list_not_allowed' });
    expect(calls).toEqual([]);
  });

  test('bad input never reaches cscli', async () => {
    expect((await post('/v1/allowlists/office/add', { values: ['-c', '/tmp/evil.yaml'] })).status).toBe(400);
    expect((await post('/v1/allowlists/office/add', { values: ['0.0.0.0/0'] })).status).toBe(400);
    expect((await post('/v1/allowlists/off%2Fice/add', { values: ['203.0.113.7'] })).status).toBe(400);
    expect(calls).toEqual([]);
  });

  test('cscli failures become error codes', async () => {
    next = { code: 1, stdout: '', stderr: "Error: cscli allowlists add: allowlist 'office' not found\n" };
    let res = await post('/v1/allowlists/office/add', { values: ['203.0.113.7'] });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: 'allowlist_not_found' });

    // cscli v1.8.2 logs some refusals at error level but exits 0.
    next = { code: 0, stdout: '', stderr: 'level=error msg="invalid ip address" module=db\n' };
    res = await post('/v1/allowlists/office/add', { values: ['203.0.113.7'] });
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'cscli_failed' });
    expect(logs.at(-1)).toMatchObject({ action: 'add', outcome: 'failed' });
  });
});
