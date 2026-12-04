import { parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { describe, expect, test } from 'vitest';
import { clientIpFrom, normaliseIp } from './clientIp.ts';

const TRAEFIK = '10.20.0.2';
const trusted = ['10.20.0.0/24', '10.0.0.0/8'].map((c) => parseToCidr(c));

function headers(values: Record<string, string>) {
  return (name: string) => values[name.toLowerCase()];
}

describe('clientIpFrom', () => {
  test('without trusted proxies, the connection address is the client and headers are ignored', () => {
    expect(clientIpFrom('203.0.113.9', headers({ 'x-forwarded-for': '192.0.2.10' }), [])).toBe('203.0.113.9');
  });

  test('a request that does not come from a trusted proxy cannot spoof its address', () => {
    expect(clientIpFrom('203.0.113.9', headers({ 'x-forwarded-for': '192.0.2.10' }), trusted)).toBe('203.0.113.9');
  });

  test('behind a trusted proxy, the address it appended is the client', () => {
    expect(clientIpFrom(TRAEFIK, headers({ 'x-forwarded-for': '198.51.100.7' }), trusted)).toBe('198.51.100.7');
  });

  test('addresses a client put in front of the chain are ignored', () => {
    // The client sent "X-Forwarded-For: 192.0.2.10" itself; the proxy appended the real address.
    const h = headers({ 'x-forwarded-for': '192.0.2.10, 198.51.100.7' });
    expect(clientIpFrom(TRAEFIK, h, trusted)).toBe('198.51.100.7');
  });

  test('trusted intermediate proxies are skipped, from the right', () => {
    const h = headers({ 'x-forwarded-for': '198.51.100.7, 10.1.2.3' });
    expect(clientIpFrom(TRAEFIK, h, trusted)).toBe('198.51.100.7');
  });

  test('a chain of trusted hops only: the leftmost is the client', () => {
    expect(clientIpFrom(TRAEFIK, headers({ 'x-forwarded-for': '10.9.9.9' }), trusted)).toBe('10.9.9.9');
    expect(clientIpFrom(TRAEFIK, headers({}), trusted)).toBe(TRAEFIK);
  });

  test('a malformed header from a trusted proxy gives no address (fail-closed)', () => {
    expect(clientIpFrom(TRAEFIK, headers({ 'x-forwarded-for': 'not-an-ip' }), trusted)).toBeNull();
  });

  test('IPv4-mapped IPv6 addresses are treated as IPv4', () => {
    expect(normaliseIp('::ffff:10.20.0.2')).toBe('10.20.0.2');
    expect(clientIpFrom('::ffff:10.20.0.2', headers({ 'x-forwarded-for': '198.51.100.7' }), trusted)).toBe(
      '198.51.100.7'
    );
  });
});
