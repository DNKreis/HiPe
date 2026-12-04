import { parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { describe, expect, test } from 'vitest';
import { addressCounter } from './addressCount.ts';

function count(cidrs: string[]): bigint {
  const counter = addressCounter();
  const ranges = cidrs.map((c) => parseToCidr(c)).sort((a, b) => (a.ipStart < b.ipStart ? -1 : 1));
  for (const r of ranges) counter.add(r.ipStart, r.ipEnd);
  return counter.total();
}

describe('addressCounter', () => {
  test('counts the size of each block', () => {
    expect(count([])).toBe(0n);
    expect(count(['192.0.2.1'])).toBe(1n);
    expect(count(['192.0.2.0/31'])).toBe(2n);
    expect(count(['192.0.2.0/30', '198.51.100.0/24'])).toBe(260n);
  });

  test('counts overlapping and nested ranges once', () => {
    expect(count(['192.0.2.0/24', '192.0.2.7', '192.0.2.128/25'])).toBe(256n);
    expect(count(['192.0.2.0/25', '192.0.2.128/25', '192.0.3.0/24'])).toBe(512n);
  });

  test('handles the whole IPv6 space', () => {
    expect(count(['::/0', '2001:db8::/32'])).toBe(2n ** 128n);
    expect(count(['2001:db8::/64', '2001:db8:0:1::/64'])).toBe(2n ** 65n);
  });
});
