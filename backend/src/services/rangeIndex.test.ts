import { parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { describe, expect, test } from 'vitest';
import { buildRangeIndex } from './rangeIndex.ts';

const range = (cidr: string) => {
  const p = parseToCidr(cidr);
  return { ipStart: p.ipStart, ipEnd: p.ipEnd, version: p.version };
};

describe('buildRangeIndex', () => {
  const index = buildRangeIndex(['10.0.0.0/8', '192.0.2.0/24', '198.51.100.64/26', '2001:db8::/32'].map(range));

  test('a range inside an indexed range is covered', () => {
    expect(index.covers(range('10.20.30.40'))).toBe(true);
    expect(index.covers(range('192.0.2.128/25'))).toBe(true);
    expect(index.covers(range('2001:db8:1::/48'))).toBe(true);
  });

  test('a range that only overlaps, or lies outside, is not covered', () => {
    expect(index.covers(range('192.0.2.0/23'))).toBe(false);
    expect(index.covers(range('198.51.100.0/26'))).toBe(false);
    expect(index.covers(range('203.0.113.1'))).toBe(false);
  });

  test('versions never mix', () => {
    expect(index.covers(range('::a00:1'))).toBe(false);
  });

  test('a wide range earlier in the order still covers later starts', () => {
    const nested = buildRangeIndex(['10.0.0.0/8', '10.1.0.0/16', '10.2.0.0/16'].map(range));
    expect(nested.covers(range('10.200.0.1'))).toBe(true);
  });

  test('an empty index covers nothing', () => {
    expect(buildRangeIndex([]).covers(range('192.0.2.1'))).toBe(false);
  });
});
