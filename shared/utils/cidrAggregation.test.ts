import { describe, expect, test } from 'vitest';
import type { IpCategory } from '../types/ip.types.ts';
import { type AggregatableBlock, aggregateBlocks } from './cidrAggregation.ts';
import { bigIntToIpString, parseToCidr } from './ipUtils.ts';

let nextId = 0;
function block(cidr: string, extra: { expiresAt?: string | null; categories?: IpCategory[] } = {}): AggregatableBlock {
  const p = parseToCidr(cidr);
  nextId += 1;
  return {
    id: `${cidr}#${nextId}`,
    ipStart: BigInt(p.ipStart),
    ipEnd: BigInt(p.ipEnd),
    prefixLength: p.prefixLength,
    expiresAt: extra.expiresAt ?? null,
    categories: extra.categories ?? [],
  };
}

function cidrOf(merge: { ipStart: bigint; prefixLength: number }, version: 4 | 6 = 4): string {
  return `${bigIntToIpString(merge.ipStart, version)}/${merge.prefixLength}`;
}

describe('aggregateBlocks', () => {
  test('merges two aligned siblings into their parent', () => {
    const a = block('203.0.113.0/25');
    const b = block('203.0.113.128/25');
    const merges = aggregateBlocks([a, b], 32);
    expect(merges).toHaveLength(1);
    expect(cidrOf(merges[0])).toBe('203.0.113.0/24');
    expect(merges[0].sourceIds.sort()).toEqual([a.id, b.id].sort());
  });

  test('cascades until no more exact parent can be formed', () => {
    const blocks = ['198.51.100.0/26', '198.51.100.64/26', '198.51.100.128/26', '198.51.100.192/26'].map((c) =>
      block(c)
    );
    const merges = aggregateBlocks(blocks, 32);
    expect(merges.map((m) => cidrOf(m))).toEqual(['198.51.100.0/24']);
    expect(merges[0].sourceIds).toHaveLength(4);
  });

  test('never widens coverage: adjacent but misaligned blocks are not merged', () => {
    // 203.0.113.128/25 + 203.0.114.0/25 are adjacent, but their union is not a CIDR block.
    expect(aggregateBlocks([block('203.0.113.128/25'), block('203.0.114.0/25')], 32)).toEqual([]);
  });

  test('three quarters of a block only merge the aligned pair', () => {
    const merges = aggregateBlocks(
      [block('198.51.100.0/26'), block('198.51.100.64/26'), block('198.51.100.128/26')],
      32
    );
    expect(merges.map((m) => cidrOf(m))).toEqual(['198.51.100.0/25']);
  });

  test('blocks of different sizes are not merged together', () => {
    expect(aggregateBlocks([block('203.0.113.0/25'), block('203.0.113.128/26')], 32)).toEqual([]);
  });

  test('a missing expiry wins over a date, otherwise the latest date is kept', () => {
    const later = '2030-01-02T00:00:00.000Z';
    const earlier = '2030-01-01T00:00:00.000Z';
    const [withNull] = aggregateBlocks(
      [block('203.0.113.0/25', { expiresAt: earlier }), block('203.0.113.128/25', { expiresAt: null })],
      32
    );
    expect(withNull.expiresAt).toBeNull();

    const [withDates] = aggregateBlocks(
      [block('203.0.113.0/25', { expiresAt: earlier }), block('203.0.113.128/25', { expiresAt: later })],
      32
    );
    expect(withDates.expiresAt).toBe(later);
  });

  test('categories are merged without duplicates', () => {
    const [merge] = aggregateBlocks(
      [
        block('203.0.113.0/25', { categories: ['spam', 'botnet'] }),
        block('203.0.113.128/25', { categories: ['botnet', 'scanner'] }),
      ],
      32
    );
    expect(merge.categories.sort()).toEqual(['botnet', 'scanner', 'spam']);
  });

  test('works on IPv6', () => {
    const merges = aggregateBlocks([block('2001:db8::/33'), block('2001:db8:8000::/33')], 128);
    expect(merges.map((m) => cidrOf(m, 6))).toEqual(['2001:db8::/32']);
  });

  test('nothing to merge returns an empty list', () => {
    expect(aggregateBlocks([block('192.0.2.1')], 32)).toEqual([]);
    expect(aggregateBlocks([], 32)).toEqual([]);
  });
});
