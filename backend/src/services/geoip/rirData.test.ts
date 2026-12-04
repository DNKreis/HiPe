import { describe, expect, test } from 'vitest';
import { createLineSplitter, mergeRanges, parseRirLine, rangeToCidrs } from './rirData.ts';

const cidrs = (start: string, count: number) => {
  const record = parseRirLine(`ripencc|FR|ipv4|${start}|${count}|20200101|allocated|abc`);
  if (!record) throw new Error('not parsed');
  return [...rangeToCidrs(record.range, 4)];
};

describe('RIR delegation data', () => {
  test('keeps allocated and assigned blocks with a country only', () => {
    expect(parseRirLine('ripencc|FR|ipv4|2.0.0.0|1048576|20100712|allocated|x')).toMatchObject({
      cc: 'FR',
      family: 4,
      range: { start: 0x02000000n, end: 0x020fffffn },
    });
    expect(parseRirLine('arin|US|ipv6|2001:db8::|32|20100712|assigned|x')).toMatchObject({ cc: 'US', family: 6 });
    for (const line of [
      '2|ripencc|20261025|135712|19830705|20261024|+0100',
      'ripencc|*|ipv4|*|69000|summary',
      '# comment',
      '',
      'apnic||ipv6|2001:db8::|32|20100712|assigned|x',
      'afrinic|ZZ|ipv4|41.0.0.0|256||reserved|',
      'ripencc|FR|ipv4|2.0.0.0|1048576|20100712|available|x',
      'ripencc|FR|asn|3215|1|19930901|allocated|x',
      'ripencc|FR|ipv4|300.0.0.0|256|20100712|allocated|x',
      'arin|US|ipv6|2001:db8::1|32|20100712|assigned|x', // not aligned on its prefix
    ]) {
      expect(parseRirLine(line)).toBeNull();
    }
  });

  test('splits an IPv4 block that is not a power of 2 into the fewest CIDRs', () => {
    expect(cidrs('192.0.2.0', 256)).toEqual(['192.0.2.0/24']);
    expect(cidrs('192.0.2.0', 384)).toEqual(['192.0.2.0/24', '192.0.3.0/25']);
    expect(cidrs('192.0.2.64', 192)).toEqual(['192.0.2.64/26', '192.0.2.128/25']);
    expect(cidrs('0.0.0.0', 2 ** 32)).toEqual(['0.0.0.0/0']);
  });

  test('IPv6 CIDRs are written in RFC 5952 form', () => {
    const record = parseRirLine('ripencc|DE|ipv6|2001:0DB8:0000::|29|20100712|allocated|x');
    expect([...rangeToCidrs(record?.range ?? { start: 0n, end: 0n }, 6)]).toEqual(['2001:db8::/29']);
  });

  test('merges overlapping and adjacent ranges', () => {
    expect(
      mergeRanges([
        { start: 20n, end: 29n },
        { start: 0n, end: 9n },
        { start: 10n, end: 12n },
        { start: 11n, end: 15n },
      ])
    ).toEqual([
      { start: 0n, end: 15n },
      { start: 20n, end: 29n },
    ]);
  });

  test('splits lines across chunks', () => {
    const lines: string[] = [];
    const splitter = createLineSplitter((line) => lines.push(line));
    splitter.push('a|b\r\nc');
    splitter.push('|d\nlast');
    splitter.end();
    expect(lines).toEqual(['a|b', 'c|d', 'last']);
  });
});

describe('range subtraction', () => {
  test('keeps what the coverage leaves', async () => {
    const { subtractRanges } = await import('./rirData.ts');
    const r = (start: number, end: number) => ({ start: BigInt(start), end: BigInt(end) });
    expect(subtractRanges([r(0, 99)], [r(10, 19), r(50, 59)])).toEqual([r(0, 9), r(20, 49), r(60, 99)]);
    expect(subtractRanges([r(0, 9), r(20, 29)], [r(5, 24)])).toEqual([r(0, 4), r(25, 29)]);
    expect(subtractRanges([r(10, 20)], [r(0, 100)])).toEqual([]);
    expect(subtractRanges([r(10, 20)], [])).toEqual([r(10, 20)]);
    expect(subtractRanges([r(0, 9), r(100, 109)], [r(50, 60)])).toEqual([r(0, 9), r(100, 109)]);
  });
});

describe('binary range chunks', () => {
  test('round trip, split into chunks under 1 MB', async () => {
    const { decodeRanges, encodeRanges } = await import('./rirData.ts');
    const v6 = Array.from({ length: 60_000 }, (_, i) => ({
      start: (0x20010db8n << 96n) + BigInt(i) * 2n ** 64n,
      end: (0x20010db8n << 96n) + BigInt(i) * 2n ** 64n + 2n ** 63n,
    }));
    const chunks = encodeRanges(v6, 6);
    expect(chunks.length).toBe(3);
    expect(Math.max(...chunks.map((c) => c.data.length))).toBeLessThan(1024 * 1024);
    expect(chunks.flatMap((c) => [...decodeRanges(c.data, 6)])).toEqual(v6);
    const v4 = [
      { start: 0n, end: 255n },
      { start: 0xffffff00n, end: 0xffffffffn },
    ];
    const [one] = encodeRanges(v4, 4);
    expect(one.count).toBe(2);
    expect([...decodeRanges(one.data, 4)]).toEqual(v4);
  });
});
