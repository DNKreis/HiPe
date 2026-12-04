import { describe, expect, test } from 'vitest';
import { packCountry, SegmentTable, unpackCountry, type Voter, voteSegments } from './segments.ts';

const table = (family: 4 | 6, ranges: [number | bigint, number | bigint, string][]) => {
  const t = new SegmentTable(family, 1);
  for (const [start, end, cc] of ranges) t.add(BigInt(start), BigInt(end), packCountry(cc));
  return t.normalize();
};
const rows = (t: SegmentTable) =>
  Array.from({ length: t.length }, (_, i) => [Number(t.start(i)), Number(t.end(i)), unpackCountry(t.country(i))]);
const vote = (voters: Voter[]) =>
  [...voteSegments(voters)].map((s) => [Number(s.start), Number(s.end), unpackCountry(s.country)]);

describe('segment tables', () => {
  test('join touching ranges of a country as they are added, grow, sort and clip overlaps', () => {
    const t = table(4, [
      [0, 9, 'FR'],
      [10, 19, 'FR'], // continues FR
      [20, 29, 'DE'],
      [5, 7, 'NL'], // inside FR: dropped
      [25, 40, 'BE'], // overlaps DE: clipped to 30-40
      [100, 100, 'US'],
      [50, 60, 'US'], // out of order
    ]);
    expect(rows(t)).toEqual([
      [0, 19, 'FR'],
      [20, 29, 'DE'],
      [30, 40, 'BE'],
      [50, 60, 'US'],
      [100, 100, 'US'],
    ]);
    expect(t.find(55n)).toBe(3);
    expect(t.find(45n)).toBe(-1);
  });

  test('IPv6 values and storage round trip', () => {
    const base = 0x20010db8n << 96n;
    const t = table(6, [
      [base, base + (1n << 96n) - 1n, 'FR'],
      [base + (1n << 96n), base + (2n << 96n) - 1n, 'DE'],
    ]);
    const copy = new SegmentTable(6);
    copy.decodeInto(t.encode(0, t.length));
    expect(copy.length).toBe(2);
    expect(copy.end(1)).toBe(base + (2n << 96n) - 1n);
    expect(unpackCountry(copy.country(1))).toBe('DE');
    const v4 = table(4, [[0xffffff00, 0xffffffff, 'ZZ']]);
    const back = new SegmentTable(4);
    back.decodeInto(v4.encode(0, 1));
    expect(back.end(0)).toBe(0xffffffffn);
  });
});

describe('vote between sources', () => {
  const a = { name: 'a', weight: 4, table: table(4, [[0, 99, 'FR']]) };
  const b = { name: 'b', weight: 3, table: table(4, [[50, 149, 'DE']]) };
  const c = {
    name: 'c',
    weight: 2,
    table: table(4, [
      [60, 69, 'DE'],
      [200, 209, 'US'],
    ]),
  };

  test('the strongest source wins alone; where it says nothing, the others fill', () => {
    expect(vote([a, b])).toEqual([
      [0, 49, 'FR'],
      [50, 99, 'FR'], // 4 against 3
      [100, 149, 'DE'],
    ]);
  });

  test('two sources that agree outweigh a stronger one; gaps stay out', () => {
    expect(vote([a, b, c])).toEqual([
      [0, 49, 'FR'],
      [50, 59, 'FR'],
      [60, 69, 'DE'], // 3 + 2 against 4
      [70, 99, 'FR'],
      [100, 149, 'DE'],
      [200, 209, 'US'],
    ]);
  });

  test('a tie goes to the first source given', () => {
    const d = { name: 'd', weight: 3, table: table(4, [[0, 9, 'NL']]) };
    const e = { name: 'e', weight: 3, table: table(4, [[0, 9, 'BE']]) };
    expect(vote([d, e])).toEqual([[0, 9, 'NL']]);
    expect(vote([e, d])).toEqual([[0, 9, 'BE']]);
  });

  test('reports who voted what', () => {
    const [, middle] = [...voteSegments([a, b])];
    expect(middle).toMatchObject({ voters: [0, 1], votes: [packCountry('FR'), packCountry('DE')] });
    expect([...voteSegments([])]).toEqual([]);
  });
});
