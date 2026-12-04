import { describe, expect, test } from 'vitest';
import { formatScientific, ipv6Amount } from './addresses.ts';

describe('formatScientific', () => {
  test('writes small values in full', () => {
    expect(formatScientific(0n, 'en')).toBe('0');
    expect(formatScientific(999_999n, 'en')).toBe('999,999');
  });

  test('writes large values as a power of ten', () => {
    expect(formatScientific(2n ** 64n, 'en')).toBe('1.84 × 10¹⁹');
    expect(formatScientific(2n ** 128n, 'fr')).toBe('3,4 × 10³⁸');
  });
});

describe('ipv6Amount', () => {
  test('counts addresses below one /64', () => {
    expect(ipv6Amount(0n, 'en')).toEqual({ unit: 'addresses', value: '0' });
    expect(ipv6Amount(65_536n, 'en')).toEqual({ unit: 'addresses', value: '65,536' });
  });

  test('counts /64 blocks from one /64', () => {
    expect(ipv6Amount(2n ** 64n, 'en')).toEqual({ unit: 'blocks', value: '1' });
    expect(ipv6Amount(3n * 2n ** 64n + 2n ** 63n, 'en')).toEqual({ unit: 'blocks', value: '3.5' });
    expect(ipv6Amount(2n ** 83n, 'en')).toEqual({ unit: 'blocks', value: '524,288' });
    expect(ipv6Amount(2n ** 96n, 'en')).toEqual({ unit: 'blocks', value: '4.29 × 10⁹' });
    expect(ipv6Amount(2n ** 128n, 'en')).toEqual({ unit: 'blocks', value: '1.84 × 10¹⁹' });
  });
});
