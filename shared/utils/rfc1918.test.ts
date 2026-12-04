import { describe, expect, test } from 'vitest';
import { parseToCidr } from './ipUtils.ts';
import { isFullyInRfc1918 } from './rfc1918.ts';

function inRfc1918(cidr: string): boolean {
  const { ipStart, ipEnd } = parseToCidr(cidr);
  return isFullyInRfc1918(BigInt(ipStart), BigInt(ipEnd));
}

describe('isFullyInRfc1918', () => {
  test.each(['10.0.0.0/8', '10.1.2.3', '172.16.0.0/12', '172.31.255.255', '192.168.0.0/16', '192.168.10.0/24'])(
    '%s is private',
    (cidr) => {
      expect(inRfc1918(cidr)).toBe(true);
    }
  );

  test.each(['9.255.255.255', '11.0.0.0', '172.15.255.255', '172.32.0.0', '192.167.255.255', '192.169.0.0', '8.8.8.8'])(
    '%s is not private',
    (cidr) => {
      expect(inRfc1918(cidr)).toBe(false);
    }
  );

  test('a range that only overlaps a private block is not fully private', () => {
    expect(inRfc1918('10.0.0.0/7')).toBe(false);
    expect(inRfc1918('172.0.0.0/8')).toBe(false);
  });
});
