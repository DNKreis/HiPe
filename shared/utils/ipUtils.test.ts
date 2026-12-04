import { describe, expect, test } from 'vitest';
import { bigIntToIpString, detectVersion, formatIPv6, ipToPaddedBigIntString, parseToCidr } from './ipUtils.ts';

describe('parseToCidr', () => {
  test('a single IPv4 address becomes a /32', () => {
    expect(parseToCidr('192.0.2.5')).toEqual({
      cidr: '192.0.2.5/32',
      ipStart: '3221225989',
      ipEnd: '3221225989',
      prefixLength: 32,
      version: 4,
    });
  });

  test('a CIDR is normalised to its network address', () => {
    const parsed = parseToCidr('192.0.2.77/24');
    expect(parsed.cidr).toBe('192.0.2.0/24');
    expect(parsed.prefixLength).toBe(24);
    expect(BigInt(parsed.ipEnd) - BigInt(parsed.ipStart)).toBe(255n);
  });

  test('surrounding whitespace is ignored', () => {
    expect(parseToCidr('  198.51.100.7  ').cidr).toBe('198.51.100.7/32');
  });

  test('a single IPv6 address becomes a /128', () => {
    const parsed = parseToCidr('2001:db8::1');
    expect(parsed.version).toBe(6);
    expect(parsed.prefixLength).toBe(128);
    expect(parsed.ipStart).toBe(parsed.ipEnd);
  });

  test('IPv6 CIDRs are stored in RFC 5952 canonical form', () => {
    expect(parseToCidr('2001:DB8::/32').cidr).toBe('2001:db8::/32');
    expect(parseToCidr('2001:0db8:0000:0000:0000:0000:0000:0001').cidr).toBe('2001:db8::1/128');
  });

  test('bounds are zero-padded so that string order equals numeric order', () => {
    const v4 = parseToCidr('10.0.0.0/8');
    expect(v4.ipStart).toHaveLength(10);
    expect(v4.ipStart).toBe('0167772160');
    expect(parseToCidr('9.255.255.255').ipStart < v4.ipStart).toBe(true);

    const v6 = parseToCidr('::1');
    expect(v6.ipStart).toHaveLength(39);
  });

  test.each(['', 'abc', '1.2.3', '1.2.3.4/33', '1.2.3.4/', '2001:db8::/129', '::ffff:1.2.3.4'])(
    'rejects %j',
    (input) => {
      expect(() => parseToCidr(input)).toThrow();
    }
  );

  // Current behaviour: the whole address space is a valid entry (e.g. 0.0.0.0/0 in the whitelist would allow every
  // client through forward-auth). Whether to guard against it is an open product decision.
  test('accepts the whole IPv4 space (0.0.0.0/0)', () => {
    expect(parseToCidr('0.0.0.0/0')).toMatchObject({ prefixLength: 0, ipStart: '0000000000', ipEnd: '4294967295' });
  });
});

describe('detectVersion', () => {
  test.each([
    ['192.0.2.1', 4],
    ['192.0.2.0/24', 4],
    ['2001:db8::1', 6],
    ['2001:db8::/48', 6],
    ['not-an-ip', null],
  ])('%j -> %j', (input, expected) => {
    expect(detectVersion(input)).toBe(expected);
  });
});

describe('ipToPaddedBigIntString', () => {
  test('pads IPv4 to 10 digits and IPv6 to 39 digits', () => {
    expect(ipToPaddedBigIntString('0.0.0.1')).toEqual({ value: '0000000001', version: 4 });
    expect(ipToPaddedBigIntString('255.255.255.255')).toEqual({ value: '4294967295', version: 4 });
    expect(ipToPaddedBigIntString('::1')).toEqual({ value: `${'0'.repeat(38)}1`, version: 6 });
  });

  test('rejects an invalid address', () => {
    expect(() => ipToPaddedBigIntString('300.1.1.1')).toThrow();
  });
});

describe('bigIntToIpString', () => {
  test('round-trips IPv4', () => {
    const { ipStart } = parseToCidr('203.0.113.64/26');
    expect(bigIntToIpString(BigInt(ipStart), 4)).toBe('203.0.113.64');
  });

  test('round-trips IPv6 in canonical form', () => {
    const { ipStart } = parseToCidr('2001:db8:4::/48');
    expect(bigIntToIpString(BigInt(ipStart), 6)).toBe('2001:db8:4::');
  });
});

describe('formatIPv6 (RFC 5952)', () => {
  const v6 = (text: string) => BigInt(ipToPaddedBigIntString(text).value);
  test.each([
    ['::', '::'],
    ['::1', '::1'],
    ['1::', '1::'],
    ['2001:DB8::1', '2001:db8::1'],
    ['2001:db8:0:1:1:1:1:1', '2001:db8:0:1:1:1:1:1'], // a single zero group is not shortened
    ['2001:0:0:1:0:0:0:1', '2001:0:0:1::1'], // the longest run is shortened
    ['2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1'], // on a tie, the first run
    ['fe80:0000:0000:0000:0204:61ff:fe9d:f156', 'fe80::204:61ff:fe9d:f156'],
  ])('%s -> %s', (input, expected) => {
    expect(formatIPv6(v6(input))).toBe(expected);
  });
});
