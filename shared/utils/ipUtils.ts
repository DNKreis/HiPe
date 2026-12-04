import { IPv4, IPv4CidrRange, IPv6, IPv6CidrRange, Validator } from 'ip-num';
import type { IpVersion } from '../types/ip.types.ts';

// Padding length: the largest IPv4 number (4294967295) has 10 digits,
// the largest IPv6 number (340282366920938463463374607431768211455) has 39.
// Padding makes string comparison ("9" > "10") give the same result
// as numeric comparison, which the Mongo queries on ipStart/ipEnd rely on.
// Padding lengths are computed from the actual maximum values,
// rather than counted by hand (error-prone).
const IPV4_MAX = 2n ** 32n - 1n;
const IPV6_MAX = 2n ** 128n - 1n;

const IPV4_PAD_LENGTH = IPV4_MAX.toString().length; // 10
const IPV6_PAD_LENGTH = IPV6_MAX.toString().length; // 39

function padBigInt(value: bigint, length: number): string {
  return value.toString().padStart(length, '0');
}

export interface ParsedCidr {
  cidr: string;
  ipStart: string;
  ipEnd: string;
  prefixLength: number;
  version: IpVersion;
}

// Tells whether a string is an IPv4 or an IPv6 (with or without /prefix)
export function detectVersion(value: string): IpVersion | null {
  const raw = value.split('/')[0].trim();
  if (Validator.isValidIPv4String(raw)[0]) return 4;
  if (Validator.isValidIPv6String(raw)[0]) return 6;
  return null;
}

// Central function: accepts a single IP or a CIDR, always returns a normalised CIDR + bounds
export function parseToCidr(input: string): ParsedCidr {
  const trimmed = input.trim();
  const hasPrefix = trimmed.includes('/');
  const rawIp = trimmed.split('/')[0];

  const version = detectVersion(trimmed);
  if (!version) {
    throw new Error(`Invalid IP address: "${input}"`);
  }

  if (version === 4) {
    const cidrStr = hasPrefix ? trimmed : `${rawIp}/32`;
    const [valid, errors] = Validator.isValidIPv4CidrNotation(cidrStr);
    if (!valid) throw new Error(`Invalid IPv4 CIDR: "${input}" (${errors.join(', ')})`);

    const range = IPv4CidrRange.fromCidr(cidrStr);
    const first = range.getFirst();
    const last = range.getLast();
    const prefixLength = Number(cidrStr.split('/')[1]);

    return {
      cidr: `${first.toString()}/${prefixLength}`,
      ipStart: padBigInt(first.getValue(), IPV4_PAD_LENGTH),
      ipEnd: padBigInt(last.getValue(), IPV4_PAD_LENGTH),
      prefixLength,
      version: 4,
    };
  }

  // IPv6
  const cidrStr = hasPrefix ? trimmed : `${rawIp}/128`;
  const [valid, errors] = Validator.isValidIPv6CidrNotation(cidrStr);
  if (!valid) throw new Error(`Invalid IPv6 CIDR: "${input}" (${errors.join(', ')})`);

  const range = IPv6CidrRange.fromCidr(cidrStr);
  const first = range.getFirst();
  const last = range.getLast();
  const prefixLength = Number(cidrStr.split('/')[1]);

  return {
    cidr: `${formatIPv6(first.getValue())}/${prefixLength}`,
    ipStart: padBigInt(first.getValue(), IPV6_PAD_LENGTH),
    ipEnd: padBigInt(last.getValue(), IPV6_PAD_LENGTH),
    prefixLength,
    version: 6,
  };
}

// Converts a single IP (no CIDR) to a padded string, for a one-off lookup
export function ipToPaddedBigIntString(ip: string): { value: string; version: IpVersion } {
  const version = detectVersion(ip);
  if (!version) throw new Error(`Invalid IP address: "${ip}"`);

  if (version === 4) {
    const parsed = IPv4.fromString(ip);
    return { value: padBigInt(parsed.getValue(), IPV4_PAD_LENGTH), version: 4 };
  }

  const parsed = IPv6.fromString(ip);
  return { value: padBigInt(parsed.getValue(), IPV6_PAD_LENGTH), version: 6 };
}

// Canonical text form of an IPv6 address (RFC 5952): lower-case hexadecimal, no leading zeros, the longest run of
// two or more zero groups (the first one on a tie) shortened to "::".
export function formatIPv6(value: bigint): string {
  const groups: string[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(((value >> shift) & 0xffffn).toString(16));
  }
  let bestStart = -1;
  let bestLength = 1; // a single zero group is never shortened
  for (let i = 0; i < 8; ) {
    if (groups[i] !== '0') {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === '0') j++;
    if (j - i > bestLength) {
      bestStart = i;
      bestLength = j - i;
    }
    i = j;
  }
  if (bestStart === -1) return groups.join(':');
  return `${groups.slice(0, bestStart).join(':')}::${groups.slice(bestStart + bestLength).join(':')}`;
}

// Text form of an address from its numeric value (the supernet job rebuilds merged CIDRs with it).
export function bigIntToIpString(value: bigint, version: IpVersion): string {
  if (version === 4) {
    const octets = [24n, 16n, 8n, 0n].map((shift) => (value >> shift) & 0xffn);
    return octets.join('.');
  }
  return formatIPv6(value);
}
