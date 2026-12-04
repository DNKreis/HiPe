import { parseToCidr } from './ipUtils.ts';

// These 3 ranges must never be created nor changed automatically (supernetting,
// external feed sync...), whatever the feature that handles them.
const RFC1918_CIDRS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'];

const RFC1918_RANGES = RFC1918_CIDRS.map((cidr) => {
  const parsed = parseToCidr(cidr);
  return { ipStart: BigInt(parsed.ipStart), ipEnd: BigInt(parsed.ipEnd) };
});

// IPv6 has no RFC1918 equivalent relevant here: always false for version 6.
export function isFullyInRfc1918(ipStart: bigint, ipEnd: bigint): boolean {
  return RFC1918_RANGES.some((r) => ipStart >= r.ipStart && ipEnd <= r.ipEnd);
}
