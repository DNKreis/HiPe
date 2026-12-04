// Number of distinct addresses covered by a set of ranges: overlapping or adjacent ranges count once. Ranges must come
// sorted by start (string order of the zero-padded bounds is numeric order). BigInt: an IPv6 range can hold 2^128.

export interface AddressCounter {
  add(ipStart: string, ipEnd: string): void;
  total(): bigint;
}

export function addressCounter(): AddressCounter {
  let sum = 0n;
  let start: bigint | null = null; // current merged run [start, end]
  let end = 0n;
  return {
    add(ipStart, ipEnd) {
      const s = BigInt(ipStart);
      const e = BigInt(ipEnd);
      if (start === null || s > end + 1n) {
        if (start !== null) sum += end - start + 1n;
        start = s;
        end = e;
      } else if (e > end) {
        end = e;
      }
    },
    total() {
      return start === null ? sum : sum + end - start + 1n;
    },
  };
}
