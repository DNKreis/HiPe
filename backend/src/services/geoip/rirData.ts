import { bigIntToIpString } from '@hipe/shared/utils/ipUtils.ts';

// Reading the RIR delegation files ("delegated-<rir>-extended-latest") and turning their blocks into CIDRs.
//
// Format (one record per line, "|"-separated): registry|cc|type|start|value|date|status[|opaque-id…]
//   - ipv4: value = number of addresses from start (not always a power of 2: one record may need several CIDRs);
//   - ipv6: value = prefix length;
//   - only allocated / assigned blocks with a country are kept (available / reserved space has none).
// A version line ("2|ripencc|…") and summary lines ("ripencc|*|ipv4|*|…") come first; comments start with "#".

export type Family = 4 | 6;

// Inclusive range of addresses.
export interface Range {
  start: bigint;
  end: bigint;
}

export interface RirRecord {
  cc: string;
  family: Family;
  range: Range;
}

const V4_MAX = (1n << 32n) - 1n;
const V6_MAX = (1n << 128n) - 1n;

export function parseIpv4(text: string): bigint | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null;
    value = (value << 8n) | BigInt(part);
  }
  return value;
}

export function parseIpv6(text: string): bigint | null {
  if (!/^[0-9a-fA-F:]+$/.test(text)) return null;
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    value = (value << 16n) | BigInt(`0x${group}`);
  }
  return value;
}

// One line of a delegation file; null for headers, summaries, comments and records without a usable block.
export function parseRirLine(line: string): RirRecord | null {
  if (line === '' || line.startsWith('#')) return null;
  const f = line.split('|');
  if (f.length < 7) return null;
  const [, cc, type, start, value, , status] = f;
  if (status !== 'allocated' && status !== 'assigned') return null;
  if (!/^[A-Z]{2}$/.test(cc)) return null;
  if (type === 'ipv4') {
    const first = parseIpv4(start);
    const count = /^\d+$/.test(value) ? BigInt(value) : 0n;
    if (first === null || count < 1n || first + count - 1n > V4_MAX) return null;
    return { cc, family: 4, range: { start: first, end: first + count - 1n } };
  }
  if (type === 'ipv6') {
    const first = parseIpv6(start);
    const length = /^\d+$/.test(value) ? Number(value) : -1;
    if (first === null || length < 0 || length > 128) return null;
    const size = 1n << BigInt(128 - length);
    if (first % size !== 0n) return null; // not aligned on its prefix
    return { cc, family: 6, range: { start: first, end: first + size - 1n } };
  }
  return null;
}

// Feeds text chunks, calls onLine for each complete line (a line may span chunks). Memory stays at one line.
export function createLineSplitter(onLine: (line: string) => void) {
  let rest = '';
  return {
    push(chunk: string) {
      const text = rest + chunk;
      const lines = text.split('\n');
      rest = lines.pop() ?? '';
      for (const line of lines) onLine(line.replace(/\r$/, ''));
    },
    end() {
      if (rest) onLine(rest.replace(/\r$/, ''));
      rest = '';
    },
  };
}

// Sorted, with overlapping and adjacent ranges joined.
export function mergeRanges(ranges: Range[]): Range[] {
  const sorted = [...ranges].sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0));
  const out: Range[] = [];
  for (const range of sorted) {
    const last = out[out.length - 1];
    if (last && range.start <= last.end + 1n) {
      if (range.end > last.end) last.end = range.end;
    } else out.push({ ...range });
  }
  return out;
}

// The fewest CIDRs that cover exactly one range.
export function* rangeToCidrs(range: Range, family: Family): Generator<string> {
  const bits = family === 4 ? 32 : 128;
  const max = family === 4 ? V4_MAX : V6_MAX;
  let start = range.start;
  while (start <= range.end) {
    // Largest block aligned on start that stays inside the range.
    let size = start === 0n ? max + 1n : start & -start;
    while (start + size - 1n > range.end) size >>= 1n;
    let prefix = bits;
    for (let s = size; s > 1n; s >>= 1n) prefix--;
    yield `${bigIntToIpString(start, family)}/${prefix}`;
    start += size;
  }
}

// The parts of `ranges` outside `coverage` (both sorted and merged, as mergeRanges returns them).
export function subtractRanges(ranges: Range[], coverage: Range[]): Range[] {
  const out: Range[] = [];
  let c = 0;
  for (const range of ranges) {
    let start = range.start;
    while (c < coverage.length && coverage[c].end < start) c++;
    let k = c;
    while (start <= range.end) {
      const cover = coverage[k];
      if (!cover || cover.start > range.end) {
        out.push({ start, end: range.end });
        break;
      }
      if (cover.start > start) out.push({ start, end: cover.start - 1n });
      start = cover.end + 1n;
      k++;
    }
  }
  return out;
}

// Ranges as binary chunks for storage: start and end of each range, big-endian, 4 bytes each for IPv4, 16 for IPv6.
// A chunk stays well under the 16 MB document limit (about 800 kB).
const CHUNK_BYTES = 800 * 1024;

// Zero-padded hexadecimal of an address: compares as text in address order (chunk bounds, lookups).
export const addressKey = (value: bigint, family: Family) => value.toString(16).padStart(family === 4 ? 8 : 32, '0');

export function encodeRanges(
  ranges: Range[],
  family: Family
): { count: number; first: string; last: string; data: Buffer }[] {
  const width = family === 4 ? 4 : 16;
  const perChunk = Math.floor(CHUNK_BYTES / (2 * width));
  const out: { count: number; first: string; last: string; data: Buffer }[] = [];
  for (let from = 0; from < ranges.length; from += perChunk) {
    const slice = ranges.slice(from, from + perChunk);
    const data = Buffer.alloc(slice.length * 2 * width);
    slice.forEach((range, i) => {
      for (const [j, value] of [range.start, range.end].entries()) {
        const offset = (2 * i + j) * width;
        if (family === 4) data.writeUInt32BE(Number(value), offset);
        else {
          data.writeBigUInt64BE(value >> 64n, offset);
          data.writeBigUInt64BE(value & 0xffffffffffffffffn, offset + 8);
        }
      }
    });
    out.push({
      count: slice.length,
      first: addressKey(slice[0].start, family),
      last: addressKey(slice[slice.length - 1].end, family),
      data,
    });
  }
  return out;
}

export function* decodeRanges(data: Buffer | { buffer: ArrayBufferLike }, family: Family): Generator<Range> {
  // A lean query returns a BSON Binary: its bytes are in `buffer`.
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data.buffer as ArrayBuffer);
  const width = family === 4 ? 4 : 16;
  const read = (offset: number) =>
    family === 4
      ? BigInt(bytes.readUInt32BE(offset))
      : (bytes.readBigUInt64BE(offset) << 64n) | bytes.readBigUInt64BE(offset + 8);
  for (let offset = 0; offset + 2 * width <= bytes.length; offset += 2 * width) {
    yield { start: read(offset), end: read(offset + width) };
  }
}

// Number of addresses of ranges (IPv4 counts; IPv6 is better shown as a number of blocks).
export function addressCount(ranges: Range[]): bigint {
  return ranges.reduce((sum, r) => sum + (r.end - r.start + 1n), 0n);
}
