import type { Family, Range } from './rirData.ts';

// What one source says, per IP version: sorted, non-overlapping ranges, each with a country. Held in typed arrays
// (10 bytes a range in IPv4, 34 in IPv6) rather than objects: several sources of millions of ranges each are read
// into memory at once to be compared.

// Two upper-case ASCII letters in 16 bits.
export const packCountry = (cc: string) => (cc.charCodeAt(0) << 8) | cc.charCodeAt(1);
export const unpackCountry = (packed: number) => String.fromCharCode(packed >> 8, packed & 0xff);

const MASK64 = 0xffffffffffffffffn;

export class SegmentTable {
  readonly family: Family;
  length = 0;
  private cap: number;
  private v4s = new Uint32Array(0);
  private v4e = new Uint32Array(0);
  private v6s = new BigUint64Array(0); // high, low 64 bits of each start
  private v6e = new BigUint64Array(0);
  private cc = new Uint16Array(0);

  constructor(family: Family, capacity = 1024) {
    this.family = family;
    this.cap = 0;
    this.grow(capacity);
  }

  private grow(capacity: number): void {
    const copy = <T extends Uint32Array | BigUint64Array | Uint16Array>(from: T, size: number, used: number): T => {
      const to = new (from.constructor as { new (n: number): T })(size);
      to.set(from.subarray(0, used) as never);
      return to;
    };
    if (this.family === 4) {
      this.v4s = copy(this.v4s, capacity, this.length);
      this.v4e = copy(this.v4e, capacity, this.length);
    } else {
      this.v6s = copy(this.v6s, capacity * 2, this.length * 2);
      this.v6e = copy(this.v6e, capacity * 2, this.length * 2);
    }
    this.cc = copy(this.cc, capacity, this.length);
    this.cap = capacity;
  }

  start(i: number): bigint {
    return this.family === 4 ? BigInt(this.v4s[i] as number) : this.read(this.v6s, i);
  }

  end(i: number): bigint {
    return this.family === 4 ? BigInt(this.v4e[i] as number) : this.read(this.v6e, i);
  }

  country(i: number): number {
    return this.cc[i] as number;
  }

  private read(array: BigUint64Array, i: number): bigint {
    return ((array[2 * i] as bigint) << 64n) | (array[2 * i + 1] as bigint);
  }

  private write(i: number, start: bigint, end: bigint, country: number): void {
    if (this.family === 4) {
      this.v4s[i] = Number(start);
      this.v4e[i] = Number(end);
    } else {
      this.v6s[2 * i] = start >> 64n;
      this.v6s[2 * i + 1] = start & MASK64;
      this.v6e[2 * i] = end >> 64n;
      this.v6e[2 * i + 1] = end & MASK64;
    }
    this.cc[i] = country;
  }

  private setEnd(i: number, end: bigint): void {
    if (this.family === 4) this.v4e[i] = Number(end);
    else {
      this.v6e[2 * i] = end >> 64n;
      this.v6e[2 * i + 1] = end & MASK64;
    }
  }

  // Adds a range. Joined to the previous one when it continues it with the same country: the files are mostly
  // sorted, so their millions of small ranges shrink as they are read.
  add(start: bigint, end: bigint, country: number): void {
    const last = this.length - 1;
    if (last >= 0 && this.cc[last] === country) {
      const lastEnd = this.end(last);
      if (start >= this.start(last) && start <= lastEnd + 1n) {
        if (end > lastEnd) this.setEnd(last, end);
        return;
      }
    }
    if (this.length === this.cap) this.grow(this.cap * 2);
    this.write(this.length++, start, end, country);
  }

  // Sorted by start, overlaps removed (the range that starts first keeps the shared part), touching ranges of a
  // country joined, extra capacity released. Returns a new table when anything had to move.
  normalize(): SegmentTable {
    let sorted = true;
    let clean = true;
    for (let i = 1; i < this.length && clean; i++) {
      const prevEnd = this.end(i - 1);
      const start = this.start(i);
      if (start < this.start(i - 1)) sorted = clean = false;
      else if (start <= prevEnd || (start === prevEnd + 1n && this.cc[i] === this.cc[i - 1])) clean = false;
    }
    if (sorted && clean) {
      this.grow(Math.max(this.length, 1));
      return this;
    }
    const order = Uint32Array.from({ length: this.length }, (_, i) => i);
    if (!sorted) {
      order.sort((a, b) => {
        const x = this.start(a);
        const y = this.start(b);
        return x < y ? -1 : x > y ? 1 : 0;
      });
    }
    const out = new SegmentTable(this.family, Math.max(this.length, 1));
    let lastEnd = -1n;
    for (const i of order) {
      let start = this.start(i);
      const end = this.end(i);
      if (end <= lastEnd) continue; // inside what an earlier range already covers
      if (start <= lastEnd) start = lastEnd + 1n;
      out.add(start, end, this.cc[i] as number);
      lastEnd = end;
    }
    out.grow(Math.max(out.length, 1));
    return out;
  }

  // Binary search: the index of the range holding a value, or -1 (table normalized).
  find(value: bigint): number {
    let lo = 0;
    let hi = this.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (value < this.start(mid)) hi = mid - 1;
      else if (value > this.end(mid)) lo = mid + 1;
      else return mid;
    }
    return -1;
  }

  // Storage: start, end (big-endian, 4 or 16 bytes each) and the two letters of the country, per range.
  get entryBytes(): number {
    return this.family === 4 ? 10 : 34;
  }

  encode(from: number, to: number): Buffer {
    const width = this.family === 4 ? 4 : 16;
    const data = Buffer.alloc((to - from) * this.entryBytes);
    for (let i = from, offset = 0; i < to; i++, offset += this.entryBytes) {
      if (this.family === 4) {
        data.writeUInt32BE(this.v4s[i] as number, offset);
        data.writeUInt32BE(this.v4e[i] as number, offset + 4);
      } else {
        data.writeBigUInt64BE(this.v6s[2 * i] as bigint, offset);
        data.writeBigUInt64BE(this.v6s[2 * i + 1] as bigint, offset + 8);
        data.writeBigUInt64BE(this.v6e[2 * i] as bigint, offset + 16);
        data.writeBigUInt64BE(this.v6e[2 * i + 1] as bigint, offset + 24);
      }
      data.writeUInt16BE(this.cc[i] as number, offset + 2 * width);
    }
    return data;
  }

  // Appends ranges stored by encode() (in order).
  decodeInto(data: Buffer | { buffer: ArrayBufferLike }): void {
    // A lean query returns a BSON Binary: its bytes are in `buffer`.
    const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data.buffer as ArrayBuffer);
    const width = this.family === 4 ? 4 : 16;
    for (let offset = 0; offset + this.entryBytes <= bytes.length; offset += this.entryBytes) {
      const read = (at: number) =>
        this.family === 4
          ? BigInt(bytes.readUInt32BE(at))
          : (bytes.readBigUInt64BE(at) << 64n) | bytes.readBigUInt64BE(at + 8);
      this.add(read(offset), read(offset + width), bytes.readUInt16BE(offset + 2 * width));
    }
  }
}

// --- The vote ----------------------------------------------------------------------------------------------------

export interface Voter {
  name: string;
  weight: number; // points of the source
  table: SegmentTable;
}

export interface VoteSegment {
  start: bigint;
  end: bigint;
  country: number; // the winner
  voters: number[]; // index of each source that places the segment
  votes: number[]; // and the country it gives, same order
}

// The sources' opinions, laid side by side: every segment where the same sources place an address, and the country
// that wins there. Each source gives its points to the country it says; the most points win; on a tie, the country of
// the first source (in the order given: the highest priority) among those tied. Segments come in address order.
export function* voteSegments(voters: Voter[]): Generator<VoteSegment> {
  const at = voters.map(() => 0);
  const left = (k: number) => at[k] < (voters[k] as Voter).table.length;
  let pos = -1n;
  // Starts at the lowest start of all.
  for (const [k, voter] of voters.entries()) {
    if (voter.table.length > 0 && (pos < 0n || voter.table.start(0) < pos)) pos = voter.table.start(0);
    at[k] = 0;
  }
  if (pos < 0n) return;
  const tally = new Map<number, number>();
  for (;;) {
    const voterIds: number[] = [];
    const votes: number[] = [];
    let next = -1n;
    for (const [k, voter] of voters.entries()) {
      const { table } = voter;
      while (left(k) && table.end(at[k] as number) < pos) at[k]++;
      if (!left(k)) continue;
      const i = at[k] as number;
      const start = table.start(i);
      const boundary = start <= pos ? table.end(i) + 1n : start;
      if (start <= pos) {
        voterIds.push(k);
        votes.push(table.country(i));
      }
      if (next < 0n || boundary < next) next = boundary;
    }
    if (next < 0n) return; // every source is done
    if (voterIds.length === 0) {
      pos = next; // a gap no source covers
      continue;
    }
    let country = votes[0] as number;
    if (votes.some((v) => v !== country)) {
      tally.clear();
      for (const [j, k] of voterIds.entries()) {
        const vote = votes[j] as number;
        tally.set(vote, (tally.get(vote) ?? 0) + (voters[k] as Voter).weight);
      }
      let best = -1;
      // voterIds are in priority order: on a tie, the first one met keeps it.
      for (const vote of votes) {
        const points = tally.get(vote) as number;
        if (points > best) {
          best = points;
          country = vote;
        }
      }
    }
    yield { start: pos, end: next - 1n, country, voters: voterIds, votes };
    pos = next;
  }
}

// Adds a range to a sorted list, joined to the last one when it touches it.
export function pushJoined(list: Range[], start: bigint, end: bigint): void {
  const last = list[list.length - 1];
  if (last && start <= last.end + 1n) {
    if (end > last.end) last.end = end;
  } else list.push({ start, end });
}
