import { StringDecoder } from 'node:string_decoder';
import zlib from 'node:zlib';
import { createLineSplitter, type Family, parseIpv4, parseIpv6, type Range } from './rirData.ts';

// Reading the files of the GeoIP sources: CSV lines, networks, and ZIP archives read as they are downloaded.

// Fields of a CSV line (RFC 4180 quoting: "Korea, Republic of", "AS ""name""").
export function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch === '"' && line[i + 1] === '"') {
        field += '"';
        i++;
      } else if (ch === '"') quoted = false;
      else field += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') {
      out.push(field);
      field = '';
    } else field += ch;
  }
  out.push(field);
  return out;
}

// "1.0.0.0/24", "2001:db8::/32" or a single address.
export function parseNetwork(network: string): { family: Family; range: Range } | null {
  const [address = '', prefixText] = network.split('/');
  const family: Family = address.includes(':') ? 6 : 4;
  const value = family === 4 ? parseIpv4(address) : parseIpv6(address);
  const bits = family === 4 ? 32 : 128;
  const prefix = prefixText === undefined ? bits : /^\d{1,3}$/.test(prefixText) ? Number(prefixText) : -1;
  if (value === null || prefix < 0 || prefix > bits) return null;
  const size = 1n << BigInt(bits - prefix);
  const start = value - (value % size);
  return { family, range: { start, end: start + size - 1n } };
}

export interface CountryRecord {
  cc: string;
  family: Family;
  range: Range;
}

// A CSV file with a header line: hands each line with a network and a country to onRecord. Returns the line splitter.
export function csvNetworkReader(
  label: string,
  columns: { network: string; country: string },
  onRecord: (record: CountryRecord) => void
) {
  let index: { network: number; country: number } | null = null;
  return createLineSplitter((line) => {
    if (line === '') return;
    if (!index) {
      const names = splitCsvLine(line).map((n) => n.trim().toLowerCase());
      const network = names.indexOf(columns.network);
      const country = names.indexOf(columns.country);
      if (network === -1 || country === -1) throw new Error(`${label}: unexpected CSV header`);
      index = { network, country };
      return;
    }
    const fields = splitCsvLine(line);
    const cc = fields[index.country]?.trim().toUpperCase() ?? '';
    if (!/^[A-Z]{2}$/.test(cc)) return;
    const parsed = parseNetwork(fields[index.network]?.trim() ?? '');
    if (parsed) onRecord({ cc, ...parsed });
  });
}

// --- ZIP ---------------------------------------------------------------------------------------------------------

const LOCAL_HEADER = 0x04034b50;
const HEADER_BYTES = 30;
const SNIFF_BYTES = 512; // of an answer that is not a ZIP, to quote it

// Reads a ZIP archive as it arrives and hands the text of one member (the first whose name matches) to onText. Only
// what a download needs: members stored or deflated, sizes in the local header (no data descriptor), no ZIP64. The
// member is checked against its CRC-32 and size. Anything that is not a ZIP (an error message sent with a 200) is
// reported with its first words.
export function createZipMemberReader(label: string, member: RegExp, onText: (text: string) => void) {
  let pending: Buffer = Buffer.alloc(0); // header bytes not parsed yet
  let state: 'header' | 'skip' | 'data' | 'done' = 'header';
  let remaining = 0; // compressed bytes left in the current member
  let expected: { crc: number; size: number } | null = null;
  let crc = 0;
  let size = 0;
  let found = false;
  let headers = 0; // local headers read: none means the answer may not be a ZIP at all
  let failure: Error | null = null;
  const decoder = new StringDecoder('utf8');
  let inflate: zlib.InflateRaw | null = null;
  let inflated: Promise<void> = Promise.resolve();

  const emit = (chunk: Buffer) => {
    crc = zlib.crc32(chunk, crc);
    size += chunk.length;
    onText(decoder.write(chunk));
  };

  function notAZip(bytes: Buffer): Error {
    const text = bytes
      .subarray(0, SNIFF_BYTES)
      .toString('latin1')
      .replace(/<[^>]*>/g, ' ')
      .replace(/[^\w .,:;!?'()-]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 120);
    return new Error(`${label}: not a ZIP file${text ? ` (${text})` : ''}`);
  }

  function parseHeader(): boolean {
    if (pending.length < HEADER_BYTES) return false;
    if (pending.readUInt32LE(0) !== LOCAL_HEADER) {
      if (headers === 0) {
        if (pending.length < SNIFF_BYTES) return false; // more of the message first
        throw notAZip(pending);
      }
      throw new Error(`${label}: ${member.source} not found in the archive`);
    }
    headers++;
    const flags = pending.readUInt16LE(6);
    const method = pending.readUInt16LE(8);
    const memberCrc = pending.readUInt32LE(14);
    const compressed = pending.readUInt32LE(18);
    const uncompressed = pending.readUInt32LE(22);
    const nameLength = pending.readUInt16LE(26);
    const extraLength = pending.readUInt16LE(28);
    if (pending.length < HEADER_BYTES + nameLength + extraLength) return false;
    const name = pending.subarray(HEADER_BYTES, HEADER_BYTES + nameLength).toString('utf8');
    pending = pending.subarray(HEADER_BYTES + nameLength + extraLength);
    if (flags & 0x08 || compressed === 0xffffffff) throw new Error(`${label}: unsupported ZIP layout`);
    remaining = compressed;
    if (!member.test(name)) {
      state = 'skip';
      return true;
    }
    if (method !== 0 && method !== 8) throw new Error(`${label}: unsupported ZIP compression (${method})`);
    found = true;
    expected = { crc: memberCrc, size: uncompressed };
    state = 'data';
    if (method === 8) {
      const stream = zlib.createInflateRaw();
      inflate = stream;
      inflated = new Promise((resolve, reject) => {
        stream.on('data', (chunk: Buffer) => {
          try {
            emit(chunk);
          } catch (err) {
            reject(err);
            stream.destroy();
          }
        });
        stream.on('end', resolve);
        stream.on('error', (err) => reject(new Error(`${label}: corrupted ZIP member (${err.message})`)));
      });
      inflated.catch((err: Error) => {
        failure ??= err;
      });
    }
    return true;
  }

  function feed(): void {
    while (pending.length > 0 && state !== 'done') {
      if (state === 'header') {
        if (!parseHeader()) return;
        continue;
      }
      const take = Math.min(remaining, pending.length);
      const part = pending.subarray(0, take);
      pending = pending.subarray(take);
      remaining -= take;
      if (state === 'data') {
        if (inflate) inflate.write(part);
        else emit(part);
      }
      if (remaining === 0) {
        if (state === 'data') {
          inflate?.end();
          state = 'done';
        } else state = 'header';
      }
    }
  }

  return {
    push(chunk: Buffer): void {
      if (failure) throw failure;
      if (state === 'done') return; // the central directory and the members after it
      pending = pending.length ? Buffer.concat([pending, chunk]) : chunk;
      feed();
    },
    async end(): Promise<void> {
      if (failure) throw failure;
      if (!found) {
        if (headers === 0 && pending.length > 0) throw notAZip(pending);
        throw new Error(`${label}: ${member.source} not found in the archive`);
      }
      if (state !== 'done') throw new Error(`${label}: truncated ZIP file`);
      await inflated;
      if (failure) throw failure;
      onText(decoder.end());
      const want = expected as { crc: number; size: number };
      if (size !== want.size || crc !== want.crc) throw new Error(`${label}: ZIP member CRC or size mismatch`);
    },
  };
}
