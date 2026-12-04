import { type ParsedCidr, parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { logger } from '../../config/logger.ts';
import { GeoipDatasetModel, GeoipRangeChunkModel } from '../../models/geoip.model.ts';
import { decodeRanges, type Family } from './rirData.ts';

// Country of an address, from memory: the IP lists, the refused addresses and the CrowdSec decisions show a flag on
// every row, so a lookup must not touch the database. Built from the GeoIP dataset in force, at startup and after each
// synchronisation (another replica's sync is noticed within a minute).
//
// One sorted array of range starts and ends per IP version, and the country of each range. IPv6 keeps the first 64
// bits of each address: a country never depends on the rest, and it halves the memory (about 25 MB with IPinfo).

export interface GeoTag {
  country: string | null; // null: the address is in no list (private, reserved, unallocated)
  mixed: boolean; // a CIDR that spans several countries (or a country and unallocated space)
}

interface FamilyIndex {
  starts: Uint32Array | BigUint64Array;
  ends: Uint32Array | BigUint64Array;
  countries: Uint16Array; // index into GeoIndex.codes
}

interface GeoIndex {
  generation: string;
  codes: string[];
  v4: FamilyIndex;
  v6: FamilyIndex;
}

const FRESHNESS_MS = 60_000;
const IPINFO_COVERAGE = '@ipinfo';

let index: GeoIndex | null = null;
let building: Promise<void> | null = null;
let checkedAt = 0;

const keyOf = (value: bigint, family: Family) => (family === 4 ? value : value >> 64n);

async function buildFamily(generation: string, family: Family, codeIndex: Map<string, number>): Promise<FamilyIndex> {
  const [{ total = 0 } = {}] = await GeoipRangeChunkModel.aggregate<{ total: number }>([
    { $match: { generation, family, code: { $ne: IPINFO_COVERAGE } } },
    { $group: { _id: null, total: { $sum: '$count' } } },
  ]);
  const make = (n: number) => (family === 4 ? new Uint32Array(n) : new BigUint64Array(n));
  const starts = make(total);
  const ends = make(total);
  const countries = new Uint16Array(total);
  let n = 0;
  const chunks = GeoipRangeChunkModel.find({ generation, family, code: { $ne: IPINFO_COVERAGE } })
    .select('code data -_id')
    .lean()
    .cursor();
  for await (const chunk of chunks) {
    const country = codeIndex.get(chunk.code) ?? 0;
    for (const range of decodeRanges(chunk.data, family)) {
      if (n >= total) break;
      if (family === 4) {
        (starts as Uint32Array)[n] = Number(range.start);
        (ends as Uint32Array)[n] = Number(range.end);
      } else {
        (starts as BigUint64Array)[n] = keyOf(range.start, 6);
        (ends as BigUint64Array)[n] = keyOf(range.end, 6);
      }
      countries[n] = country;
      n++;
    }
  }
  // Each country's chunks are sorted, but countries interleave: sort the whole by start.
  const order = Uint32Array.from({ length: n }, (_, i) => i).sort((a, b) =>
    starts[a] < starts[b] ? -1 : starts[a] > starts[b] ? 1 : 0
  );
  const sortedStarts = make(n);
  const sortedEnds = make(n);
  const sortedCountries = new Uint16Array(n);
  order.forEach((from, to) => {
    sortedStarts[to] = starts[from] as never;
    sortedEnds[to] = ends[from] as never;
    sortedCountries[to] = countries[from] as number;
  });
  return { starts: sortedStarts, ends: sortedEnds, countries: sortedCountries };
}

// Rebuilds the index when the dataset in force changed (or none was built). Never throws: without an index, rows
// simply show no flag.
export function refreshGeoipIndex(): Promise<void> {
  building ??= (async () => {
    try {
      const dataset = await GeoipDatasetModel.findById('current').select('generation codes').lean();
      checkedAt = Date.now();
      if (!dataset) {
        index = null;
        return;
      }
      if (index?.generation === dataset.generation) return;
      const started = Date.now();
      const codes = [...dataset.codes];
      const codeIndex = new Map(codes.map((code, i) => [code, i]));
      const v4 = await buildFamily(dataset.generation, 4, codeIndex);
      const v6 = await buildFamily(dataset.generation, 6, codeIndex);
      index = { generation: dataset.generation, codes, v4, v6 };
      logger.info(
        {
          event: 'geoip_index_built',
          generation: dataset.generation,
          v4Ranges: v4.starts.length,
          v6Ranges: v6.starts.length,
          durationMs: Date.now() - started,
        },
        'GeoIP index built'
      );
    } catch (err) {
      logger.error({ event: 'geoip_index_failed', err }, 'Could not build the GeoIP index');
    } finally {
      building = null;
    }
  })();
  return building;
}

// Position of the last range starting at or before key, or -1.
function lastStartAtOrBefore(starts: Uint32Array | BigUint64Array, key: bigint | number): number {
  let lo = 0;
  let hi = starts.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if ((starts[mid] as bigint | number) <= key) {
      found = mid;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  return found;
}

// Country of an address or a CIDR (its first and last addresses), or null while no index exists.
export function geoOf(version: Family, start: bigint, end: bigint = start): GeoTag | null {
  if (Date.now() - checkedAt > FRESHNESS_MS && !building) void refreshGeoipIndex();
  if (!index) return null;
  const family = version === 4 ? index.v4 : index.v6;
  const startKey = version === 4 ? Number(start) : keyOf(start, 6);
  const endKey = version === 4 ? Number(end) : keyOf(end, 6);
  const at = lastStartAtOrBefore(family.starts, startKey);
  if (at === -1 || (family.ends[at] as bigint | number) < startKey) {
    // The first address is in no country: the CIDR is mixed if a country starts inside it.
    const next = at + 1;
    const inside = next < family.starts.length && (family.starts[next] as bigint | number) <= endKey;
    return { country: null, mixed: inside };
  }
  const country = index.codes[family.countries[at] as number] ?? null;
  return { country, mixed: (family.ends[at] as bigint | number) < endKey };
}

// Same, from a parsed CIDR (ipStart / ipEnd as zero-padded decimal text).
export function geoOfCidr(cidr: Pick<ParsedCidr, 'version' | 'ipStart' | 'ipEnd'>): GeoTag | null {
  return geoOf(cidr.version, BigInt(cidr.ipStart), BigInt(cidr.ipEnd));
}

// Same, from text (an IP or a CIDR); null when it is not one (a CrowdSec country or AS decision).
export function geoOfText(value: string): GeoTag | null {
  try {
    return geoOfCidr(parseToCidr(value));
  } catch {
    return null;
  }
}

// Tests only.
export function _resetGeoipIndexForTests(): void {
  index = null;
  building = null;
  checkedAt = 0;
}
