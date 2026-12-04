import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { GeoipExpressionError, resolveGeoipExpression } from '@hipe/shared/geoip.ts';
import { GEOIP_REFRESH_RULES, GEOIP_REGISTRIES, geoipFileSource } from '@hipe/shared/schemas/geoip.schemas.ts';
import { logger } from '../../config/logger.ts';
import { AppError } from '../../errors.ts';
import {
  GEOIP_FILE_NAMES,
  GeoipCountryModel,
  type GeoipCountryRecord,
  GeoipDatasetModel,
  type GeoipDatasetRecord,
  type GeoipFileName,
  GeoipFileUsageModel,
  type GeoipProviderState,
  GeoipRangeChunkModel,
  type GeoipRangeChunkRecord,
  GeoipSnapshotModel,
  type GeoipSnapshotRecord,
  type GeoipSourceName,
  GeoipSourceRangeModel,
  type GeoipSourceState,
} from '../../models/geoip.model.ts';
import { getSetting } from '../settings.service.ts';
import { fetchFeedText, streamFeed } from '../threatFeedSync.service.ts';
import { refreshGeoipIndex } from './geoipIndex.ts';
import { type EnabledSource, enabledGeoipSources, nextRefreshAt } from './geoipSources.service.ts';
import { readIp2locationFile } from './ip2location.service.ts';
import { ipinfoChecksum, readIpinfoFile } from './ipinfo.service.ts';
import { iplocateChecksum, readIplocateFile } from './iplocate.service.ts';
import {
  addressCount,
  addressKey,
  createLineSplitter,
  decodeRanges,
  encodeRanges,
  type Family,
  mergeRanges,
  parseIpv4,
  parseIpv6,
  parseRirLine,
  type Range,
  rangeToCidrs,
} from './rirData.ts';
import { packCountry, pushJoined, SegmentTable, unpackCountry, type Voter, voteSegments } from './segments.ts';
import type { CountryRecord } from './sourceFiles.ts';

// GeoIP lists: per-country CIDRs built from up to four sources (docs/geoip.md): the delegation files of the five
// Regional Internet Registries (country where a block is registered, the default), and the IPinfo, IPLocate and
// IP2Location free databases (country where an address is used, add-ons). Where sources disagree, each one gives its
// points to the country it says and the most points win. The sources are fixed: no setting can point the job
// elsewhere.
export const RIR_SOURCES = [
  { rir: 'afrinic', url: 'https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest' },
  { rir: 'apnic', url: 'https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest' },
  { rir: 'arin', url: 'https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest' },
  { rir: 'lacnic', url: 'https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest' },
  { rir: 'ripencc', url: 'https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest' },
] as const;

const DATASET_ID = 'current';
const MAX_FILE_BYTES = 128 * 1024 * 1024; // the largest file (RIPE NCC) is about 20 MB
const DOWNLOAD_TIMEOUT_MS = 5 * 60_000;
const MIN_RECORDS = 1000; // a file with fewer blocks is truncated or not a delegation file
const WRITE_BATCH = 1000; // CIDR lines per write when serving a list
const CHUNK_BYTES = 800 * 1024; // snapshot chunks, as the country chunks
// IP2Location LITE is published monthly and asks for one download a month: a new download from this day of a new
// month (UTC), not before (the new edition may not be out on the 1st).
const IP2LOCATION_REFRESH_DAY = 3;

export interface GeoipRunResult {
  unchanged: boolean;
  countries: number;
  v4Ranges: number;
  v6Ranges: number;
  ipinfo: boolean; // IPinfo's data is part of the lists
  providers: GeoipProviderState[];
  sources: GeoipSourceState[];
  downloaded: GeoipFileName[]; // files downloaded by this run
  refreshed: GeoipFileName | null; // the file a manual refresh asked for
}

// "MD5 (file) = <hex>" (most RIRs) or "<hex>  file" (ARIN).
async function publishedMd5(url: string): Promise<string> {
  const text = await fetchFeedText(`${url}.md5`, { maxBytes: 4096 });
  const md5 = text.match(/\b[0-9a-f]{32}\b/i)?.[0]?.toLowerCase();
  if (!md5) throw new Error(`No MD5 in ${url}.md5`);
  return md5;
}

interface Tables {
  v4: SegmentTable;
  v6: SegmentTable;
}

const newTables = (): Tables => ({ v4: new SegmentTable(4), v6: new SegmentTable(6) });

function addRecord(tables: Tables, record: CountryRecord): void {
  (record.family === 4 ? tables.v4 : tables.v6).add(record.range.start, record.range.end, packCountry(record.cc));
}

// Downloads one registry file and adds its blocks to `tables`. The file is read as it arrives; it is only accepted
// when its MD5 matches the published one and it holds a plausible number of blocks.
async function readRirFile(
  source: (typeof RIR_SOURCES)[number],
  expectedMd5: string,
  tables: Tables
): Promise<GeoipSourceState> {
  const hash = crypto.createHash('md5');
  const decoder = new StringDecoder('utf8');
  const found: CountryRecord[] = [];
  let bytes = 0;
  let header = false;
  const splitter = createLineSplitter((line) => {
    if (!header && /^\d+(\.\d+)?\|/.test(line)) header = true;
    const record = parseRirLine(line);
    if (record) found.push(record);
  });

  await streamFeed(
    source.url,
    (chunk) => {
      bytes += chunk.length;
      hash.update(chunk);
      splitter.push(decoder.write(chunk));
    },
    { maxBytes: MAX_FILE_BYTES, timeoutMs: DOWNLOAD_TIMEOUT_MS }
  );
  splitter.push(decoder.end());
  splitter.end();

  const md5 = hash.digest('hex');
  if (md5 !== expectedMd5) throw new Error(`${source.rir}: MD5 mismatch (download ${md5}, published ${expectedMd5})`);
  if (!header || found.length < MIN_RECORDS) {
    throw new Error(`${source.rir}: not a delegation file (${found.length} blocks)`);
  }
  // Added only once the file is validated: a rejected file leaves nothing behind.
  for (const record of found) addRecord(tables, record);
  return { name: source.rir, checksum: md5, bytes, records: found.length };
}

function countCidrs(ranges: Range[], family: Family): number {
  let n = 0;
  for (const range of ranges) for (const _ of rangeToCidrs(range, family)) n++;
  return n;
}

// A download that failed, named after its source: the job report and the UI say which file and why (a 502, not an
// unexpected 500).
async function fromSource<T>(name: string, work: Promise<T>): Promise<T> {
  try {
    return await work;
  } catch (err) {
    if (err instanceof AppError) throw err;
    const message = err instanceof Error ? err.message : String(err);
    throw new AppError(502, 'geoip.download_failed', message.startsWith(`${name}:`) ? message : `${name}: ${message}`);
  }
}

// --- Files --------------------------------------------------------------------------------------------------------

// What a file publishes now, found without downloading it (null: only a download tells), and how to read it.
interface FilePlan {
  checksum: string | null;
  download: (tables: Tables) => Promise<GeoipSourceState>;
}

export function ip2locationRefreshDue(fetchedAt: Date, now = new Date()): boolean {
  const month = (d: Date) => d.getUTCFullYear() * 12 + d.getUTCMonth();
  return month(now) > month(fetchedAt) && now.getUTCDate() >= IP2LOCATION_REFRESH_DAY;
}

const filesOf = (source: GeoipSourceName): GeoipFileName[] =>
  source === 'rir' ? [...GEOIP_REGISTRIES] : [source as GeoipFileName];

// force: a manual refresh of this file (IP2Location is then downloaded whatever the month).
async function planFile(
  file: GeoipFileName,
  source: EnabledSource,
  snapshot: GeoipSnapshotRecord | undefined,
  force: boolean
): Promise<FilePlan> {
  switch (file) {
    case 'ipinfo': {
      const token = source.token as string;
      const checksum = await fromSource('ipinfo', ipinfoChecksum(token));
      return {
        checksum,
        download: async (tables) => {
          const read = await fromSource(
            'ipinfo',
            readIpinfoFile(token, checksum, (record) => addRecord(tables, record))
          );
          return { name: 'ipinfo', checksum, ...read };
        },
      };
    }
    case 'iplocate': {
      const published = await fromSource('iplocate', iplocateChecksum());
      return {
        checksum: published.sha256,
        download: async (tables) => {
          const read = await fromSource(
            'iplocate',
            readIplocateFile(published, (record) => addRecord(tables, record))
          );
          return { name: 'iplocate', checksum: published.sha256, ...read };
        },
      };
    }
    case 'ip2location': {
      const token = source.token as string;
      return {
        // Within the month of its last download: that one, without asking IP2Location.
        checksum: snapshot && !force && !ip2locationRefreshDue(snapshot.fetchedAt) ? snapshot.checksum : null,
        download: async (tables) => {
          const { checksum, ...read } = await fromSource(
            'ip2location',
            readIp2locationFile(token, (record) => addRecord(tables, record))
          );
          return { name: 'ip2location', checksum, ...read };
        },
      };
    }
    default: {
      const registry = RIR_SOURCES.find((s) => s.rir === file) as (typeof RIR_SOURCES)[number];
      const md5 = await fromSource(file, publishedMd5(registry.url));
      return { checksum: md5, download: (tables) => fromSource(file, readRirFile(registry, md5, tables)) };
    }
  }
}

async function loadSnapshot(file: GeoipFileName, checksum: string, tables: Tables): Promise<void> {
  const chunks = GeoipSourceRangeModel.find({ source: file, checksum })
    .sort({ family: 1, seq: 1 })
    .select('family data -_id')
    .lean()
    .cursor();
  for await (const chunk of chunks) (chunk.family === 4 ? tables.v4 : tables.v6).decodeInto(chunk.data);
}

// Writes the ranges of a file under its checksum, then points its snapshot at them. The ranges of the previous
// snapshot stay until the dataset no longer uses them (cleanUpSnapshots).
async function saveSnapshot(file: GeoipFileName, state: GeoipSourceState, tables: Tables): Promise<void> {
  const { checksum } = state;
  await GeoipSourceRangeModel.deleteMany({ source: file, checksum }); // leftovers of an interrupted write
  for (const table of [tables.v4, tables.v6]) {
    const perChunk = Math.floor(CHUNK_BYTES / table.entryBytes);
    let batch: object[] = [];
    for (let from = 0, seq = 0; from < table.length; from += perChunk, seq++) {
      const to = Math.min(from + perChunk, table.length);
      batch.push({
        source: file,
        checksum,
        family: table.family,
        seq,
        count: to - from,
        first: addressKey(table.start(from), table.family),
        last: addressKey(table.end(to - 1), table.family),
        data: table.encode(from, to),
      });
      if (batch.length >= 8) {
        await GeoipSourceRangeModel.insertMany(batch, { ordered: false });
        batch = [];
      }
    }
    if (batch.length > 0) await GeoipSourceRangeModel.insertMany(batch, { ordered: false });
  }
  await GeoipSnapshotModel.updateOne(
    { _id: file },
    { $set: { checksum, files: [state], fetchedAt: new Date() } },
    { upsert: true }
  );
}

// Ranges of snapshots that neither the dataset in force nor a current snapshot uses; snapshots of former layouts
// (one "rir" snapshot for the five registries).
async function cleanUpSnapshots(providers: GeoipProviderState[]): Promise<void> {
  await GeoipSnapshotModel.deleteMany({ _id: { $nin: [...GEOIP_FILE_NAMES] } });
  const snapshots = await GeoipSnapshotModel.find().select('checksum').lean();
  const keep = [
    ...providers.flatMap((p) => p.snapshots ?? []),
    ...snapshots.map((s) => ({ source: s._id, checksum: s.checksum })),
  ];
  await GeoipSourceRangeModel.deleteMany(keep.length > 0 ? { $nor: keep } : {});
}

const DOWNLOADS_KEPT_MS = 31 * 24 * 3600_000;

async function recordDownload(file: GeoipFileName, at: Date): Promise<void> {
  await GeoipFileUsageModel.updateOne({ _id: file }, { $push: { downloads: at } }, { upsert: true });
  await GeoipFileUsageModel.updateOne(
    { _id: file },
    { $pull: { downloads: { $lt: new Date(at.getTime() - DOWNLOADS_KEPT_MS) } } }
  );
}

// Claims a manual refresh of a file: refused (429) during its pause or when its quota is used up. Atomic across
// replicas: two clicks at once give one refresh.
async function claimRefresh(file: GeoipFileName, now: Date): Promise<void> {
  const usage = await GeoipFileUsageModel.findById(file).lean();
  const next = nextRefreshAt(file, usage, now).at;
  const tooSoon = () => refreshTooSoon(file, next);
  if (next) throw tooSoon();
  const since = new Date(now.getTime() - GEOIP_REFRESH_RULES[file].cooldownMinutes * 60_000);
  try {
    await GeoipFileUsageModel.updateOne(
      { _id: file, $or: [{ refreshedAt: null }, { refreshedAt: { $lte: since } }] },
      { $set: { refreshedAt: now } },
      { upsert: true }
    );
  } catch (err) {
    if ((err as { code?: number }).code === 11000) throw tooSoon(); // claimed in between by another request
    throw err;
  }
}

// Whether a manual refresh of a file can start: its source enabled, its pause over, its quota not used up. Checked
// before the job starts (a refused refresh is not a failed run), then claimed atomically inside it.
export async function assertRefreshAllowed(file: GeoipFileName, enabled?: EnabledSource[]): Promise<void> {
  const sources = enabled ?? (await enabledGeoipSources());
  if (!sources.some((s) => s.name === geoipFileSource(file))) {
    throw new AppError(409, 'geoip.source_disabled', `${file}: its source is not enabled`);
  }
  const next = nextRefreshAt(file, await GeoipFileUsageModel.findById(file).lean()).at;
  if (next) throw refreshTooSoon(file, next);
}

const refreshTooSoon = (file: GeoipFileName, next: Date | null) =>
  new AppError(
    429,
    'geoip.refresh_too_soon',
    `${file}: refreshed recently or download quota used up; next refresh possible at ${next?.toISOString()}`,
    { retryAt: next?.toISOString() ?? null }
  );

// --- Synchronisation ----------------------------------------------------------------------------------------------

// Builds the dataset from the enabled sources. A file whose published checksum is the one of its snapshot is not
// downloaded again; when every file and every source's points are those of the dataset in force, nothing is
// rewritten. A failure on any file keeps the dataset in force: lists never mix two days, nor miss a source.
//
// refresh: a manual refresh of one file (pause and quota checked first). Only that file is checked with its
// provider; the others are read from their snapshots, so a slow or failing registry does not hold the others back.
export async function runGeoipSync(options: { refresh?: GeoipFileName } = {}): Promise<GeoipRunResult> {
  const { refresh } = options;
  const current = await GeoipDatasetModel.findById(DATASET_ID).lean();
  const enabled = await enabledGeoipSources();
  if (enabled.length === 0) {
    throw new AppError(
      409,
      'geoip.no_source',
      'No GeoIP source enabled: enable the registries, IPinfo, IPLocate or IP2Location'
    );
  }
  if (refresh) {
    await assertRefreshAllowed(refresh, enabled);
    await claimRefresh(refresh, new Date());
  }

  const snapshots = await GeoipSnapshotModel.find().lean();
  const snapshotOf = (file: GeoipFileName) => snapshots.find((s) => s._id === file);
  const plans = new Map<GeoipFileName, FilePlan>();
  for (const source of enabled) {
    for (const file of filesOf(source.name)) {
      const snapshot = snapshotOf(file);
      if (refresh && file !== refresh && snapshot) {
        plans.set(file, {
          checksum: snapshot.checksum,
          download: () => Promise.reject(new Error(`${file}: not refreshed`)),
        });
      } else plans.set(file, await planFile(file, source, snapshot, file === refresh));
    }
  }

  const recipeOf = (checksumOf: (file: GeoipFileName) => string | null) =>
    JSON.stringify(enabled.map((s) => [s.name, s.weight, filesOf(s.name).map(checksumOf)]));
  if (current?.recipe && current.recipe === recipeOf((file) => plans.get(file)?.checksum ?? null)) {
    return {
      unchanged: true,
      countries: current.codes.length,
      v4Ranges: 0,
      v6Ranges: 0,
      ipinfo: current.providers.some((p) => p.name === 'ipinfo'),
      providers: current.providers,
      sources: current.sources,
      downloaded: [],
      refreshed: refresh ?? null,
    };
  }

  // Each file: its snapshot when it did not change, else a download (kept as its new snapshot). The registries are
  // one source, their five files together.
  const voters: { v4: Voter[]; v6: Voter[] } = { v4: [], v6: [] };
  const checksums = new Map<GeoipFileName, string>();
  const sources: GeoipSourceState[] = [];
  const downloaded: GeoipFileName[] = [];
  for (const source of enabled) {
    const tables = newTables();
    for (const file of filesOf(source.name)) {
      const plan = plans.get(file) as FilePlan;
      const snapshot = snapshotOf(file);
      if (plan.checksum !== null && snapshot?.checksum === plan.checksum) {
        await loadSnapshot(file, plan.checksum, tables);
        checksums.set(file, plan.checksum);
        sources.push(...snapshot.files);
        continue;
      }
      const read = newTables();
      const state = await plan.download(read);
      await recordDownload(file, new Date());
      downloaded.push(file);
      const normalized = { v4: read.v4.normalize(), v6: read.v6.normalize() };
      checksums.set(file, state.checksum);
      sources.push(state);
      if (snapshot?.checksum === state.checksum) {
        await GeoipSnapshotModel.updateOne({ _id: file }, { $set: { fetchedAt: new Date() } });
      } else await saveSnapshot(file, state, normalized);
      for (const family of ['v4', 'v6'] as const) {
        const from = normalized[family];
        for (let i = 0; i < from.length; i++) tables[family].add(from.start(i), from.end(i), from.country(i));
      }
    }
    const merged = { v4: tables.v4.normalize(), v6: tables.v6.normalize() };
    voters.v4.push({ name: source.name, weight: source.weight, table: merged.v4 });
    voters.v6.push({ name: source.name, weight: source.weight, table: merged.v6 });
  }
  const providerChecksum = (source: GeoipSourceName) => {
    const files = filesOf(source);
    if (files.length === 1) return checksums.get(files[0] as GeoipFileName) as string;
    return crypto
      .createHash('sha256')
      .update(files.map((f) => checksums.get(f)).join(','))
      .digest('hex');
  };

  // The vote, address range by address range: each country's ranges, and how far the sources agree.
  const byCountry = new Map<number, { v4: Range[]; v6: Range[]; disputed: bigint }>();
  const placed = enabled.map(() => 0n);
  const agreed = enabled.map(() => 0n);
  for (const family of [4, 6] as const) {
    for (const segment of voteSegments(family === 4 ? voters.v4 : voters.v6)) {
      let country = byCountry.get(segment.country);
      if (!country) {
        country = { v4: [], v6: [], disputed: 0n };
        byCountry.set(segment.country, country);
      }
      pushJoined(family === 4 ? country.v4 : country.v6, segment.start, segment.end);
      if (family !== 4) continue;
      const size = segment.end - segment.start + 1n;
      let disputed = false;
      for (const [j, k] of segment.voters.entries()) {
        placed[k] = (placed[k] as bigint) + size;
        if (segment.votes[j] === segment.country) agreed[k] = (agreed[k] as bigint) + size;
        else disputed = true;
      }
      if (disputed) country.disputed += size;
    }
  }
  const providers: GeoipProviderState[] = enabled.map((s, i) => ({
    name: s.name,
    weight: s.weight,
    checksum: providerChecksum(s.name),
    v4Placed: Number(placed[i]),
    v4Agreed: Number(agreed[i]),
    snapshots: filesOf(s.name).map((file) => ({ source: file, checksum: checksums.get(file) as string })),
  }));

  const generation = crypto.randomBytes(8).toString('hex');
  const docs: GeoipCountryRecord[] = [];
  let v4Ranges = 0;
  let v6Ranges = 0;
  // New generation first, then the switch, then the clean-up: readers never see a partial dataset.
  try {
    for (const [packed, { v4, v6, disputed }] of byCountry) {
      const code = unpackCountry(packed);
      v4Ranges += v4.length;
      v6Ranges += v6.length;
      const chunks: GeoipRangeChunkRecord[] = [];
      for (const [family, ranges] of [
        [4, v4],
        [6, v6],
      ] as const) {
        for (const [seq, chunk] of encodeRanges(ranges, family).entries()) {
          chunks.push({ generation, code, family, seq, ...chunk });
        }
      }
      if (chunks.length > 0) await GeoipRangeChunkModel.insertMany(chunks, { ordered: false });
      docs.push({
        generation,
        code,
        v4Ranges: v4.length,
        v6Ranges: v6.length,
        v4Addresses: Number(addressCount(v4)),
        v4Disputed: Number(disputed),
        v4Cidrs: countCidrs(v4, 4),
        v6Cidrs: countCidrs(v6, 6),
      });
    }
    await GeoipCountryModel.insertMany(docs, { ordered: false });
  } catch (err) {
    await GeoipRangeChunkModel.deleteMany({ generation });
    await GeoipCountryModel.deleteMany({ generation });
    throw err;
  }
  const codes = docs.map((d) => d.code).sort();
  await GeoipDatasetModel.updateOne(
    { _id: DATASET_ID },
    {
      $set: {
        generation,
        syncedAt: new Date(),
        codes,
        sources,
        providers,
        recipe: recipeOf((file) => checksums.get(file) ?? null),
      },
    },
    { upsert: true }
  );
  await GeoipRangeChunkModel.deleteMany({ generation: { $ne: generation } });
  await GeoipCountryModel.deleteMany({ generation: { $ne: generation } });
  await cleanUpSnapshots(providers);
  logger.info(
    { event: 'geoip_dataset_replaced', generation, countries: codes.length, v4Ranges, v6Ranges },
    'GeoIP dataset replaced'
  );
  if (downloaded.length > 0)
    logger.info({ event: 'geoip_files_downloaded', files: downloaded, refresh }, 'GeoIP files');
  void refreshGeoipIndex(); // the flags follow at once on this replica, within a minute on the others
  return {
    unchanged: false,
    countries: codes.length,
    v4Ranges,
    v6Ranges,
    ipinfo: providers.some((p) => p.name === 'ipinfo'),
    providers,
    sources,
    downloaded,
    refreshed: refresh ?? null,
  };
}

// --- Reading ------------------------------------------------------------------------------------------------------

export async function getGeoipDataset(): Promise<GeoipDatasetRecord | null> {
  return GeoipDatasetModel.findById(DATASET_ID).lean();
}

async function readyDataset(): Promise<GeoipDatasetRecord> {
  const dataset = await getGeoipDataset();
  if (!dataset) {
    throw new AppError(503, 'geoip.not_ready', 'GeoIP lists are not ready: the first synchronisation has not run yet');
  }
  return dataset;
}

export async function listGeoipCountries(): Promise<{
  dataset: GeoipDatasetRecord | null;
  countries: Pick<GeoipCountryRecord, 'code' | 'v4Addresses' | 'v4Disputed' | 'v4Cidrs' | 'v6Cidrs'>[];
}> {
  const dataset = await getGeoipDataset();
  if (!dataset) return { dataset: null, countries: [] };
  const countries = await GeoipCountryModel.find({ generation: dataset.generation })
    .select('code v4Addresses v4Disputed v4Cidrs v6Cidrs -_id')
    .sort({ code: 1 })
    .lean();
  return { dataset, countries };
}

// The custom groups (setting) plus the built-in ones, by name.
export function geoipGroups(): Record<string, string> {
  return getSetting('geoip.groups');
}

// Country codes of an expression, among those of the dataset in force (unknown code or group: 400).
export async function resolveGeoipCodes(expression: string): Promise<{ dataset: GeoipDatasetRecord; codes: string[] }> {
  const dataset = await readyDataset();
  try {
    const codes = resolveGeoipExpression(expression, new Set(dataset.codes), geoipGroups());
    return { dataset, codes: [...codes].sort() };
  } catch (err) {
    if (err instanceof GeoipExpressionError) throw new AppError(400, err.code, err.message);
    throw err;
  }
}

// The CIDRs of these countries, IPv4 first, written in batches as they are produced. Ranges of several countries are
// merged together (fewer, larger CIDRs); only their ranges are held in memory, never the text of the list.
export async function writeGeoipList(
  write: (text: string) => void,
  generation: string,
  codes: string[],
  families: Family[]
): Promise<void> {
  let first = true;
  let batch: string[] = [];
  const flush = () => {
    if (batch.length === 0) return;
    write((first ? '' : '\n') + batch.join('\n'));
    first = false;
    batch = [];
  };
  const writeRanges = (ranges: Iterable<Range>, family: Family) => {
    for (const range of ranges) {
      for (const cidr of rangeToCidrs(range, family)) {
        batch.push(cidr);
        if (batch.length >= WRITE_BATCH) flush();
      }
    }
  };
  for (const family of families) {
    const chunks = GeoipRangeChunkModel.find({ generation, code: { $in: codes }, family })
      .sort({ code: 1, seq: 1 })
      .select('data -_id')
      .lean()
      .cursor();
    if (codes.length === 1) {
      // One country: its chunks are already merged and in order, written one at a time.
      for await (const chunk of chunks) writeRanges(decodeRanges(chunk.data, family), family);
      continue;
    }
    const all: Range[] = [];
    for await (const chunk of chunks) for (const range of decodeRanges(chunk.data, family)) all.push(range);
    writeRanges(mergeRanges(all), family);
  }
  flush();
}

// --- Tools ---------------------------------------------------------------------------------------------------------

// The range of a country that holds an address, if any.
async function findRange(
  generation: string,
  family: Family,
  value: bigint
): Promise<{ code: string; range: Range } | null> {
  const key = addressKey(value, family);
  const chunks = await GeoipRangeChunkModel.find({ generation, family, first: { $lte: key }, last: { $gte: key } })
    .select('code data -_id')
    .lean();
  for (const chunk of chunks) {
    // Ranges in a chunk are sorted: binary search on their starts.
    const ranges = [...decodeRanges(chunk.data, family)];
    let lo = 0;
    let hi = ranges.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const range = ranges[mid] as Range;
      if (value < range.start) hi = mid - 1;
      else if (value > range.end) lo = mid + 1;
      else return { code: chunk.code, range };
    }
  }
  return null;
}

// What one source said about an address in the snapshot the dataset was built from (null: no country).
async function sourceCountry(provider: GeoipProviderState, family: Family, value: bigint): Promise<string | null> {
  const key = addressKey(value, family);
  // A dataset built before one snapshot per file: the source's own.
  const snapshots = provider.snapshots ?? [{ source: provider.name as GeoipFileName, checksum: provider.checksum }];
  const chunks = await GeoipSourceRangeModel.find({
    $or: snapshots,
    family,
    first: { $lte: key },
    last: { $gte: key },
  })
    .select('data -_id')
    .lean();
  for (const chunk of chunks) {
    const table = new SegmentTable(family);
    table.decodeInto(chunk.data);
    const at = table.find(value);
    if (at !== -1) return unpackCountry(table.country(at));
  }
  return null;
}

export interface GeoipVote {
  source: GeoipSourceName;
  weight: number;
  country: string | null;
}

export interface GeoipLookup {
  ip: string;
  family: Family;
  country: string | null;
  cidr: string | null; // the CIDR of the lists that holds the address
  source: GeoipSourceName | null; // the source with the highest priority among those that gave the country kept
  votes: GeoipVote[]; // what each source of the dataset says, in priority order
}

export async function lookupGeoip(ip: string): Promise<GeoipLookup> {
  const dataset = await readyDataset();
  const family: Family = ip.includes(':') ? 6 : 4;
  const value = family === 4 ? parseIpv4(ip.trim()) : parseIpv6(ip.trim());
  if (value === null) throw new AppError(400, 'request.validation_failed', `Not an IP address: ${ip}`);
  const votes: GeoipVote[] = [];
  for (const provider of dataset.providers ?? []) {
    votes.push({
      source: provider.name,
      weight: provider.weight,
      country: await sourceCountry(provider, family, value),
    });
  }
  const found = await findRange(dataset.generation, family, value);
  if (!found) return { ip, family, country: null, cidr: null, source: null, votes };
  let cidr: string | null = null;
  for (const candidate of rangeToCidrs(found.range, family)) {
    const [start, prefix] = candidate.split('/');
    const first = family === 4 ? parseIpv4(start as string) : parseIpv6(start as string);
    const size = 1n << BigInt((family === 4 ? 32 : 128) - Number(prefix));
    if (first !== null && value >= first && value < first + size) {
      cidr = candidate;
      break;
    }
  }
  const source = votes.find((v) => v.country === found.code)?.source ?? null;
  return { ip, family, country: found.code, cidr, source, votes };
}

// What a list would hold: its countries, its number of lines and size, and its first lines.
export async function previewGeoipList(
  expression: string,
  families: Family[],
  sampleSize = 20
): Promise<{ countries: string[]; lines: number; bytes: number; sample: string[] }> {
  const { dataset, codes } = await resolveGeoipCodes(expression);
  let lines = 0;
  let bytes = 0;
  const sample: string[] = [];
  await writeGeoipList(
    (text) => {
      bytes += Buffer.byteLength(text);
      const parts = text.split('\n').filter(Boolean);
      lines += parts.length;
      for (const line of parts) {
        if (sample.length >= sampleSize) break;
        sample.push(line);
      }
    },
    dataset.generation,
    codes,
    families
  );
  return { countries: codes, lines, bytes, sample };
}
