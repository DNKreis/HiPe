import {
  GEOIP_FILE_NAMES,
  GEOIP_SOURCE_NAMES,
  type GeoipFileName,
  type GeoipSourceName,
} from '@hipe/shared/schemas/geoip.schemas.ts';
import { model, Schema } from 'mongoose';

// GeoIP data, rebuilt by the geoip job from its sources (registries, IPinfo, IP2Location, IPLocate). Read-only for everything else: these ranges are
// never IP entries (whitelist / blacklist / greylist) and the supernet job never sees them.
//
// One document per country and dataset generation (figures), its ranges in chunks; the dataset document names the
// generation in force. A sync writes a whole new generation, then switches the dataset document to it and deletes the
// old one: readers always see one complete dataset.

export interface GeoipCountryRecord {
  generation: string;
  code: string;
  v4Ranges: number; // merged ranges, stored in GeoipRangeChunk documents
  v6Ranges: number;
  v4Addresses: number;
  v4Disputed: number; // IPv4 addresses where at least one source gave another country (outvoted)
  v4Cidrs: number;
  v6Cidrs: number;
}

const geoipCountrySchema = new Schema<GeoipCountryRecord>(
  {
    generation: { type: String, required: true },
    code: { type: String, required: true },
    v4Ranges: { type: Number, default: 0 },
    v6Ranges: { type: Number, default: 0 },
    v4Addresses: { type: Number, default: 0 },
    v4Disputed: { type: Number, default: 0 },
    v4Cidrs: { type: Number, default: 0 },
    v6Cidrs: { type: Number, default: 0 },
  },
  { versionKey: false }
);
geoipCountrySchema.index({ generation: 1, code: 1 }, { unique: true });

export const GeoipCountryModel = model<GeoipCountryRecord>('GeoipCountry', geoipCountrySchema, 'geoip_countries');

// The merged ranges of a country and IP version, in order, split into chunks (with IPinfo, one country can hold more
// ranges than a 16 MB document). Binary: start and end of each range, big-endian, 4 bytes each for IPv4, 16 for IPv6.
export interface GeoipRangeChunkRecord {
  generation: string;
  code: string;
  family: 4 | 6;
  seq: number;
  count: number;
  first: string; // start of the first range and end of the last one, zero-padded hexadecimal (ordered as text)
  last: string;
  data: Buffer;
}

const geoipRangeChunkSchema = new Schema<GeoipRangeChunkRecord>(
  {
    generation: { type: String, required: true },
    code: { type: String, required: true },
    family: { type: Number, enum: [4, 6], required: true },
    seq: { type: Number, required: true },
    count: { type: Number, required: true },
    first: { type: String, required: true },
    last: { type: String, required: true },
    data: { type: Buffer, required: true },
  },
  { versionKey: false }
);
geoipRangeChunkSchema.index({ generation: 1, code: 1, family: 1, seq: 1 }, { unique: true });
geoipRangeChunkSchema.index({ generation: 1, family: 1, first: 1 }); // which chunk holds an address

export const GeoipRangeChunkModel = model<GeoipRangeChunkRecord>(
  'GeoipRangeChunk',
  geoipRangeChunkSchema,
  'geoip_ranges'
);

// One downloaded file: a registry (afrinic, apnic, arin, lacnic, ripencc), ipinfo, ip2location or iplocate, with the
// checksum it was checked against (MD5 for the registries and IP2Location, SHA-256 for IPinfo and IPLocate).
export interface GeoipSourceState {
  name: string;
  checksum: string;
  bytes: number;
  records: number;
}

// A source as it took part in the dataset: its points, the snapshot used, and how often the result agrees with it.
export interface GeoipProviderState {
  name: GeoipSourceName;
  weight: number;
  checksum: string; // of its snapshot (GeoipSourceRange documents)
  v4Placed: number; // IPv4 addresses it gives a country to
  v4Agreed: number; // of which the lists keep its country
  snapshots?: { source: GeoipFileName; checksum: string }[]; // the files it was read from (one per registry)
}

export interface GeoipDatasetRecord {
  _id: string; // always "current"
  generation: string;
  syncedAt: Date;
  codes: string[];
  sources: GeoipSourceState[];
  providers: GeoipProviderState[]; // in priority order
  recipe: string | null; // sources, snapshots and points the dataset was built from: unchanged, nothing to rebuild
}

const geoipDatasetSchema = new Schema<GeoipDatasetRecord>(
  {
    _id: { type: String, required: true },
    generation: { type: String, required: true },
    syncedAt: { type: Date, required: true },
    codes: { type: [String], default: [] },
    sources: {
      type: [{ _id: false, name: String, checksum: String, bytes: Number, records: Number }],
      default: [],
    },
    providers: {
      type: [
        {
          _id: false,
          name: String,
          weight: Number,
          checksum: String,
          v4Placed: Number,
          v4Agreed: Number,
          snapshots: { type: [{ _id: false, source: String, checksum: String }], default: undefined },
        },
      ],
      default: [],
    },
    recipe: { type: String, default: null },
  },
  { versionKey: false }
);

export const GeoipDatasetModel = model<GeoipDatasetRecord>('GeoipDataset', geoipDatasetSchema, 'geoip_dataset');

// The sources of the GeoIP lists, as administrators set them: "rir" (the registries, enabled when no document
// exists), "ipinfo" and "ip2location" (off until enabled with the token of an account), "iplocate" (off until
// enabled, no account). Tokens are encrypted in the secret vault, never returned by the API. weight: the points of
// the source when sources disagree (null: its default).
export { GEOIP_FILE_NAMES, GEOIP_SOURCE_NAMES, type GeoipFileName, type GeoipSourceName };

export interface GeoipSourceConfigRecord {
  _id: GeoipSourceName;
  enabled: boolean;
  token: string | null; // ipinfo, ip2location: vault payload
  weight: number | null;
  updatedBy: string;
  updatedAt: Date;
}

const geoipSourceConfigSchema = new Schema<GeoipSourceConfigRecord>(
  {
    _id: { type: String, enum: GEOIP_SOURCE_NAMES, required: true },
    enabled: { type: Boolean, default: false },
    token: { type: String, default: null, select: false },
    weight: { type: Number, default: null },
    updatedBy: { type: String, required: true },
    updatedAt: { type: Date, required: true },
  },
  { versionKey: false }
);

export const GeoipSourceConfigModel = model<GeoipSourceConfigRecord>(
  'GeoipSourceConfig',
  geoipSourceConfigSchema,
  'geoip_sources'
);

// What each source said the last time it was downloaded (a snapshot): kept so that a source whose file did not
// change is not downloaded again (IP2Location asks for one download a month), and so that a lookup can show what
// every source says about an address. The ranges are in GeoipSourceRange documents of that checksum.
export interface GeoipSnapshotRecord {
  _id: GeoipFileName; // one per file: each registry, each add-on
  checksum: string;
  files: GeoipSourceState[];
  fetchedAt: Date;
}

const geoipSnapshotSchema = new Schema<GeoipSnapshotRecord>(
  {
    _id: { type: String, required: true },
    checksum: { type: String, required: true },
    files: {
      type: [{ _id: false, name: String, checksum: String, bytes: Number, records: Number }],
      default: [],
    },
    fetchedAt: { type: Date, required: true },
  },
  { versionKey: false }
);

export const GeoipSnapshotModel = model<GeoipSnapshotRecord>('GeoipSnapshot', geoipSnapshotSchema, 'geoip_snapshots');

// The ranges of a snapshot, in order, in chunks. Binary: start, end (big-endian, 4 or 16 bytes) and the two letters
// of the country, per range.
export interface GeoipSourceRangeRecord {
  source: GeoipFileName; // the file (snapshot) the ranges come from
  checksum: string;
  family: 4 | 6;
  seq: number;
  count: number;
  first: string; // as GeoipRangeChunk
  last: string;
  data: Buffer;
}

const geoipSourceRangeSchema = new Schema<GeoipSourceRangeRecord>(
  {
    source: { type: String, required: true },
    checksum: { type: String, required: true },
    family: { type: Number, enum: [4, 6], required: true },
    seq: { type: Number, required: true },
    count: { type: Number, required: true },
    first: { type: String, required: true },
    last: { type: String, required: true },
    data: { type: Buffer, required: true },
  },
  { versionKey: false }
);
geoipSourceRangeSchema.index({ source: 1, checksum: 1, family: 1, seq: 1 }, { unique: true });
geoipSourceRangeSchema.index({ source: 1, checksum: 1, family: 1, first: 1 });

export const GeoipSourceRangeModel = model<GeoipSourceRangeRecord>(
  'GeoipSourceRange',
  geoipSourceRangeSchema,
  'geoip_source_ranges'
);

// Downloads of each file (scheduled or manual, last 31 days) and the last manual refresh: what the refresh pauses and
// quotas are checked against (GEOIP_REFRESH_RULES), on every replica.
export interface GeoipFileUsageRecord {
  _id: GeoipFileName;
  downloads: Date[];
  refreshedAt: Date | null;
}

const geoipFileUsageSchema = new Schema<GeoipFileUsageRecord>(
  {
    _id: { type: String, enum: GEOIP_FILE_NAMES, required: true },
    downloads: { type: [Date], default: [] },
    refreshedAt: { type: Date, default: null },
  },
  { versionKey: false }
);

export const GeoipFileUsageModel = model<GeoipFileUsageRecord>(
  'GeoipFileUsage',
  geoipFileUsageSchema,
  'geoip_file_usage'
);
