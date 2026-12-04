import {
  IP_CATEGORIES,
  IP_LISTS,
  IP_SOURCES,
  IP_VERSIONS,
  type IpCategory,
  type IpList,
  type IpSource,
  type IpVersion,
} from '@hipe/shared/constants.ts';
import { type HydratedDocument, model, Schema } from 'mongoose';

// Stored shape of an IP entry. Dates are Date objects here; the API serialises them as ISO strings (IpEntry in
// shared/types). Every address is a CIDR: a single address is a /32 or a /128.

// A connector decision keeping the entry alive. An entry with at least one origin is "managed": the connector may
// refresh or remove it. An entry without origins is never touched by a connector.
export interface IpOriginRecord {
  kind: 'crowdsec';
  instanceId: string;
  decisionUuid: string;
  scenario: string;
  expiresAt: Date;
}

export interface IpEntryRecord {
  cidr: string;
  ipStart: string; // first address, zero-padded decimal (string order = numeric order)
  ipEnd: string; // last address, zero-padded decimal
  prefixLength: number;
  version: IpVersion;
  list: IpList;
  source: IpSource;
  categories: IpCategory[];
  active: boolean;
  notes: string;
  addedBy: string;
  expiresAt: Date | null;
  origins: IpOriginRecord[];
  createdAt: Date;
  updatedAt: Date;
}

export type IpEntryDocument = HydratedDocument<IpEntryRecord>;

const originSchema = new Schema<IpOriginRecord>(
  {
    kind: { type: String, enum: ['crowdsec'], required: true },
    instanceId: { type: String, required: true },
    decisionUuid: { type: String, required: true },
    scenario: { type: String, default: '' },
    expiresAt: { type: Date, required: true },
  },
  { _id: false }
);

const ipEntrySchema = new Schema<IpEntryRecord>(
  {
    cidr: { type: String, required: true },
    ipStart: { type: String, required: true },
    ipEnd: { type: String, required: true },
    prefixLength: { type: Number, required: true },
    version: { type: Number, enum: [...IP_VERSIONS], required: true },
    list: { type: String, enum: [...IP_LISTS], required: true },
    source: { type: String, enum: [...IP_SOURCES], required: true },
    categories: { type: [String], enum: [...IP_CATEGORIES], default: [] },
    active: { type: Boolean, default: true },
    notes: { type: String, default: '' },
    addedBy: { type: String, default: 'system' },
    expiresAt: { type: Date, default: null },
    // Set by connectors only, never by the public API.
    origins: { type: [originSchema], default: [] },
  },
  { timestamps: true }
);

// Range lookup: the hottest query (forward-auth, lookup API).
ipEntrySchema.index({ ipStart: 1, ipEnd: 1 });
// List + status filter (firewall feed).
ipEntrySchema.index({ list: 1, active: 1 });
ipEntrySchema.index({ version: 1, ipStart: 1, prefixLength: 1 }); // numeric order of the list
// No two entries for the same CIDR, whatever their list.
ipEntrySchema.index({ cidr: 1 }, { unique: true });
// Entries managed by a connector instance.
ipEntrySchema.index({ 'origins.instanceId': 1 });
// TTL index: MongoDB removes expired entries (within about a minute; lookups ignore them immediately).
ipEntrySchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export const IpEntryModel = model<IpEntryRecord>('IpEntry', ipEntrySchema);
