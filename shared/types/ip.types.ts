import type { IpCategory, IpList, IpSource, IpVersion } from '../constants.ts';

export type { IpCategory, IpList, IpSource, IpVersion };

// Provenance of an entry created by a connector. An entry with at least one origin is "managed": the
// connector may update or delete it. An entry without origin is manual and never touched.
export interface IpOrigin {
  kind: 'crowdsec';
  instanceId: string;
  decisionUuid: string;
  scenario?: string;
  expiresAt: string; // end of the decision; the expiresAt of the entry is the maximum of the origins
}

// A single document shape: everything is a CIDR (single IP = /32 or /128)
export interface IpEntry {
  _id?: string;
  cidr: string; // "1.2.3.4/32" | "192.168.1.0/24" | "::1/128"
  ipStart: string; // lower bound, serialised BigInt (zero-padded string)
  ipEnd: string; // upper bound, serialised BigInt (zero-padded string)
  prefixLength: number; // 0-32 (v4) or 0-128 (v6)
  version: IpVersion;

  list: IpList;
  source: IpSource;
  categories?: IpCategory[];
  active: boolean;
  notes?: string;
  addedBy?: string;
  expiresAt?: string | null;
  origins?: IpOrigin[];
  createdAt?: string;
  updatedAt?: string;
  geo?: IpGeo | null; // country of the range (GeoIP lists), in API responses only
}

// Country of an address or a CIDR (mixed: over several countries); null without GeoIP data.
export interface IpGeo {
  country: string | null;
  mixed: boolean;
}

export interface CreateIpEntryInput {
  value: string; // "1.2.3.4" or "192.168.1.0/24", normalised internally
  list: IpList;
  source: IpSource;
  categories?: IpCategory[];
  notes?: string;
  expiresAt?: string | null;
}

export interface UpdateIpEntryInput {
  list?: IpList;
  categories?: IpCategory[];
  active?: boolean;
  notes?: string;
  expiresAt?: string | null;
}

export interface IpLookupResult {
  ip: string;
  matched: boolean;
  entry?: IpEntry;
  geo?: IpGeo | null; // country of the looked-up value
}
