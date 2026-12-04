// Single source of the domain vocabularies. Types are derived from these arrays: Mongoose enums, request validation
// and UI labels must reference them instead of repeating the values.

// Every API route lives under this prefix; a breaking change of the HTTP contract gets a new version.
export const API_BASE_PATH = '/api/v1';

export const IP_LISTS = ['whitelist', 'blacklist', 'greylist'] as const;
export type IpList = (typeof IP_LISTS)[number];

export const IP_SOURCES = ['manual', 'script', 'external_feed'] as const;
export type IpSource = (typeof IP_SOURCES)[number];

export const IP_CATEGORIES = ['malware', 'botnet', 'scanner', 'spam', 'brute_force', 'tor_exit', 'other'] as const;
export type IpCategory = (typeof IP_CATEGORIES)[number];

export const IP_VERSIONS = [4, 6] as const;
export type IpVersion = (typeof IP_VERSIONS)[number];

// Creation date, or numeric address order (IPv4 before IPv6, then the start of the range, then the widest first).
export const IP_SORTS = ['newest', 'oldest', 'ip_asc', 'ip_desc'] as const;
export type IpSort = (typeof IP_SORTS)[number];

export const BULK_CATEGORY_MODES = ['add', 'remove', 'replace'] as const;
export type BulkCategoryMode = (typeof BULK_CATEGORY_MODES)[number];

export const HISTORY_ACTIONS = ['create', 'update', 'delete'] as const;
export type HistoryAction = (typeof HISTORY_ACTIONS)[number];

// Who performed an action: the root key, a person, an API credential, a scheduled job or a connector (feeds,
// CrowdSec).
export const ACTOR_KINDS = ['root', 'user', 'credential', 'job', 'connector'] as const;
export type ActorKind = (typeof ACTOR_KINDS)[number];

// What an API credential may do. ips:read also allows lookups.
//   ips:read        list and read IP entries and their history
//   ips:write       create, change and delete IP entries (also CrowdSec ban / unblock)
//   lookup          check one address (integrations that only need a verdict)
//   feed:read       download the plain-text firewall feed
//   metrics:scrape  scrape the Prometheus endpoint
export const CREDENTIAL_SCOPES = [
  'ips:read',
  'ips:write',
  'lookup',
  'feed:read',
  'geoip:read',
  'metrics:scrape',
] as const;
export type CredentialScope = (typeof CREDENTIAL_SCOPES)[number];

// What a route requires: a credential scope, or "admin" (settings, connectors, credentials, users), which only the
// admin role and the root key hold.
export const PERMISSIONS = [...CREDENTIAL_SCOPES, 'admin'] as const;
export type Permission = (typeof PERMISSIONS)[number];

// Permissions a set of credential scopes grants.
export function scopePermissions(scopes: readonly CredentialScope[]): Set<Permission> {
  const out = new Set<Permission>(scopes);
  if (out.has('ips:read')) out.add('lookup');
  return out;
}

// Roles of people. viewer: read; operator: also change IP entries; admin: everything.
export const ROLES = ['viewer', 'operator', 'admin'] as const;
export type Role = (typeof ROLES)[number];

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  viewer: ['ips:read', 'lookup', 'geoip:read'],
  operator: ['ips:read', 'ips:write', 'lookup', 'geoip:read'],
  admin: PERMISSIONS,
};

// How an account signs in: a password kept by HiPe, an OpenID Connect provider, or a trusted reverse proxy.
export const USER_SOURCES = ['local', 'oidc', 'proxy'] as const;
export type UserSource = (typeof USER_SOURCES)[number];

export const THREAT_FEED_FORMATS = ['plain', 'urlHost'] as const;
export type ThreatFeedFormat = (typeof THREAT_FEED_FORMATS)[number];

// Hard cap of the ids a bulk request may list; the performance.bulkMaxEntries setting decides below it.
export const BULK_MAX_ENTRIES = 50_000;

export function isOneOf<T extends string | number>(values: readonly T[], value: unknown): value is T {
  return values.includes(value as T);
}
