import type { IpCategory } from './ip.types.ts';

export type CrowdSecLastErrorCode =
  | 'invalid_url'
  | 'blocked_address'
  | 'dns_error'
  | 'tls_error'
  | 'timeout'
  | 'connection_refused'
  | 'response_too_large'
  | 'network_error'
  | 'auth_failed'
  | 'http_error'
  | 'vault_unavailable';

export interface CrowdSecSyncSummary {
  mode: 'full' | 'delta';
  received: number; // new decisions received
  created: number;
  refreshed: number;
  removed: number; // origins removed (decision deleted or expired)
  skippedFiltered: number; // type, scope, origin, minimum duration
  skippedManual: number; // existing manual entry: never modified
  skippedCovered: number; // already covered by an active entry
  skippedCapped: number; // beyond maxEntriesPerCycle
  whitelistedDeleted: number; // decisions deleted on the CrowdSec side because the IP is whitelisted in HiPe
  whitelistedPending: number; // to delete but could not be (no machine account, or failure)
  durationMs: number;
}

export interface ScenarioCategoryMapping {
  scenario: string; // CrowdSec scenario name, e.g. "crowdsecurity/ssh-bf"
  category: IpCategory;
}

// Public view of an instance: secrets never appear in it, only whether they are set.
export interface CrowdSecInstance {
  _id?: string;
  name: string; // unique
  lapiUrl: string;
  allowInsecureHttp: boolean; // explicit http (flagged in the UI), https otherwise
  tlsVerify: boolean;
  caCertPem?: string | null; // custom CA (public certificate, not a secret)

  active: boolean; // an inactive instance has no worker and makes no network call
  syncWhitelist: boolean; // (A) decisions on addresses whitelisted in HiPe are deleted on the CrowdSec side
  importDecisions: boolean; // (B) CrowdSec decisions -> HiPe blacklist
  allowlistName: string; // allowlist HiPe adds to by default (through the relay)

  // Relay that writes CrowdSec allowlists (the LAPI can only read them): see crowdsec-relay/README.md.
  relayUrl: string | null;
  relayAllowInsecureHttp: boolean;

  minDecisionSeconds: number; // below this, the decision is not imported
  recidiveThreshold: number; // 0 = off
  maxEntriesPerCycle: number;
  pollIntervalSeconds: number;
  importOrigins: string[]; // imported origins; community decisions (CAPI/lists) are not included by default
  categoryMapping: ScenarioCategoryMapping[];

  hasMachineCredentials: boolean;
  hasBouncerKey: boolean;
  hasRelayToken: boolean;

  lapiReachable: boolean | null;
  lastCheckedAt?: string | null;
  lastSyncAt?: string | null;
  lastError?: CrowdSecLastErrorCode | null;
  lastSyncSummary?: CrowdSecSyncSummary | null;

  createdAt?: string;
  updatedAt?: string;
}

export interface CreateCrowdSecInstanceInput {
  name: string;
  lapiUrl: string;
  allowInsecureHttp?: boolean;
  tlsVerify?: boolean;
  caCertPem?: string | null;
  active?: boolean;
  syncWhitelist?: boolean;
  importDecisions?: boolean;
  allowlistName?: string;
  relayUrl?: string | null;
  relayAllowInsecureHttp?: boolean;
  minDecisionSeconds?: number;
  recidiveThreshold?: number;
  maxEntriesPerCycle?: number;
  pollIntervalSeconds?: number;
  importOrigins?: string[];
  categoryMapping?: ScenarioCategoryMapping[];

  // Write-only: never returned by the API.
  machineId?: string;
  machinePassword?: string;
  bouncerKey?: string;
  relayToken?: string;
}

export interface UpdateCrowdSecInstanceInput extends Partial<CreateCrowdSecInstanceInput> {
  // Removes credentials already stored.
  clearCredentials?: Array<'machine' | 'bouncer' | 'relay'>;
}

export type CrowdSecAuthStatus = 'ok' | 'failed' | 'not_configured' | 'error';

export interface CrowdSecTestResult {
  reachable: boolean;
  machineAuth: CrowdSecAuthStatus;
  bouncerAuth: CrowdSecAuthStatus;
  relayAuth: CrowdSecAuthStatus;
  relayVersion?: string | null; // cscli version reported by the relay
  error?: CrowdSecLastErrorCode;
  checkedAt: string;
}

export interface CrowdSecNetworkSettings {
  // Private host names, IPs or CIDRs the instances may reach. Empty by default (denied).
  allowedPrivateHosts: string[];
}

// --- Control actions -------------------------------------------------------------------------------------

export type CrowdSecActionErrorCode =
  | CrowdSecLastErrorCode
  | 'no_machine_credentials'
  | 'no_bouncer_key'
  | 'no_relay'
  | 'relay_failed'
  | 'allowlist_not_found'
  | 'allowlist_exists'
  | 'list_not_allowed';

export interface CrowdSecActionInstanceResult {
  instanceId: string;
  instanceName: string;
  ok: boolean;
  error?: CrowdSecActionErrorCode;
}

export interface UnblockInput {
  target: string; // exact IP or CIDR
  instanceIds?: string[]; // default: every active instance
  includeRanges?: boolean; // also delete the range decisions that contain the target
  whitelistTtlSeconds?: number; // optional: whitelist the target for this long after unblocking it
}

export interface UnblockInstanceResult extends CrowdSecActionInstanceResult {
  decisionsDeleted: number;
  coveringRangeDecisions: number; // range decisions containing the target (deleted only with includeRanges)
}

export interface UnblockResult {
  target: string;
  complete: boolean; // false when at least one instance failed
  hipe: {
    blacklistEntryRemoved: boolean;
    coveredByLargerEntry: string | null; // CIDR of a larger entry that still blocks the target
    whitelisted: boolean;
    whitelistExpiresAt: string | null;
  };
  instances: UnblockInstanceResult[];
}

export interface BanInput {
  target: string; // IP or CIDR
  durationSeconds: number;
  reason?: string;
  category?: IpCategory;
  instanceIds?: string[]; // default: every active instance
}

export interface BanResult {
  target: string;
  expiresAt: string;
  complete: boolean;
  hipe: { created: boolean; extended: boolean };
  instances: CrowdSecActionInstanceResult[];
}

// --- Active decisions ---------------------------------------------------------------------------------------

export interface CrowdSecActiveDecision {
  instanceId: string;
  instanceName: string;
  id: number; // local to the LAPI
  value: string;
  scope: string; // Ip | Range
  type: string; // ban | captcha …
  origin: string;
  scenario: string;
  expiresAt: string | null;
  remainingSeconds: number | null;
  inHipeBlacklist: boolean; // a HiPe blacklist entry exists for this exact target
  coveredByWhitelist: boolean; // the target is whitelisted in HiPe (the decision is cleaned up on the next cycle)
  geo?: { country: string | null; mixed: boolean } | null; // country of the target (GeoIP), null without data
}

export interface CrowdSecDecisionsPage {
  data: CrowdSecActiveDecision[];
  pagination: { page: number; limit: number; total: number; totalPages: number };
  instances: Array<{
    instanceId: string;
    instanceName: string;
    ok: boolean;
    count: number;
    truncated: boolean;
    error?: CrowdSecActionErrorCode;
  }>;
}

// --- Allowlists -------------------------------------------------------------------------------------------------
// Read through the LAPI (machine account); written through the relay.

export interface CrowdSecAllowlistItem {
  instanceId: string;
  instanceName: string;
  allowlist: string;
  consoleManaged: boolean; // managed from the CrowdSec console: changes made here would be overwritten
  value: string; // IP or CIDR
  description: string | null;
  createdAt: string | null;
  expiresAt: string | null; // null: no expiry
  hipeWhitelist: 'exact' | 'covered' | null; // the same entry, or a larger one, is in the HiPe whitelist
  inHipeBlacklist: boolean; // an exact HiPe blacklist entry exists
  geo?: { country: string | null; mixed: boolean } | null;
}

export interface CrowdSecAllowlistSummary {
  name: string;
  description: string | null;
  consoleManaged: boolean;
  count: number;
}

export interface CrowdSecAllowlistsPage {
  data: CrowdSecAllowlistItem[];
  instances: Array<{
    instanceId: string;
    instanceName: string;
    ok: boolean;
    error?: CrowdSecActionErrorCode;
    writable: boolean; // a relay is configured
    managedList: string; // allowlistName of the instance
    lists: CrowdSecAllowlistSummary[];
  }>;
}

export interface AllowlistAddInput {
  instanceId: string;
  allowlist?: string; // default: allowlistName of the instance
  value: string;
  durationSeconds?: number; // no expiry when absent
  comment?: string;
}

export interface AllowlistRemoveInput {
  instanceId: string;
  allowlist: string;
  value: string;
  removeHipeWhitelist?: boolean; // also delete the exact HiPe whitelist entry
}

export interface AllowlistActionResult {
  instanceId: string;
  instanceName: string;
  allowlist: string;
  value: string;
  hipeWhitelistEntryRemoved?: boolean;
}

export interface AllowlistCreateInput {
  instanceId: string;
  name?: string; // default: allowlistName of the instance
}
