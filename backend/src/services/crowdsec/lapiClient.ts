import type { CrowdSecAuthStatus, CrowdSecLastErrorCode } from '@hipe/shared/types/crowdsec.types.ts';
import { type AllowedHostEntry, guardedRequest, NetGuardError } from './netGuard.ts';

// Minimal client of the CrowdSec LAPI.
// Paths and status codes checked against CrowdSec v1.8.1 (see docs/crowdsec-lapi-poc.md):
//   GET /health -> 200 ; GET /v1/decisions (X-Api-Key) -> 200 / 403 ; POST /v1/watchers/login -> 200 / 401.

export interface LapiProbeInput {
  baseUrl: URL;
  tlsVerify: boolean;
  caPem?: string | null;
  allowedHosts: AllowedHostEntry[];
  machine?: { id: string; password: string } | null;
  bouncerKey?: string | null;
  // Injectable for the tests.
  lookupAll?: (hostname: string) => Promise<{ address: string; family: number }[]>;
}

export interface LapiProbeResult {
  reachable: boolean;
  machineAuth: CrowdSecAuthStatus;
  bouncerAuth: CrowdSecAuthStatus;
  error?: CrowdSecLastErrorCode;
}

// Authentication status derived from the HTTP status. The response body is never exposed:
// it would come from a URL typed by the user.
function authStatusFromHttp(status: number): CrowdSecAuthStatus {
  if (status >= 200 && status < 300) return 'ok';
  if (status === 401 || status === 403) return 'failed';
  return 'error';
}

export async function probeLapi(input: LapiProbeInput): Promise<LapiProbeResult> {
  const base = {
    tlsVerify: input.tlsVerify,
    caPem: input.caPem ?? undefined,
    allowedHosts: input.allowedHosts,
    lookupAll: input.lookupAll,
  };

  const result: LapiProbeResult = {
    reachable: false,
    machineAuth: 'not_configured',
    bouncerAuth: 'not_configured',
  };
  let unexpectedStatus = false;

  try {
    if (input.bouncerKey) {
      const res = await guardedRequest(input.baseUrl, '/v1/decisions?ip=127.0.0.1', {
        ...base,
        headers: { 'X-Api-Key': input.bouncerKey },
      });
      result.reachable = true;
      result.bouncerAuth = authStatusFromHttp(res.status);
      if (result.bouncerAuth === 'error') unexpectedStatus = true;
    }

    if (input.machine) {
      const res = await guardedRequest(input.baseUrl, '/v1/watchers/login', {
        ...base,
        method: 'POST',
        body: JSON.stringify({ machine_id: input.machine.id, password: input.machine.password, scenarios: [] }),
      });
      result.reachable = true;
      result.machineAuth = authStatusFromHttp(res.status);
      if (result.machineAuth === 'error') unexpectedStatus = true;
    }

    if (!input.bouncerKey && !input.machine) {
      const res = await guardedRequest(input.baseUrl, '/health', base);
      result.reachable = true;
      if (res.status < 200 || res.status >= 300) unexpectedStatus = true;
    }
  } catch (err) {
    result.error = err instanceof NetGuardError ? err.code : 'network_error';
    return result;
  }

  if (result.machineAuth === 'failed' || result.bouncerAuth === 'failed') {
    result.error = 'auth_failed';
  } else if (unexpectedStatus) {
    result.error = 'http_error';
  }
  return result;
}

// --- Decision stream, machine authentication, deletion -----------------------------------------------------------

export interface LapiConnection {
  baseUrl: URL;
  tlsVerify: boolean;
  caPem?: string | null;
  allowedHosts: AllowedHostEntry[];
  lookupAll?: (hostname: string) => Promise<{ address: string; family: number }[]>;
}

export interface LapiDecision {
  id: number; // local to the LAPI
  uuid?: string; // stable: idempotency key
  origin: string; // crowdsec | cscli | CAPI | lists | hipe | …
  scenario: string;
  scope: string; // Ip | Range | Country | As …
  type: string; // ban | captcha | throttle …
  value: string;
  duration: string; // remaining Go duration, e.g. "1h59m59s"
}

export interface LapiDecisionStream {
  new: LapiDecision[];
  deleted: LapiDecision[];
}

export class LapiError extends Error {
  code: CrowdSecLastErrorCode;

  constructor(code: CrowdSecLastErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = 'LapiError';
  }
}

// The initial stream (startup=true) may hold tens of thousands of decisions.
const STREAM_MAX_BYTES = 64 * 1024 * 1024;
const STREAM_TIMEOUT_MS = 30_000;

function toLapiError(err: unknown): LapiError {
  if (err instanceof LapiError) return err;
  if (err instanceof NetGuardError) return new LapiError(err.code, err.message);
  return new LapiError('network_error', 'Network error');
}

function statusToError(status: number): LapiError | null {
  if (status >= 200 && status < 300) return null;
  if (status === 401 || status === 403) return new LapiError('auth_failed', `Authentication refused (HTTP ${status})`);
  return new LapiError('http_error', `Unexpected LAPI response (HTTP ${status})`);
}

function requestBase(conn: LapiConnection) {
  return {
    tlsVerify: conn.tlsVerify,
    caPem: conn.caPem ?? undefined,
    allowedHosts: conn.allowedHosts,
    lookupAll: conn.lookupAll,
  };
}

// Decision stream as seen by ONE bouncer key: `startup=true` returns the full state, then the following
// calls only return the deltas.
export async function fetchDecisionStream(
  conn: LapiConnection,
  bouncerKey: string,
  opts: { startup: boolean; origins?: string[] }
): Promise<LapiDecisionStream> {
  const params = new URLSearchParams({ startup: String(opts.startup), scopes: 'ip,range' });
  if (opts.origins && opts.origins.length > 0) params.set('origins', opts.origins.join(','));

  try {
    const res = await guardedRequest(conn.baseUrl, `/v1/decisions/stream?${params}`, {
      ...requestBase(conn),
      headers: { 'X-Api-Key': bouncerKey },
      timeoutMs: STREAM_TIMEOUT_MS,
      maxBytes: STREAM_MAX_BYTES,
    });
    const failure = statusToError(res.status);
    if (failure) throw failure;

    let parsed: { new?: LapiDecision[] | null; deleted?: LapiDecision[] | null };
    try {
      parsed = JSON.parse(res.body);
    } catch {
      throw new LapiError('http_error', 'Unreadable stream response');
    }
    return { new: parsed.new ?? [], deleted: parsed.deleted ?? [] };
  } catch (err) {
    throw toLapiError(err);
  }
}

export interface MachineToken {
  token: string;
  expiresAt: number; // ms epoch
}

export async function loginMachine(
  conn: LapiConnection,
  machine: { id: string; password: string }
): Promise<MachineToken> {
  try {
    const res = await guardedRequest(conn.baseUrl, '/v1/watchers/login', {
      ...requestBase(conn),
      method: 'POST',
      body: JSON.stringify({ machine_id: machine.id, password: machine.password, scenarios: [] }),
    });
    const failure = statusToError(res.status);
    if (failure) throw failure;
    const parsed = JSON.parse(res.body) as { token?: string; expire?: string };
    if (!parsed.token) throw new LapiError('http_error', 'Login response without a token');
    const expiry = parsed.expire ? Date.parse(parsed.expire) : NaN;
    // Without a readable expiry date, assume 50 minutes (the LAPI issues one-hour tokens).
    return { token: parsed.token, expiresAt: Number.isNaN(expiry) ? Date.now() + 50 * 60_000 : expiry };
  } catch (err) {
    throw toLapiError(err);
  }
}

export async function deleteDecisionById(conn: LapiConnection, token: string, id: number): Promise<void> {
  if (!Number.isInteger(id) || id < 0) throw new LapiError('http_error', 'Invalid decision id');
  try {
    const res = await guardedRequest(conn.baseUrl, `/v1/decisions/${id}`, {
      ...requestBase(conn),
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` },
    });
    // 404: already deleted in the meantime, the goal is reached.
    if (res.status === 404) return;
    const failure = statusToError(res.status);
    if (failure) throw failure;
  } catch (err) {
    throw toLapiError(err);
  }
}

// --- Control actions: targeted read and manual ban -----------------------------------------------------------

// Active decisions about an IP (or a range). With `contains` (LAPI default), the range decisions containing
// the target are returned too: the caller tells the exact one (same value) from the containing ones.
export async function fetchDecisionsForTarget(
  conn: LapiConnection,
  bouncerKey: string,
  target: { ip: string } | { range: string }
): Promise<LapiDecision[]> {
  const params = new URLSearchParams('ip' in target ? { ip: target.ip } : { range: target.range });
  try {
    const res = await guardedRequest(conn.baseUrl, `/v1/decisions?${params}`, {
      ...requestBase(conn),
      headers: { 'X-Api-Key': bouncerKey },
    });
    const failure = statusToError(res.status);
    if (failure) throw failure;
    const parsed = JSON.parse(res.body) as LapiDecision[] | null; // "null" when there is none
    return Array.isArray(parsed) ? parsed : [];
  } catch (err) {
    throw toLapiError(err);
  }
}

export interface ManualBanInput {
  value: string; // IP or CIDR
  scope: 'Ip' | 'Range';
  durationSeconds: number;
  scenario: string;
  message: string;
}

// Sets a ban on the LAPI through an alert carrying the decision (the only REST way to create one). The "hipe"
// origin lets the import worker skip this ban.
export async function createManualBan(conn: LapiConnection, token: string, input: ManualBanInput): Promise<void> {
  const now = new Date().toISOString();
  const payload = [
    {
      scenario: input.scenario,
      scenario_hash: '',
      scenario_version: '',
      message: input.message,
      events_count: 1,
      start_at: now,
      stop_at: now,
      capacity: 0,
      leakspeed: '0',
      simulated: false,
      events: [],
      source: { scope: input.scope, value: input.value },
      decisions: [
        {
          type: 'ban',
          duration: `${Math.round(input.durationSeconds)}s`,
          scope: input.scope,
          value: input.value,
          origin: 'hipe',
          scenario: input.scenario,
        },
      ],
    },
  ];
  try {
    const res = await guardedRequest(conn.baseUrl, '/v1/alerts', {
      ...requestBase(conn),
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: JSON.stringify(payload),
    });
    const failure = statusToError(res.status);
    if (failure) throw failure;
  } catch (err) {
    throw toLapiError(err);
  }
}

// --- Allowlists (read-only on the LAPI: writes go through the relay) -----------------------------------------

export interface LapiAllowlistItem {
  value: string;
  description?: string;
  created_at?: string;
  expiration?: string; // "0001-01-01T00:00:00.000Z" when the entry never expires
}

export interface LapiAllowlist {
  name: string;
  description?: string;
  console_managed?: boolean;
  items: LapiAllowlistItem[];
}

// Every allowlist with its entries, in one call (machine JWT; a bouncer key is refused). Checked on v1.8.2.
export async function fetchAllowlists(conn: LapiConnection, token: string): Promise<LapiAllowlist[]> {
  try {
    const res = await guardedRequest(conn.baseUrl, '/v1/allowlists?with_content=true', {
      ...requestBase(conn),
      headers: { Authorization: `Bearer ${token}` },
      timeoutMs: STREAM_TIMEOUT_MS,
      maxBytes: 16 * 1024 * 1024,
    });
    const failure = statusToError(res.status);
    if (failure) throw failure;
    let parsed: unknown;
    try {
      parsed = JSON.parse(res.body);
    } catch {
      throw new LapiError('http_error', 'Unreadable allowlists response');
    }
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((l): l is Record<string, unknown> => !!l && typeof l === 'object' && typeof l.name === 'string')
      .map((l) => ({
        name: String(l.name),
        description: typeof l.description === 'string' ? l.description : undefined,
        console_managed: l.console_managed === true,
        items: (Array.isArray(l.items) ? l.items : []).filter(
          (i): i is LapiAllowlistItem => !!i && typeof i === 'object' && typeof i.value === 'string'
        ),
      }));
  } catch (err) {
    throw toLapiError(err);
  }
}

// Every active decision seen by the bouncer key, WITHOUT moving the stream cursor (the `startup=true` stream
// would move the worker's position and make it lose deltas: do not use it here).
// LAPI v1.8.1 ignores the origin filter on this route: the caller filters.
export async function fetchActiveDecisions(
  conn: LapiConnection,
  bouncerKey: string,
  opts: { limit: number }
): Promise<{ decisions: LapiDecision[]; truncated: boolean }> {
  const out = new Map<number, LapiDecision>();
  let truncated = false;
  try {
    for (const scope of ['ip', 'range']) {
      const params = new URLSearchParams({ scope, limit: String(opts.limit) });
      const res = await guardedRequest(conn.baseUrl, `/v1/decisions?${params}`, {
        ...requestBase(conn),
        headers: { 'X-Api-Key': bouncerKey },
        timeoutMs: STREAM_TIMEOUT_MS,
        maxBytes: 32 * 1024 * 1024,
      });
      const failure = statusToError(res.status);
      if (failure) throw failure;
      const parsed = JSON.parse(res.body) as LapiDecision[] | null;
      const list = Array.isArray(parsed) ? parsed : [];
      if (list.length >= opts.limit) truncated = true;
      for (const d of list) out.set(d.id, d);
    }
  } catch (err) {
    throw toLapiError(err);
  }
  return { decisions: [...out.values()], truncated };
}
