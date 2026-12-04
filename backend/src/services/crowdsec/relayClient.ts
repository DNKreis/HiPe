import type { CrowdSecActionErrorCode } from '@hipe/shared/types/crowdsec.types.ts';
import type { CrowdSecInstanceDocument } from '../../models/crowdSecInstance.model.ts';
import type { LapiConnection } from './lapiClient.ts';
import { type AllowedHostEntry, guardedRequest, NetGuardError, parseLapiUrl } from './netGuard.ts';

// Client of the HiPe allowlist relay (crowdsec-relay/): the CrowdSec LAPI can read allowlists but not change them,
// so writes go through `cscli allowlists` behind this relay. Same network guard as the LAPI calls.

export class RelayError extends Error {
  code: CrowdSecActionErrorCode;

  constructor(code: CrowdSecActionErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = 'RelayError';
  }
}

// Error codes the relay may answer with, and how HiPe reports them. Any other answer is "relay_failed": the body of
// a response is never shown as is (it comes from a URL typed by the user).
const RELAY_CODES: Record<string, CrowdSecActionErrorCode> = {
  allowlist_not_found: 'allowlist_not_found',
  allowlist_exists: 'allowlist_exists',
  list_not_allowed: 'list_not_allowed',
  unauthorized: 'auth_failed',
};

// The relay shares the TLS settings of the LAPI (custom CA, verification) but has its own http opt-in.
export function relayConnection(doc: CrowdSecInstanceDocument, allowedHosts: AllowedHostEntry[]): LapiConnection {
  if (!doc.relayUrl) throw new RelayError('no_relay', 'No relay configured for this instance');
  const { url } = parseLapiUrl(doc.relayUrl, { allowInsecureHttp: doc.relayAllowInsecureHttp ?? false });
  return { baseUrl: url, tlsVerify: doc.tlsVerify, caPem: doc.caCertPem, allowedHosts };
}

async function call(
  conn: LapiConnection,
  token: string,
  path: string,
  body?: unknown
): Promise<Record<string, unknown>> {
  let res: Awaited<ReturnType<typeof guardedRequest>>;
  try {
    res = await guardedRequest(conn.baseUrl, path, {
      tlsVerify: conn.tlsVerify,
      caPem: conn.caPem ?? undefined,
      allowedHosts: conn.allowedHosts,
      lookupAll: conn.lookupAll,
      method: body === undefined ? 'GET' : 'POST',
      headers: { Authorization: `Bearer ${token}` },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      timeoutMs: 30_000, // cscli calls are queued on the relay
      maxBytes: 64 * 1024,
    });
  } catch (err) {
    if (err instanceof NetGuardError) throw new RelayError(err.code, err.message);
    throw new RelayError('network_error', 'Network error');
  }

  let parsed: Record<string, unknown> = {};
  try {
    parsed = JSON.parse(res.body);
  } catch {
    /* not JSON: handled by the status below */
  }
  if (res.status >= 200 && res.status < 300 && parsed.ok === true) return parsed;
  if (res.status === 401 || res.status === 403) {
    const code = typeof parsed.error === 'string' ? RELAY_CODES[parsed.error] : undefined;
    throw new RelayError(code ?? 'auth_failed', `Relay refused the request (HTTP ${res.status})`);
  }
  const code = typeof parsed.error === 'string' ? RELAY_CODES[parsed.error] : undefined;
  throw new RelayError(code ?? 'relay_failed', `Relay error (HTTP ${res.status})`);
}

export async function fetchRelayInfo(conn: LapiConnection, token: string): Promise<{ cscli: string | null }> {
  const info = await call(conn, token, '/v1/info');
  return { cscli: typeof info.cscli === 'string' ? info.cscli.slice(0, 64) : null };
}

const listPath = (name: string) => `/v1/allowlists/${encodeURIComponent(name)}`;

export async function relayAddToAllowlist(
  conn: LapiConnection,
  token: string,
  name: string,
  input: { values: string[]; expirationSeconds?: number; comment?: string }
): Promise<void> {
  await call(conn, token, `${listPath(name)}/add`, input);
}

export async function relayRemoveFromAllowlist(
  conn: LapiConnection,
  token: string,
  name: string,
  values: string[]
): Promise<void> {
  await call(conn, token, `${listPath(name)}/remove`, { values });
}

export async function relayCreateAllowlist(
  conn: LapiConnection,
  token: string,
  name: string,
  description: string
): Promise<void> {
  await call(conn, token, '/v1/allowlists', { name, description });
}
