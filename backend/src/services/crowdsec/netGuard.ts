import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

// Network guard for outbound calls to a CrowdSec LAPI: the URL is typed by a user, so every call must be
// treated as an SSRF risk.
//
//  - ranges always denied: cloud metadata, link-local, multicast, reserved, unspecified;
//  - private ranges (RFC1918, CGNAT, loopback, ULA): denied unless the admin explicitly allows the host;
//  - the check applies to the address actually used to connect (socket `lookup` hook), which covers
//    DNS rebinding: no resolution "to check" followed by a second one to connect;
//  - no redirect following, a timeout, a bounded response size.

export type NetErrorCode =
  | 'invalid_url'
  | 'blocked_address'
  | 'dns_error'
  | 'tls_error'
  | 'timeout'
  | 'connection_refused'
  | 'response_too_large'
  | 'network_error';

export class NetGuardError extends Error {
  code: NetErrorCode;

  constructor(code: NetErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = 'NetGuardError';
  }
}

export type AddressClass = 'public' | 'private' | 'denied';

// --- Address parsing ---------------------------------------------------------------------------

// Returns the 4 (v4) or 16 (v6) bytes of the address, or null when it is not a valid IP.
export function parseIpBytes(input: string): number[] | null {
  const ip = input.split('%')[0]; // optional IPv6 zone id
  const family = net.isIP(ip);
  if (family === 4) return ip.split('.').map(Number);
  if (family !== 6) return null;

  let text = ip;
  const lastColon = text.lastIndexOf(':');
  const tail = text.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = tail.split('.').map(Number);
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    text = `${text.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const [head, rest, extra] = text.split('::');
  if (extra !== undefined) return null;
  const headGroups = head ? head.split(':') : [];
  const restGroups = rest === undefined ? [] : rest ? rest.split(':') : [];
  const missing = 8 - headGroups.length - restGroups.length;
  if (rest === undefined ? missing !== 0 : missing < 1) return null;

  const groups = [...headGroups, ...Array(rest === undefined ? 0 : missing).fill('0'), ...restGroups];
  const bytes: number[] = [];
  for (const g of groups) {
    const value = parseInt(g, 16);
    if (Number.isNaN(value) || value < 0 || value > 0xffff) return null;
    bytes.push(value >> 8, value & 0xff);
  }
  return bytes.length === 16 ? bytes : null;
}

function classifyV4(b: number[]): AddressClass {
  const [a, c] = b;
  if (a === 0) return 'denied'; // 0.0.0.0/8
  if (a === 169 && c === 254) return 'denied'; // link-local, including 169.254.169.254 (cloud metadata)
  if (a >= 224) return 'denied'; // multicast + reserved + broadcast
  if (a === 10 || a === 127) return 'private';
  if (a === 172 && c >= 16 && c <= 31) return 'private';
  if (a === 192 && c === 168) return 'private';
  if (a === 100 && c >= 64 && c <= 127) return 'private'; // CGNAT
  return 'public';
}

function classifyV6(b: number[]): AddressClass {
  const allZero = (from: number, to: number) => b.slice(from, to).every((x) => x === 0);

  if (allZero(0, 16)) return 'denied'; // ::
  if (allZero(0, 15) && b[15] === 1) return 'private'; // ::1

  // IPv4-mapped (::ffff:a.b.c.d) or IPv4-compatible (::a.b.c.d, deprecated): the embedded IPv4 decides
  if (allZero(0, 10) && b[10] === 0xff && b[11] === 0xff) return classifyV4(b.slice(12));
  if (allZero(0, 12)) return classifyV4(b.slice(12));
  // NAT64 64:ff9b::/96
  if (b[0] === 0 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && allZero(4, 12)) return classifyV4(b.slice(12));
  // 6to4 2002::/16: IPv4 in bytes 2..5
  if (b[0] === 0x20 && b[1] === 0x02) return classifyV4(b.slice(2, 6));

  if (b[0] === 0xfd && b[1] === 0x00 && b[2] === 0x0e && b[3] === 0xc2) return 'denied'; // fd00:ec2::/32 (AWS metadata)
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return 'denied'; // fe80::/10 link-local
  if (b[0] === 0xff) return 'denied'; // ff00::/8 multicast
  if ((b[0] & 0xfe) === 0xfc) return 'private'; // fc00::/7 ULA
  return 'public';
}

export function classifyAddress(ip: string): AddressClass {
  const bytes = parseIpBytes(ip);
  if (!bytes) return 'denied'; // unknown = denied
  return bytes.length === 4 ? classifyV4(bytes) : classifyV6(bytes);
}

function ipInCidr(ipBytes: number[], cidrBytes: number[], prefix: number): boolean {
  if (ipBytes.length !== cidrBytes.length) return false;
  let remaining = prefix;
  for (let i = 0; i < ipBytes.length && remaining > 0; i++) {
    const bits = Math.min(8, remaining);
    const mask = (0xff << (8 - bits)) & 0xff;
    if ((ipBytes[i] & mask) !== (cidrBytes[i] & mask)) return false;
    remaining -= bits;
  }
  return true;
}

// --- Allowed private hosts (admin setting) -----------------------------------------------------

const HOSTNAME_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

export type AllowedHostEntry = { kind: 'host'; host: string } | { kind: 'cidr'; bytes: number[]; prefix: number };

// Accepts a host name, an IP or a CIDR. Returns null when the entry cannot be used.
export function parseAllowedHost(raw: string): AllowedHostEntry | null {
  const value = raw.trim().toLowerCase();
  if (!value) return null;

  const [addr, prefixText, extra] = value.split('/');
  if (extra !== undefined) return null;
  const bytes = parseIpBytes(addr);
  if (bytes) {
    const max = bytes.length * 8;
    let prefix = max;
    if (prefixText !== undefined) {
      if (!/^\d{1,3}$/.test(prefixText)) return null;
      prefix = Number(prefixText);
      if (prefix > max) return null;
    }
    return { kind: 'cidr', bytes, prefix };
  }
  if (prefixText !== undefined) return null;
  return HOSTNAME_RE.test(value) ? { kind: 'host', host: value } : null;
}

export function isHostAllowed(hostname: string, ip: string, entries: AllowedHostEntry[]): boolean {
  const host = hostname.toLowerCase();
  const ipBytes = parseIpBytes(ip);
  return entries.some((entry) => {
    if (entry.kind === 'host') return entry.host === host;
    return ipBytes !== null && ipInCidr(ipBytes, entry.bytes, entry.prefix);
  });
}

// Decision for a resolved address. `denied` can never be overridden by the admin list.
export function assertAddressAllowed(hostname: string, ip: string, entries: AllowedHostEntry[]): void {
  const cls = classifyAddress(ip);
  if (cls === 'denied') {
    throw new NetGuardError('blocked_address', 'Destination address not allowed (reserved range)');
  }
  if (cls === 'private' && !isHostAllowed(hostname, ip, entries)) {
    throw new NetGuardError(
      'blocked_address',
      'Private address not allowed: an administrator must add it to the allowed private hosts'
    );
  }
}

// --- LAPI URL ----------------------------------------------------------------------------------

export interface ParsedLapiUrl {
  url: URL;
  secure: boolean;
}

// Normalises and validates the URL typed by the user. https by default; http only when explicitly asked for.
export function parseLapiUrl(raw: string, opts: { allowInsecureHttp: boolean }): ParsedLapiUrl {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new NetGuardError('invalid_url', 'Invalid URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new NetGuardError('invalid_url', 'Only http and https are accepted');
  }
  if (url.protocol === 'http:' && !opts.allowInsecureHttp) {
    throw new NetGuardError('invalid_url', 'http refused: use https or explicitly allow insecure http');
  }
  if (url.username || url.password) {
    throw new NetGuardError('invalid_url', 'Credentials in the URL are not allowed');
  }
  if (url.search || url.hash) {
    throw new NetGuardError('invalid_url', 'URL query strings and fragments are not allowed');
  }
  if (!url.hostname) {
    throw new NetGuardError('invalid_url', 'Missing host');
  }
  url.pathname = url.pathname.replace(/\/+$/, '');
  return { url, secure: url.protocol === 'https:' };
}

// --- Guarded request ---------------------------------------------------------------------------

export interface GuardedRequestOptions {
  method?: 'GET' | 'POST' | 'DELETE';
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
  tlsVerify?: boolean;
  caPem?: string;
  allowedHosts: AllowedHostEntry[];
  // Receives the body as it arrives instead of buffering it (large files): `body` is then empty. Redirects and error
  // statuses are not streamed.
  onData?: (chunk: Buffer) => void;
  // Injectable for the tests: dns.lookup (system resolver) by default.
  lookupAll?: (hostname: string) => Promise<{ address: string; family: number }[]>;
}

export interface GuardedResponse {
  status: number;
  body: string;
  location?: string; // redirect target (3xx): redirects are never followed here, the caller decides
}

const USER_AGENT = 'HiPe-CrowdSecConnector/1.0';
const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_BYTES = 1024 * 1024;
// Node tries the addresses of a name in turn (Happy Eyeballs) and gives up on each one after 250 ms by default: a
// distant server (ftp.apnic.net from Europe) was abandoned over IPv4 for an unreachable IPv6 address, and the request
// failed. Each address now gets 2.5 s before the next one is tried.
const ADDRESS_ATTEMPT_TIMEOUT_MS = 2_500;

function stripBrackets(hostname: string): string {
  return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
}

function mapSocketError(err: NodeJS.ErrnoException): NetGuardError {
  if (err instanceof NetGuardError) return err;
  const code = err.code ?? '';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return new NetGuardError('dns_error', 'DNS resolution failed');
  if (code === 'ECONNREFUSED') return new NetGuardError('connection_refused', 'Connection refused');
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT') return new NetGuardError('timeout', 'Timed out');
  if (
    code.startsWith('ERR_TLS') ||
    code.startsWith('ERR_SSL') ||
    code === 'CERT_HAS_EXPIRED' ||
    code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
    code === 'SELF_SIGNED_CERT_IN_CHAIN' ||
    code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
    code === 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY' ||
    code === 'ERR_TLS_CERT_ALTNAME_INVALID' ||
    code === 'EPROTO'
  ) {
    return new NetGuardError('tls_error', 'TLS error (certificate or protocol)');
  }
  return new NetGuardError('network_error', 'Network error');
}

export function guardedRequest(baseUrl: URL, path: string, opts: GuardedRequestOptions): Promise<GuardedResponse> {
  return new Promise((resolve, reject) => {
    const hostname = stripBrackets(baseUrl.hostname);
    const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
    const isHttps = baseUrl.protocol === 'https:';

    // An IP literal does not go through `lookup`: it is checked here.
    if (net.isIP(hostname)) {
      try {
        assertAddressAllowed(hostname, hostname, opts.allowedHosts);
      } catch (err) {
        return reject(err);
      }
    }

    const resolveAll = opts.lookupAll ?? ((name: string) => dns.promises.lookup(name, { all: true, verbatim: true }));

    // Checks the address used for the connection itself.
    const lookup = ((
      name: string,
      options: dns.LookupOptions,
      callback: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
    ) => {
      resolveAll(name)
        .then((addresses) => {
          if (addresses.length === 0) {
            return callback(Object.assign(new Error('no address'), { code: 'ENOTFOUND' }), '', 0);
          }
          for (const a of addresses) assertAddressAllowed(hostname, a.address, opts.allowedHosts);
          if (options.all) return callback(null, addresses as dns.LookupAddress[]);
          callback(null, addresses[0].address, addresses[0].family);
        })
        .catch((err) => callback(err, '', 0));
    }) as unknown as net.LookupFunction;

    // The socket options (autoSelectFamily…) reach net.connect: no agent sits in between.
    const requestOptions: https.RequestOptions &
      Pick<net.TcpNetConnectOpts, 'autoSelectFamily' | 'autoSelectFamilyAttemptTimeout'> = {
      protocol: baseUrl.protocol,
      hostname,
      port: baseUrl.port || undefined,
      path: `${baseUrl.pathname.replace(/\/+$/, '')}${path}`,
      method: opts.method ?? 'GET',
      headers: {
        // The CrowdSec LAPI rejects the machine login (401) without User-Agent: never leave it out.
        'User-Agent': USER_AGENT,
        Accept: 'application/json',
        ...(opts.body !== undefined
          ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(opts.body) }
          : {}),
        ...opts.headers,
      },
      lookup,
      autoSelectFamily: true,
      autoSelectFamilyAttemptTimeout: ADDRESS_ATTEMPT_TIMEOUT_MS,
      timeout: timeoutMs,
      agent: false, // no shared socket: every call goes through the check again
      ...(isHttps ? { rejectUnauthorized: opts.tlsVerify !== false, ca: opts.caPem || undefined } : {}),
    };

    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      fn();
    };

    const req = (isHttps ? https : http).request(requestOptions, (res) => {
      // Redirects are never followed: a 3xx is returned as is to the caller.
      const chunks: Buffer[] = [];
      let size = 0;
      const status = res.statusCode ?? 0;
      const stream = opts.onData && status >= 200 && status < 300 ? opts.onData : null;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > maxBytes) {
          res.destroy();
          finish(() => reject(new NetGuardError('response_too_large', 'Response too large')));
          return;
        }
        if (!stream) {
          chunks.push(chunk);
          return;
        }
        try {
          stream(chunk);
        } catch (err) {
          res.destroy();
          finish(() => reject(err));
        }
      });
      res.on('end', () =>
        finish(() =>
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
            location: typeof res.headers.location === 'string' ? res.headers.location : undefined,
          })
        )
      );
      res.on('error', (err) => finish(() => reject(mapSocketError(err))));
    });

    // Overall timeout (connection + response), on top of the socket idle timeout.
    const deadline = setTimeout(() => {
      req.destroy();
      finish(() => reject(new NetGuardError('timeout', 'Timed out')));
    }, timeoutMs);

    req.on('timeout', () => {
      req.destroy();
      finish(() => reject(new NetGuardError('timeout', 'Timed out')));
    });
    req.on('error', (err) => finish(() => reject(mapSocketError(err))));

    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}
