import net from 'node:net';

// Input checks of the relay. cscli itself is lenient: an invalid address only logs an error and exits 0
// (checked on CrowdSec v1.8.2), so nothing reaches it unchecked.

// Starts with a letter or digit: cscli gets the name as an argument, and one starting with "-" would read as a flag.
export const LIST_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const MAX_VALUES = 100;
// Broadest range accepted, as in HiPe: an allowlist entry wider than this would disable CrowdSec for a whole network.
export const MIN_PREFIX_V4 = 16;
export const MIN_PREFIX_V6 = 32;
export const MIN_EXPIRATION_SECONDS = 60;
export const MAX_EXPIRATION_SECONDS = 365 * 24 * 3600;

export class RelayInputError extends Error {
  code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    this.name = 'RelayInputError';
  }
}

// IP or CIDR, returned in a canonical spelling. Throws RelayInputError otherwise.
// For a removal the value is returned as given (cscli matches the stored spelling) and a broad range is accepted:
// removing one only makes CrowdSec stricter.
export function parseValue(raw: unknown, opts: { removal?: boolean } = {}): string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 64) {
    throw new RelayInputError('invalid_value', 'An IP address or a CIDR is expected');
  }
  const value = raw.trim();
  const [address, bits, extra] = value.split('/');
  const version = net.isIP(address);
  if (version === 0 || extra !== undefined) {
    throw new RelayInputError('invalid_value', `Invalid IP address or CIDR: ${value.slice(0, 64)}`);
  }
  const canonical = version === 6 ? address.toLowerCase() : address;
  if (bits === undefined) return opts.removal ? value : canonical;

  const max = version === 4 ? 32 : 128;
  if (!/^\d{1,3}$/.test(bits) || Number(bits) > max) {
    throw new RelayInputError('invalid_value', `Invalid prefix length: ${value.slice(0, 64)}`);
  }
  if (opts.removal) return value;
  const prefix = Number(bits);
  if (prefix < (version === 4 ? MIN_PREFIX_V4 : MIN_PREFIX_V6)) {
    throw new RelayInputError('range_too_broad', `Range too broad: ${value.slice(0, 64)}`);
  }
  return prefix === max ? canonical : `${canonical}/${prefix}`;
}

export function parseValues(raw: unknown, opts: { removal?: boolean } = {}): string[] {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_VALUES) {
    throw new RelayInputError('invalid_request', `values must hold 1 to ${MAX_VALUES} addresses`);
  }
  return [...new Set(raw.map((v) => parseValue(v, opts)))];
}

export function parseListName(raw: unknown): string {
  if (typeof raw !== 'string' || !LIST_NAME.test(raw)) {
    throw new RelayInputError('invalid_list_name', 'Invalid allowlist name');
  }
  return raw;
}

// Free text passed to cscli as one argument (never through a shell): control characters are removed anyway, so that
// a comment cannot forge lines in the logs.
export function parseComment(raw: unknown): string | undefined {
  if (raw === undefined || raw === null || raw === '') return undefined;
  if (typeof raw !== 'string') throw new RelayInputError('invalid_request', 'comment must be a string');
  // biome-ignore lint/suspicious/noControlCharactersInRegex: strips control characters from user input on purpose
  const clean = raw.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  return clean ? clean.slice(0, 200) : undefined;
}

// Seconds, given to cscli as a Go duration ("3600s").
export function parseExpiration(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (
    typeof raw !== 'number' ||
    !Number.isInteger(raw) ||
    raw < MIN_EXPIRATION_SECONDS ||
    raw > MAX_EXPIRATION_SECONDS
  ) {
    throw new RelayInputError(
      'invalid_expiration',
      `expirationSeconds must be an integer between ${MIN_EXPIRATION_SECONDS} and ${MAX_EXPIRATION_SECONDS}`
    );
  }
  return `${raw}s`;
}

// Lists the relay may change: every list when the setting is empty or "*".
export function parseAllowedLists(raw: string | undefined): Set<string> | null {
  const names = (raw ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (names.length === 0 || names.includes('*')) return null;
  for (const n of names) {
    if (!LIST_NAME.test(n)) throw new Error(`RELAY_ALLOWED_LISTS: invalid allowlist name "${n}"`);
  }
  return new Set(names);
}
