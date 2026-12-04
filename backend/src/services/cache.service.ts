import type { IpLookupResult } from '@hipe/shared/types/ip.types.ts';
import redis from '../config/redis.ts';
import { getSetting } from './settings.service.ts';

// Cache-aside for IP lookups. Every write bumps a global version: all cached lookups are invalidated at once, without
// having to know which addresses a CIDR change affects.

const VERSION_KEY = 'hipe:cache:version';
const KEY_PREFIX = 'hipe:lookup:v';

// Reads the version and the cached value in one round trip.
const GET_LUA = `
local version = redis.call('GET', KEYS[1]) or '0'
return { version, redis.call('GET', ARGV[1] .. version .. ':' .. ARGV[2]) }
`;

export interface CachedLookup {
  version: string; // to store a fresh result under the version it was computed for
  result: IpLookupResult | null;
}

export async function bumpCacheVersion(): Promise<void> {
  await redis.incr(VERSION_KEY);
}

// Changes with every write to the entries: a key for anything derived from them.
export async function getCacheVersion(): Promise<string> {
  return (await redis.get(VERSION_KEY)) ?? '0';
}

export async function getCachedLookup(ip: string): Promise<CachedLookup> {
  const [version, raw] = (await redis.eval(GET_LUA, 1, VERSION_KEY, KEY_PREFIX, ip)) as [string, string | null];
  return { version, result: raw ? (JSON.parse(raw) as IpLookupResult) : null };
}

// A result never outlives the entry it holds: its TTL is capped by the entry's expiry.
export async function setCachedLookup(ip: string, version: string, result: IpLookupResult): Promise<void> {
  let ttlSeconds = getSetting('performance.lookupCacheTtlSeconds');
  const expiresAt = result.entry?.expiresAt;
  if (expiresAt) {
    ttlSeconds = Math.min(ttlSeconds, Math.floor((new Date(expiresAt).getTime() - Date.now()) / 1000));
  }
  if (ttlSeconds < 1) return;
  await redis.set(`${KEY_PREFIX}${version}:${ip}`, JSON.stringify(result), 'EX', ttlSeconds);
}
