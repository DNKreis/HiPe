import redis from '../config/redis.ts';

// Slows down password guessing, across every replica (counters in Redis). Failures are counted per account and
// per client address over a 15-minute window; past the limit, attempts are refused until the window ends, even
// with the right password. A successful sign-in clears the account's counter.

const WINDOW_SECONDS = 15 * 60;
const MAX_FAILURES_PER_ACCOUNT = 10;
const MAX_FAILURES_PER_ADDRESS = 50;

const accountKey = (username: string) => `hipe:login-failures:account:${username}`;
const addressKey = (ip: string) => `hipe:login-failures:address:${ip}`;

// Seconds to wait before the next attempt, or 0 when an attempt is allowed.
export async function loginRetryAfter(username: string, ip: string | null): Promise<number> {
  const keys = [accountKey(username), ...(ip ? [addressKey(ip)] : [])];
  const limits = [MAX_FAILURES_PER_ACCOUNT, MAX_FAILURES_PER_ADDRESS];
  const counts = await redis.mget(...keys);
  let wait = 0;
  for (const [i, count] of counts.entries()) {
    if (Number(count ?? 0) >= limits[i]) wait = Math.max(wait, await redis.ttl(keys[i]));
  }
  return Math.max(wait, 0);
}

export async function recordLoginFailure(username: string, ip: string | null): Promise<void> {
  const tx = redis.multi();
  for (const key of [accountKey(username), ...(ip ? [addressKey(ip)] : [])]) {
    tx.incr(key).expire(key, WINDOW_SECONDS, 'NX');
  }
  await tx.exec();
}

export async function clearLoginFailures(username: string): Promise<void> {
  await redis.del(accountKey(username));
}
