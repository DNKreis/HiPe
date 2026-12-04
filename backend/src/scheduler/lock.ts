import { randomUUID } from 'node:crypto';
import { logger } from '../config/logger.ts';

// Lock shared by every replica of HiPe, used so that a scheduled job or a connector cycle runs once.
export interface DistributedLock {
  // Returns a token when acquired, null when another holder has it.
  acquire(key: string, ttlMs: number): Promise<string | null>;
  release(key: string, token: string): Promise<void>;
}

// Returned when Redis is unreachable: callers proceed (fail-open) rather than stopping the work.
export const NO_LOCK = 'no-lock';

const RELEASE_LUA = 'if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end';

// Redis lock (SET NX PX, released only by its holder). Fail-open: with Redis down, the work still runs; at worst two
// replicas do the same idempotent work, which is better than no synchronisation at all.
export function createRedisLock(): DistributedLock {
  return {
    async acquire(key, ttlMs) {
      try {
        const { default: redis } = await import('../config/redis.ts');
        const token = randomUUID();
        return (await redis.set(key, token, 'PX', ttlMs, 'NX')) === 'OK' ? token : null;
      } catch (err) {
        logger.warn({ event: 'lock_unavailable', key, err }, 'Redis unreachable: proceeding without a lock');
        return NO_LOCK;
      }
    },
    async release(key, token) {
      if (token === NO_LOCK) return;
      try {
        const { default: redis } = await import('../config/redis.ts');
        await redis.eval(RELEASE_LUA, 1, key, token);
      } catch {
        // The lock expires on its own.
      }
    },
  };
}

// In-process lock, for tests and single-instance use.
export function createMemoryLock(): DistributedLock & { held: Map<string, string> } {
  const held = new Map<string, string>();
  return {
    held,
    async acquire(key) {
      if (held.has(key)) return null;
      const token = randomUUID();
      held.set(key, token);
      return token;
    },
    async release(key, token) {
      if (held.get(key) === token) held.delete(key);
    },
  };
}
