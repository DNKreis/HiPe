import { logger } from '../config/logger.ts';
import redis from '../config/redis.ts';

// Forward-auth decisions per hour, for the overview: one Redis counter per hour and decision, shared by every
// replica, kept 48 hours. Counting never delays nor fails the decision itself (fire and forget). Prometheus remains
// the place for long-term history.

const RETENTION_SECONDS = 48 * 3600;

const hourOf = (date: Date) => date.toISOString().slice(0, 13); // "2026-10-13T09"
const key = (decision: 'allow' | 'deny', hour: string) => `hipe:forward-auth:${decision}:${hour}`;

export function countForwardAuthDecision(decision: 'allow' | 'deny', now = new Date()): void {
  const k = key(decision, hourOf(now));
  redis
    .multi()
    .incr(k)
    .expire(k, RETENTION_SECONDS, 'NX')
    .exec()
    .catch((err) => logger.debug({ event: 'forward_auth_count_failed', err: err.message }, 'Cannot count a decision'));
}

export interface HourlyDecisions {
  hour: string; // start of the hour, ISO
  allowed: number;
  denied: number;
}

// The last 24 hours, oldest first, the current hour included.
export async function forwardAuthLast24Hours(now = new Date()): Promise<HourlyDecisions[]> {
  const hours = Array.from({ length: 24 }, (_, i) => hourOf(new Date(now.getTime() - (23 - i) * 3_600_000)));
  const values = await redis.mget(...hours.flatMap((h) => [key('allow', h), key('deny', h)]));
  return hours.map((hour, i) => ({
    hour: `${hour}:00:00.000Z`,
    allowed: Number(values[2 * i] ?? 0),
    denied: Number(values[2 * i + 1] ?? 0),
  }));
}
