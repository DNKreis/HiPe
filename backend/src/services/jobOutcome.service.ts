import redis from '../config/redis.ts';
import type { JobOutcome } from '../scheduler/scheduler.ts';

// Last outcome of each scheduled job, shared by every replica (whichever ran it).

const key = (job: string) => `hipe:job:${job}:last`;

export async function recordJobOutcome(job: string, outcome: JobOutcome): Promise<void> {
  await redis.set(key(job), JSON.stringify(outcome));
}

export async function readJobOutcomes(jobs: string[]): Promise<Record<string, JobOutcome | null>> {
  if (jobs.length === 0) return {};
  const values = await redis.mget(...jobs.map(key));
  return Object.fromEntries(
    jobs.map((job, i) => [job, values[i] ? (JSON.parse(values[i] as string) as JobOutcome) : null])
  );
}
