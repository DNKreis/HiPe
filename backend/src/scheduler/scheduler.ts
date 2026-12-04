import cron, { type ScheduledTask } from 'node-cron';
import { type Actor, jobActor } from '../auth/actor.ts';
import { logger } from '../config/logger.ts';
import { jobDuration, jobLastSuccess, jobRuns } from '../config/metrics.ts';
import { AppError } from '../errors.ts';
import type { DistributedLock } from './lock.ts';

// Runs the scheduled jobs of HiPe (supernet, threat feed sync…).
//
//  - One run per schedule tick across replicas: each replica tries to claim the tick in Redis, one succeeds.
//  - No overlapping runs: a "running" lock is held for the whole run, so a manual trigger never overlaps a scheduled
//    run (it gets 409 job.already_running) and a scheduled run is skipped while a previous one is still going.
//  - stop() stops scheduling and waits for the runs in progress (graceful shutdown).

export interface JobDefinition {
  name: string; // stable identifier: lock keys, metrics, logs
  schedule: string; // cron expression; empty = not scheduled (manual runs only)
  maxDurationMs?: number; // "running" lock TTL, so a crashed replica cannot block the job forever (default 1 h)
  run: (actor: Actor, input?: unknown) => Promise<unknown>; // input: given by a manual run (runNow)
}

export type Trigger = 'schedule' | 'manual';

const DEFAULT_MAX_DURATION_MS = 60 * 60_000;
const TICK_CLAIM_TTL_MS = 60 * 60_000;

// Outcome of the last execution of a job, as reported to onFinished (e.g. kept in Redis for the overview).
export interface JobOutcome {
  at: string; // end of the run, ISO
  ok: boolean;
  durationMs: number;
  trigger: Trigger;
  error?: string;
}

export interface SchedulerOptions {
  // run: who triggered it, when it started, and what the job returned (its report).
  onFinished?: (
    job: string,
    outcome: JobOutcome,
    run: { actor: string; startedAt: string; result: unknown }
  ) => Promise<void>;
}

export interface Scheduler {
  register(job: JobDefinition): void;
  start(): void;
  runNow<T = unknown>(name: string, actor: Actor, input?: unknown): Promise<T>;
  runScheduled(name: string, tick: Date): Promise<void>; // exposed for tests: what a cron tick does
  stop(timeoutMs?: number): Promise<void>;
  jobs(): Array<{ name: string; schedule: string; running: boolean; nextRunAt: string | null }>;
  // Changes the schedule of a job, at once when the scheduler is started (settings changed at runtime).
  reschedule(name: string, schedule: string): void;
}

export function createScheduler(lock: DistributedLock, options: SchedulerOptions = {}): Scheduler {
  const definitions = new Map<string, JobDefinition>();
  const cronTasks = new Map<string, ScheduledTask>();
  const inProgress = new Map<string, Promise<unknown>>();
  // Every execution from the moment it is requested (lock acquisition included), so that stop() also waits for a
  // run that is just starting.
  const active = new Set<Promise<unknown>>();
  let stopped = false;
  let started = false;

  function track<T>(execution: Promise<T>): Promise<T> {
    active.add(execution);
    execution.then(
      () => active.delete(execution),
      () => active.delete(execution)
    );
    return execution;
  }

  function definition(name: string): JobDefinition {
    const job = definitions.get(name);
    if (!job) throw new Error(`Unknown job: ${name}`);
    return job;
  }

  // Reports the outcome; a failure to report never fails the job.
  async function report(name: string, outcome: JobOutcome, run: { actor: string; startedAt: string; result: unknown }) {
    try {
      await options.onFinished?.(name, outcome, run);
    } catch (err) {
      logger.error({ event: 'job_report_failed', job: name, err }, `Cannot record the outcome of job ${name}`);
    }
  }

  // Runs a job under its "running" lock. Returns { ran: false } when it is already running somewhere.
  async function execute(job: JobDefinition, trigger: Trigger, actor: Actor, input?: unknown) {
    const key = `hipe:job:${job.name}:running`;
    const token = await lock.acquire(key, job.maxDurationMs ?? DEFAULT_MAX_DURATION_MS);
    if (token === null) {
      jobRuns.inc({ job: job.name, trigger, outcome: 'skipped' });
      logger.info({ event: 'job_skipped', job: job.name, trigger }, `Job ${job.name} already running: skipped`);
      return { ran: false as const };
    }

    const started = Date.now();
    const endTimer = jobDuration.startTimer({ job: job.name });
    logger.info({ event: 'job_started', job: job.name, trigger, actor: actor.name }, `Job ${job.name} started`);
    const run = job.run(actor, input);
    inProgress.set(job.name, run);
    try {
      const result = await run;
      jobRuns.inc({ job: job.name, trigger, outcome: 'ok' });
      jobLastSuccess.set({ job: job.name }, Date.now() / 1000);
      await report(
        job.name,
        { at: new Date().toISOString(), ok: true, durationMs: Date.now() - started, trigger },
        { actor: actor.name, startedAt: new Date(started).toISOString(), result }
      );
      logger.info(
        { event: 'job_done', job: job.name, trigger, durationMs: Date.now() - started },
        `Job ${job.name} done`
      );
      return { ran: true as const, result };
    } catch (err) {
      jobRuns.inc({ job: job.name, trigger, outcome: 'failed' });
      await report(
        job.name,
        {
          at: new Date().toISOString(),
          ok: false,
          durationMs: Date.now() - started,
          trigger,
          error: (err as Error)?.message ?? String(err),
        },
        { actor: actor.name, startedAt: new Date(started).toISOString(), result: null }
      );
      logger.error(
        { event: 'job_failed', job: job.name, trigger, durationMs: Date.now() - started, err },
        `Job ${job.name} failed`
      );
      throw err;
    } finally {
      endTimer();
      inProgress.delete(job.name);
      await lock.release(key, token);
    }
  }

  function schedule(job: JobDefinition) {
    if (!job.schedule) {
      logger.info({ event: 'job_disabled', job: job.name }, `Job ${job.name} not scheduled`);
      return;
    }
    cronTasks.set(
      job.name,
      cron.schedule(job.schedule, () => void track(scheduledRun(job.name, new Date())))
    );
    logger.info(
      { event: 'job_scheduled', job: job.name, schedule: job.schedule },
      `Job ${job.name} scheduled ("${job.schedule}")`
    );
  }

  async function scheduledRun(name: string, tick: Date): Promise<void> {
    if (stopped) return;
    const job = definition(name);
    // Every replica fires on the same tick: only the one that claims it runs the job. The claim is never released
    // (it expires), so a fast run cannot be repeated by a replica whose clock is slightly late.
    const minute = tick.toISOString().slice(0, 16);
    if ((await lock.acquire(`hipe:job:${name}:tick:${minute}`, TICK_CLAIM_TTL_MS)) === null) return;
    try {
      await execute(job, 'schedule', jobActor(`${name}-job`));
    } catch {
      // Already logged and counted: a scheduled failure must not crash the process.
    }
  }

  return {
    register(job) {
      if (definitions.has(job.name)) throw new Error(`Job registered twice: ${job.name}`);
      if (job.schedule && !cron.validate(job.schedule)) {
        throw new Error(`Invalid cron expression for job ${job.name}: "${job.schedule}"`);
      }
      definitions.set(job.name, job);
    },

    start() {
      started = true;
      for (const job of definitions.values()) schedule(job);
    },

    reschedule(name, expression) {
      const job = definition(name);
      if (expression && !cron.validate(expression)) {
        throw new Error(`Invalid cron expression for job ${name}: "${expression}"`);
      }
      if (job.schedule === expression) return;
      job.schedule = expression;
      if (!started || stopped) return;
      void cronTasks.get(name)?.stop();
      cronTasks.delete(name);
      schedule(job);
    },

    async runNow(name, actor, input) {
      if (stopped) throw new AppError(503, 'server.shutting_down', 'The server is shutting down');
      const outcome = await track(execute(definition(name), 'manual', actor, input));
      if (!outcome.ran) throw new AppError(409, 'job.already_running', `The ${name} job is already running`);
      return outcome.result as never;
    },

    runScheduled: (name, tick) => track(scheduledRun(name, tick)),

    async stop(timeoutMs = 30_000) {
      stopped = true;
      for (const task of cronTasks.values()) await task.stop();
      cronTasks.clear();
      const running = [...active].map((p) => p.catch(() => undefined));
      if (running.length === 0) return;
      logger.info({ event: 'jobs_draining', count: running.length }, 'Waiting for the jobs in progress');
      await Promise.race([Promise.all(running), new Promise((resolve) => setTimeout(resolve, timeoutMs).unref())]);
    },

    jobs() {
      return [...definitions.values()].map((j) => ({
        name: j.name,
        schedule: j.schedule,
        running: inProgress.has(j.name),
        nextRunAt: cronTasks.get(j.name)?.getNextRun()?.toISOString() ?? null,
      }));
    },
  };
}
