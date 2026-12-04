import { describe, expect, test } from 'vitest';
import { ROOT_ACTOR } from '../auth/actor.ts';
import { createMemoryLock } from './lock.ts';
import { createScheduler } from './scheduler.ts';

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

describe('scheduler', () => {
  test('runs a job on demand and returns its result', async () => {
    const scheduler = createScheduler(createMemoryLock());
    scheduler.register({ name: 'demo', schedule: '', run: async () => 42 });
    expect(await scheduler.runNow('demo', ROOT_ACTOR)).toBe(42);
  });

  test('a manual run never overlaps a run in progress (409 job.already_running)', async () => {
    const scheduler = createScheduler(createMemoryLock());
    const gate = deferred();
    scheduler.register({ name: 'slow', schedule: '', run: () => gate.promise });

    const first = scheduler.runNow('slow', ROOT_ACTOR);
    await expect(scheduler.runNow('slow', ROOT_ACTOR)).rejects.toMatchObject({
      code: 'job.already_running',
      status: 409,
    });
    gate.resolve();
    await first;
    await expect(scheduler.runNow('slow', ROOT_ACTOR)).resolves.toBeUndefined();
  });

  test('two replicas firing on the same tick run the job once', async () => {
    const lock = createMemoryLock();
    let runs = 0;
    const replicas = [createScheduler(lock), createScheduler(lock)];
    for (const s of replicas) s.register({ name: 'tick', schedule: '0 3 * * *', run: async () => void runs++ });

    const tick = new Date('2026-10-13T03:00:00.000Z');
    await Promise.all(replicas.map((s) => s.runScheduled('tick', tick)));
    expect(runs).toBe(1);

    // The next tick runs again.
    await replicas[1].runScheduled('tick', new Date('2026-10-14T03:00:00.000Z'));
    expect(runs).toBe(2);
  });

  test('a scheduled run is skipped while a manual run is in progress', async () => {
    const scheduler = createScheduler(createMemoryLock());
    const gate = deferred();
    let runs = 0;
    scheduler.register({
      name: 'job',
      schedule: '* * * * *',
      run: async () => {
        runs++;
        await gate.promise;
      },
    });
    const manual = scheduler.runNow('job', ROOT_ACTOR);
    await scheduler.runScheduled('job', new Date());
    gate.resolve();
    await manual;
    expect(runs).toBe(1);
  });

  test('a failing scheduled run is contained; a failing manual run reports its error', async () => {
    const scheduler = createScheduler(createMemoryLock());
    scheduler.register({
      name: 'broken',
      schedule: '* * * * *',
      run: async () => {
        throw new Error('boom');
      },
    });
    await expect(scheduler.runScheduled('broken', new Date())).resolves.toBeUndefined();
    await expect(scheduler.runNow('broken', ROOT_ACTOR)).rejects.toThrow('boom');
    // The running lock was released despite the failure.
    await expect(scheduler.runNow('broken', ROOT_ACTOR)).rejects.toThrow('boom');
  });

  test('rejects invalid cron expressions and duplicate names', () => {
    const scheduler = createScheduler(createMemoryLock());
    expect(() => scheduler.register({ name: 'bad', schedule: 'every day', run: async () => {} })).toThrow(/cron/);
    scheduler.register({ name: 'once', schedule: '', run: async () => {} });
    expect(() => scheduler.register({ name: 'once', schedule: '', run: async () => {} })).toThrow(/twice/);
  });

  test('stop() waits for the runs in progress, then refuses new runs', async () => {
    const scheduler = createScheduler(createMemoryLock());
    const gate = deferred();
    let finished = false;
    scheduler.register({
      name: 'long',
      schedule: '',
      run: async () => {
        await gate.promise;
        finished = true;
      },
    });
    const run = scheduler.runNow('long', ROOT_ACTOR);
    const stopping = scheduler.stop(5_000);
    expect(finished).toBe(false);
    gate.resolve();
    await stopping;
    expect(finished).toBe(true);
    await run;
    await expect(scheduler.runNow('long', ROOT_ACTOR)).rejects.toMatchObject({ code: 'server.shutting_down' });
  });

  test('reports the outcome of each run, and a failing report does not fail the job', async () => {
    const outcomes: Array<[string, { ok: boolean; trigger: string; error?: string }]> = [];
    const scheduler = createScheduler(createMemoryLock(), {
      onFinished: async (job, outcome) => {
        outcomes.push([job, outcome]);
        if (job === 'ok') throw new Error('report store down');
      },
    });
    scheduler.register({ name: 'ok', schedule: '', run: async () => 1 });
    scheduler.register({
      name: 'broken',
      schedule: '',
      run: async () => {
        throw new Error('boom');
      },
    });

    expect(await scheduler.runNow('ok', ROOT_ACTOR)).toBe(1);
    await expect(scheduler.runNow('broken', ROOT_ACTOR)).rejects.toThrow('boom');
    expect(outcomes).toEqual([
      ['ok', expect.objectContaining({ ok: true, trigger: 'manual' })],
      ['broken', expect.objectContaining({ ok: false, trigger: 'manual', error: 'boom' })],
    ]);
  });

  test('lists the next run of scheduled jobs once started', async () => {
    const scheduler = createScheduler(createMemoryLock());
    scheduler.register({ name: 'daily', schedule: '0 3 * * *', run: async () => undefined });
    scheduler.register({ name: 'manual', schedule: '', run: async () => undefined });
    scheduler.start();
    try {
      const jobs = Object.fromEntries(scheduler.jobs().map((j) => [j.name, j.nextRunAt]));
      expect(new Date(jobs.daily as string).getTime()).toBeGreaterThan(Date.now());
      expect(jobs.manual).toBeNull();
    } finally {
      await scheduler.stop();
    }
  });
});
