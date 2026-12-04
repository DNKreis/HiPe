import type { GeoipFileName } from '@hipe/shared/schemas/geoip.schemas.ts';
import { logger } from '../config/logger.ts';
import { createRedisLock } from '../scheduler/lock.ts';
import { createScheduler } from '../scheduler/scheduler.ts';
import { type GeoipRunResult, runGeoipSync } from '../services/geoip/geoip.service.ts';
import { recordJobOutcome } from '../services/jobOutcome.service.ts';
import { type JobReportContent, saveJobReport } from '../services/jobReport.service.ts';
import { purgeExpiredRecords, type RetentionResult } from '../services/retention.service.ts';
import { getSetting, onSettingsChanged } from '../services/settings.service.ts';
import { runSupernetJob, type SupernetRunResult } from '../services/supernet.service.ts';
import { runThreatFeedSync, type ThreatFeedRunResult } from '../services/threatFeedSync.service.ts';

// The scheduled jobs of HiPe. Registered when this module loads, started by start.ts; the maintenance routes run them
// on demand through the same scheduler (same locks: a manual run never overlaps a scheduled one). Each run leaves a
// report (journal page) and its outcome (overview).

export const SUPERNET_JOB = 'supernet';
export const THREAT_FEEDS_JOB = 'threat-feeds';
export const RETENTION_JOB = 'retention';
export const GEOIP_JOB = 'geoip';

// What each job's report keeps of its result.
const REPORTS: Record<string, (result: unknown) => JobReportContent> = {
  [SUPERNET_JOB]: (result) => {
    const { log, summaries, ...summary } = result as SupernetRunResult;
    return { summary: { ...summary, merges: summaries }, lines: log };
  },
  [THREAT_FEEDS_JOB]: (result) => {
    const run = result as ThreatFeedRunResult;
    return {
      summary: { totalCreated: run.totalCreated, sources: run.sources },
      lines: run.sources.map((s) =>
        s.error
          ? `${s.name}: FAILED ${s.error}`
          : `${s.name}: ${s.fetched} fetched, ${s.created} created, ${s.refreshed} refreshed`
      ),
    };
  },
  [RETENTION_JOB]: (result) => ({ summary: { ...(result as RetentionResult) } }),
  [GEOIP_JOB]: (result) => {
    const run = result as GeoipRunResult;
    return {
      summary: { ...run },
      lines: run.unchanged
        ? ['Source files unchanged since the last synchronisation']
        : run.sources.map((s) => `${s.name}: ${s.records} ranges, ${s.bytes} bytes, checksum ${s.checksum}`),
    };
  },
};

export const scheduler = createScheduler(createRedisLock(), {
  onFinished: async (job, outcome, run) => {
    await recordJobOutcome(job, outcome);
    const content = outcome.ok ? (REPORTS[job]?.(run.result) ?? { summary: {} }) : { summary: {} };
    await saveJobReport(job, outcome, run, content);
  },
});

// Merges adjacent blocks of a list into their parent CIDR. Default: daily at 03:00.
scheduler.register({
  name: SUPERNET_JOB,
  schedule: getSetting('jobs.supernetSchedule'),
  run: async () => {
    const result = await runSupernetJob();
    logger.info(
      {
        event: 'supernet_run',
        merges: result.mergesApplied,
        entriesRemoved: result.entriesRemoved,
        skipped: result.skipped,
        errors: result.errors.length,
      },
      `Supernet: ${result.mergesApplied} merges`
    );
    return result;
  },
});

// Downloads the active threat feed sources. Default: every 6 hours.
scheduler.register({
  name: THREAT_FEEDS_JOB,
  schedule: getSetting('jobs.threatFeedsSchedule'),
  run: async () => {
    const result = await runThreatFeedSync();
    logger.info(
      {
        event: 'threat_feed_sync_run',
        sources: result.sources.length,
        totalCreated: result.totalCreated,
        failed: result.sources.filter((s) => s.error).length,
      },
      `Threat feeds: ${result.totalCreated} entries created from ${result.sources.length} sources`
    );
    return result;
  },
});

// Deletes histories, audit events and reports older than their retention period. Default: daily at 04:00.
scheduler.register({
  name: RETENTION_JOB,
  schedule: getSetting('jobs.retentionSchedule'),
  run: async () => {
    const result = await purgeExpiredRecords();
    logger.info({ event: 'retention_run', ...result }, 'Retention: old records deleted');
    return result;
  },
});

// Rebuilds the GeoIP lists from their sources. Not scheduled by default (opt-in, about 50 MB per run). A manual run
// can refresh one file only (input { refresh }): under the same lock, so it never overlaps a full run.
scheduler.register({
  name: GEOIP_JOB,
  schedule: getSetting('jobs.geoipSchedule'),
  run: async (_actor, input) => {
    const result = await runGeoipSync((input ?? {}) as { refresh?: GeoipFileName });
    logger.info(
      { event: 'geoip_run', unchanged: result.unchanged, countries: result.countries },
      result.unchanged ? 'GeoIP: registry files unchanged' : `GeoIP: ${result.countries} countries`
    );
    return result;
  },
});

// The schedules are settings: they follow a change made in the UI, on every replica.
export function followScheduleSettings(): () => void {
  return onSettingsChanged(() => {
    scheduler.reschedule(SUPERNET_JOB, getSetting('jobs.supernetSchedule'));
    scheduler.reschedule(THREAT_FEEDS_JOB, getSetting('jobs.threatFeedsSchedule'));
    scheduler.reschedule(RETENTION_JOB, getSetting('jobs.retentionSchedule'));
    scheduler.reschedule(GEOIP_JOB, getSetting('jobs.geoipSchedule'));
  });
}
