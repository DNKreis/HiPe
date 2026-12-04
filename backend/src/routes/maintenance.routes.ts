import { threatFeedSyncSummarySchema } from '@hipe/shared/schemas/admin.schemas.ts';
import { dataEnvelope, idParamsSchema } from '@hipe/shared/schemas/common.ts';
import { geoipRunSchema } from '@hipe/shared/schemas/geoip.schemas.ts';
import { ipListSchema } from '@hipe/shared/schemas/ip.schemas.ts';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { GEOIP_JOB, RETENTION_JOB, SUPERNET_JOB, scheduler, THREAT_FEEDS_JOB } from '../jobs/index.ts';
import { recordAudit } from '../services/audit.service.ts';
import type { GeoipRunResult } from '../services/geoip/geoip.service.ts';
import type { RetentionResult } from '../services/retention.service.ts';
import type { SupernetRunResult } from '../services/supernet.service.ts';
import { runThreatFeedSyncOne } from '../services/threatFeedSync.service.ts';

const api = new ApiRouter('/maintenance', { access: 'admin', tags: ['Maintenance'] });

const mergeSchema = z.object({
  list: ipListSchema,
  version: z.union([z.literal(4), z.literal(6)]),
  resultCidr: z.string(),
  mergedCidrs: z.array(z.string()),
});

const supernetRunSchema = z
  .object({
    mergesApplied: z.number().int(),
    entriesRemoved: z.number().int(),
    summaries: z.array(mergeSchema),
    skipped: z.number().int(),
    errors: z.array(mergeSchema.extend({ error: z.string() })),
  })
  .meta({ id: 'SupernetRunResult' });

const sourceRunSchema = threatFeedSyncSummarySchema.extend({ name: z.string() }).meta({ id: 'ThreatFeedSourceRun' });

api.add({
  method: 'post',
  path: '/supernet',
  summary: 'Run the CIDR merge job (supernetting) now',
  description:
    'Merges active entries that exactly form a parent CIDR block (same list and IP version, aligned adjacent ' +
    'blocks), never widening the covered space. RFC 1918 ranges are never touched. Normally scheduled.',
  responses: {
    200: { description: 'Merges applied', schema: dataEnvelope(supernetRunSchema) },
    409: { description: 'The job is already running (job.already_running)' },
  },
  handler: async (_input, req, res) => {
    await recordAudit(
      { action: 'maintenance.supernet.run', targetType: 'job', targetName: 'supernet' },
      requestActor(req)
    );
    // The detailed lines stay in the job report.
    const { log: _inReport, ...result } = await scheduler.runNow<SupernetRunResult>(SUPERNET_JOB, requestActor(req));
    res.json({ success: true, data: result });
  },
});

api.add({
  method: 'post',
  path: '/threat-feeds/sync',
  summary: 'Synchronise every active threat feed source now',
  description:
    'Imports new addresses (list and category set by the source, sliding expiry) and refreshes the expiry of ' +
    'entries still listed. Manual and supernet entries are never touched. Normally scheduled.',
  responses: {
    200: {
      description: 'Outcome per source',
      schema: dataEnvelope(z.object({ sources: z.array(sourceRunSchema), totalCreated: z.number().int() })),
    },
    409: { description: 'The job is already running (job.already_running)' },
  },
  handler: async (_input, req, res) => {
    await recordAudit(
      { action: 'maintenance.threat_feeds.sync', targetType: 'job', targetName: 'threat-feeds' },
      requestActor(req)
    );
    res.json({ success: true, data: await scheduler.runNow(THREAT_FEEDS_JOB, requestActor(req)) });
  },
});

api.add({
  method: 'post',
  path: '/retention',
  summary: 'Delete the records older than their retention period now',
  description:
    'History, audit events, job reports and refused addresses, per the retention settings. Normally scheduled (daily).',
  responses: {
    200: {
      description: 'Records deleted',
      schema: dataEnvelope(
        z.object({
          humanHistory: z.number().int(),
          automatedHistory: z.number().int(),
          audit: z.number().int(),
          jobReports: z.number().int(),
          forwardAuthDenials: z.number().int(),
        })
      ),
    },
    409: { description: 'The job is already running (job.already_running)' },
  },
  handler: async (_input, req, res) => {
    await recordAudit(
      { action: 'maintenance.retention.run', targetType: 'job', targetName: 'retention' },
      requestActor(req)
    );
    res.json({ success: true, data: await scheduler.runNow<RetentionResult>(RETENTION_JOB, requestActor(req)) });
  },
});

api.add({
  method: 'post',
  path: '/threat-feeds/sync/:id',
  summary: 'Synchronise one threat feed source now (active or not)',
  params: idParamsSchema,
  responses: {
    200: { description: 'Outcome', schema: dataEnvelope(sourceRunSchema) },
    404: { description: 'Not found (threat_feed.not_found)' },
  },
  handler: async ({ params }, req, res) => {
    await recordAudit(
      { action: 'maintenance.threat_feeds.sync', targetType: 'threat_feed', targetId: params.id },
      requestActor(req)
    );
    res.json({ success: true, data: await runThreatFeedSyncOne(params.id) });
  },
});

api.add({
  method: 'post',
  path: '/geoip/sync',
  summary: 'Rebuild the GeoIP lists from the RIR delegation files now',
  description:
    'Downloads the five registry files (about 50 MB), unless their published MD5 is unchanged. A failure keeps the ' +
    'lists in force. Not scheduled by default: see the jobs.geoipSchedule setting.',
  responses: {
    200: { description: 'Outcome', schema: dataEnvelope(geoipRunSchema) },
    409: { description: 'The job is already running (job.already_running)' },
  },
  handler: async (_input, req, res) => {
    await recordAudit({ action: 'maintenance.geoip.sync', targetType: 'job', targetName: 'geoip' }, requestActor(req));
    res.json({ success: true, data: await scheduler.runNow<GeoipRunResult>(GEOIP_JOB, requestActor(req)) });
  },
});

export default api;
