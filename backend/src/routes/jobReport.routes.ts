import { dataEnvelope, idParamsSchema, pageEnvelope, paginationQuerySchema } from '@hipe/shared/schemas/common.ts';
import { z } from 'zod';
import { AppError } from '../errors.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { getJobReport, listJobReports } from '../services/jobReport.service.ts';

// Reports of the scheduled job runs (journal page).
const api = new ApiRouter('/job-reports', { access: 'admin', tags: ['Journal'] });

const reportSchema = z
  .object({
    _id: z.string(),
    job: z.string(),
    trigger: z.enum(['schedule', 'manual']),
    actor: z.string(),
    startedAt: z.string(),
    finishedAt: z.string(),
    durationMs: z.number(),
    ok: z.boolean(),
    error: z.string().nullable(),
    summary: z.record(z.string(), z.unknown()),
    lineCount: z.number().int(),
    lines: z.array(z.string()).optional().meta({ description: 'Detailed lines (single report only)' }),
  })
  .meta({ id: 'JobReport' });

api.add({
  method: 'get',
  path: '/',
  summary: 'Job run reports, newest first (without their lines)',
  query: paginationQuerySchema({ defaultLimit: 25, maxLimit: 100 }).extend({ job: z.string().max(64).optional() }),
  responses: { 200: { description: 'Page of reports', schema: pageEnvelope(reportSchema) } },
  handler: async ({ query }, _req, res) => {
    res.json({ success: true, ...(await listJobReports({ job: query.job }, query.page, query.limit)) });
  },
});

api.add({
  method: 'get',
  path: '/:id',
  summary: 'One job run report, with its detailed lines',
  params: idParamsSchema,
  responses: {
    200: { description: 'Report', schema: dataEnvelope(reportSchema) },
    404: { description: 'Not found (job_report.not_found)' },
  },
  handler: async ({ params }, _req, res) => {
    const report = await getJobReport(params.id);
    if (!report) throw new AppError(404, 'job_report.not_found', `Job report not found: ${params.id}`);
    res.json({ success: true, data: report });
  },
});

export default api;
