import { metricsConfigBodySchema } from '@hipe/shared/schemas/admin.schemas.ts';
import { dataEnvelope } from '@hipe/shared/schemas/common.ts';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { getMetricsStatus, setMetricsConfig } from '../services/metrics/metricsIntegration.service.ts';

// Administration of the Prometheus export.
const api = new ApiRouter('/metrics', { access: 'admin', tags: ['Metrics'] });

const metricsStatusSchema = z
  .object({
    locked: z.boolean().meta({ description: 'Disabled by the operator (HIPE_METRICS_PORT=0)' }),
    config: z.object({ enabled: z.boolean(), port: z.number().int() }),
    scrapeCredentials: z.number().int().meta({ description: 'Usable API credentials with the metrics:scrape scope' }),
    runtime: z.object({
      listening: z.boolean(),
      port: z.number().int().nullable(),
      startedAt: z.string().nullable(),
      lastScrapeAt: z.string().nullable(),
      scrapeCount: z.number().int(),
      error: z.string().nullable(),
    }),
  })
  .meta({ id: 'MetricsStatus' });

api.add({
  method: 'get',
  path: '/status',
  summary: 'State of the Prometheus export (setting, listener)',
  description: 'Prometheus authenticates with an API credential holding the metrics:scrape scope (bearer token).',
  responses: { 200: { description: 'State', schema: dataEnvelope(metricsStatusSchema) } },
  handler: async (_input, _req, res) => {
    res.json({ success: true, data: await getMetricsStatus() });
  },
});

api.add({
  method: 'put',
  path: '/config',
  summary: 'Enable or disable the export, or change its port',
  description:
    'Applied without restart. Enabling requires that the operator has not locked the export with ' +
    'HIPE_METRICS_PORT=0. The port must differ from the application port.',
  body: metricsConfigBodySchema,
  responses: {
    200: { description: 'State after the change', schema: dataEnvelope(metricsStatusSchema) },
    400: { description: 'Invalid port (metrics.invalid_port)' },
    409: { description: 'Locked by the operator (metrics.locked_by_operator)' },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await setMetricsConfig(body, requestActor(req)) });
  },
});

export default api;
