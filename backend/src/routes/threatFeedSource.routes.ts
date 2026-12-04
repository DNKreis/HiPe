import {
  appliedThreatFeedCatalogSchema,
  applyThreatFeedCatalogBodySchema,
  createThreatFeedSourceBodySchema,
  setThreatFeedSourcesActiveBodySchema,
  threatFeedCatalogSchema,
  threatFeedSourceSchema,
  updateThreatFeedSourceBodySchema,
} from '@hipe/shared/schemas/admin.schemas.ts';
import { booleanQuerySchema, dataEnvelope, idParamsSchema } from '@hipe/shared/schemas/common.ts';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { applyThreatFeedCatalog, getThreatFeedCatalog } from '../services/threatFeedCatalog.service.ts';
import {
  createThreatFeedSource,
  deleteThreatFeedSource,
  listThreatFeedSources,
  setThreatFeedSourcesActive,
  updateThreatFeedSource,
} from '../services/threatFeedSource.service.ts';

const api = new ApiRouter('/threat-feeds', { access: 'admin', tags: ['Threat feeds'] });

api.add({
  method: 'post',
  path: '/',
  summary: 'Add a threat feed source',
  description: 'Only active sources are synchronised (scheduled or manual).',
  body: createThreatFeedSourceBodySchema,
  responses: {
    201: { description: 'Created source', schema: dataEnvelope(threatFeedSourceSchema) },
    409: { description: 'A source with this name exists (threat_feed.duplicate_name)' },
  },
  handler: async ({ body }, req, res) => {
    res.status(201).json({ success: true, data: await createThreatFeedSource(body, requestActor(req)) });
  },
});

api.add({
  method: 'get',
  path: '/',
  summary: 'List threat feed sources',
  responses: { 200: { description: 'Sources', schema: dataEnvelope(z.array(threatFeedSourceSchema)) } },
  handler: async (_input, _req, res) => {
    res.json({ success: true, data: await listThreatFeedSources() });
  },
});

api.add({
  method: 'get',
  path: '/catalog',
  summary: 'Sources offered by the threat feed catalog',
  description:
    'The catalog is HIPE_THREAT_FEEDS_FILE when set, else the file at the catalog URL setting (cached one hour), else ' +
    'the one bundled with HiPe. Each entry tells whether a source of the same name exists, and with the same settings.',
  query: z.object({
    refresh: booleanQuerySchema.optional().meta({ description: 'Download the catalog URL again, ignoring the cache' }),
  }),
  responses: { 200: { description: 'Catalog', schema: dataEnvelope(threatFeedCatalogSchema) } },
  handler: async ({ query }, _req, res) => {
    res.json({ success: true, data: await getThreatFeedCatalog({ refresh: query.refresh ?? false }) });
  },
});

api.add({
  method: 'post',
  path: '/catalog/apply',
  summary: 'Add catalog sources, or bring existing ones in line with the catalog',
  description:
    'A missing source is added (active); an existing one gets the URL, format, category and list of the catalog, ' +
    'its activation is kept. Nothing changes without this call: a newer catalog only flags the differences.',
  body: applyThreatFeedCatalogBodySchema,
  responses: {
    200: { description: 'Outcome', schema: dataEnvelope(appliedThreatFeedCatalogSchema) },
    400: {
      description:
        'A name is not in the catalog (threat_feed.not_in_catalog), or its source needs a newer HiPe ' +
        '(threat_feed.unsupported)',
    },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await applyThreatFeedCatalog(body.names, requestActor(req)) });
  },
});

api.add({
  method: 'patch',
  path: '/bulk',
  summary: 'Enable or disable several sources',
  description: 'Affects the next synchronisations only: entries already imported are left as they are.',
  body: setThreatFeedSourcesActiveBodySchema,
  responses: {
    200: {
      description: 'Outcome',
      schema: dataEnvelope(z.object({ matched: z.number().int(), modified: z.number().int() })),
    },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await setThreatFeedSourcesActive(body.ids, body.active, requestActor(req)) });
  },
});

api.add({
  method: 'put',
  path: '/:id',
  summary: 'Update a source (URL, category, activation…)',
  params: idParamsSchema,
  body: updateThreatFeedSourceBodySchema,
  responses: {
    200: { description: 'Updated source', schema: dataEnvelope(threatFeedSourceSchema) },
    404: { description: 'Not found (threat_feed.not_found)' },
  },
  handler: async ({ params, body }, req, res) => {
    res.json({ success: true, data: await updateThreatFeedSource(params.id, body, requestActor(req)) });
  },
});

api.add({
  method: 'delete',
  path: '/:id',
  summary: 'Delete a source (entries already imported are kept)',
  params: idParamsSchema,
  responses: {
    204: { description: 'Deleted' },
    404: { description: 'Not found (threat_feed.not_found)' },
  },
  handler: async ({ params }, req, res) => {
    await deleteThreatFeedSource(params.id, requestActor(req));
    res.status(204).send();
  },
});

export default api;
