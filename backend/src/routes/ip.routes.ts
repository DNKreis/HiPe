import { dataEnvelope, idParamsSchema, pageEnvelope } from '@hipe/shared/schemas/common.ts';
import {
  bulkDeleteBodySchema,
  bulkDeleteResultSchema,
  bulkUpdateBodySchema,
  bulkUpdateResultSchema,
  createIpEntryBodySchema,
  ipEntrySchema,
  ipListQuerySchema,
  ipLookupResultSchema,
  lookupParamsSchema,
  updateIpEntryBodySchema,
} from '@hipe/shared/schemas/ip.schemas.ts';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { geoOfText } from '../services/geoip/geoipIndex.ts';
import {
  createIpEntry,
  deleteIpEntry,
  getIpEntryById,
  listIpEntries,
  lookupIp,
  updateIpEntry,
  withGeo,
} from '../services/ip.service.ts';
import { bulkDeleteIpEntries, bulkUpdateIpEntries } from '../services/ipBulk.service.ts';

const api = new ApiRouter('/ips', { access: { read: 'ips:read', write: 'ips:write' }, tags: ['IP entries'] });

api.add({
  method: 'post',
  path: '/',
  summary: 'Create an IP entry',
  description: 'A single address is stored as a /32 (IPv4) or /128 (IPv6); a CIDR is normalised to its network.',
  body: createIpEntryBodySchema,
  responses: {
    201: { description: 'Created entry', schema: dataEnvelope(ipEntrySchema) },
    400: { description: 'Invalid value (ip.invalid_value) or request' },
    409: { description: 'The CIDR already exists (ip.duplicate)' },
  },
  handler: async ({ body }, req, res) => {
    const entry = await createIpEntry(body, requestActor(req));
    res.status(201).json({ success: true, data: entry });
  },
});

api.add({
  method: 'get',
  path: '/',
  summary: 'List IP entries (paginated, filtered)',
  query: ipListQuerySchema,
  responses: { 200: { description: 'Page of entries', schema: pageEnvelope(ipEntrySchema) } },
  handler: async ({ query }, _req, res) => {
    res.json({ success: true, ...(await listIpEntries(query)) });
  },
});

api.add({
  method: 'get',
  path: '/lookup/:ip',
  access: 'lookup',
  summary: 'Find the active entry covering an IP (longest prefix match, cached)',
  params: lookupParamsSchema,
  responses: {
    200: { description: 'Lookup result', schema: dataEnvelope(ipLookupResultSchema) },
    400: { description: 'Invalid IP address (ip.invalid_value)' },
  },
  handler: async ({ params }, _req, res) => {
    // The country of the looked-up value itself (the lookup result is cached: it is added here).
    res.json({ success: true, data: { ...(await lookupIp(params.ip)), geo: geoOfText(params.ip) } });
  },
});

api.add({
  method: 'patch',
  path: '/bulk',
  summary: 'Update many entries at once (list and/or categories)',
  description:
    'Targets either `ids` or every entry matching `filters`. At most 5000 entries per call; one history line per ' +
    'entry actually changed. A threat-feed entry changed this way becomes "manual" and loses its expiry.',
  body: bulkUpdateBodySchema,
  responses: {
    200: { description: 'Outcome', schema: dataEnvelope(bulkUpdateResultSchema) },
    400: { description: 'Invalid request or selection too large (ip.bulk_selection_too_large)' },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await bulkUpdateIpEntries(body, requestActor(req)) });
  },
});

api.add({
  method: 'post',
  path: '/bulk-delete',
  summary: 'Delete many entries at once',
  description: 'Targets either `ids` or every entry matching `filters`. At most 5000 entries per call.',
  body: bulkDeleteBodySchema,
  responses: {
    200: { description: 'Number of entries deleted', schema: dataEnvelope(bulkDeleteResultSchema) },
    400: { description: 'Invalid request or selection too large (ip.bulk_selection_too_large)' },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await bulkDeleteIpEntries(body, requestActor(req)) });
  },
});

api.add({
  method: 'get',
  path: '/:id',
  summary: 'Get an IP entry',
  params: idParamsSchema,
  responses: {
    200: { description: 'Entry', schema: dataEnvelope(ipEntrySchema) },
    404: { description: 'Not found (ip.not_found)' },
  },
  handler: async ({ params }, _req, res) => {
    res.json({ success: true, data: withGeo(await getIpEntryById(params.id)) });
  },
});

api.add({
  method: 'put',
  path: '/:id',
  summary: 'Update an IP entry',
  description: 'Only list, active, categories, notes and expiresAt can change. A history line is written on change.',
  params: idParamsSchema,
  body: updateIpEntryBodySchema,
  responses: {
    200: { description: 'Updated entry', schema: dataEnvelope(ipEntrySchema) },
    404: { description: 'Not found (ip.not_found)' },
  },
  handler: async ({ params, body }, req, res) => {
    res.json({ success: true, data: await updateIpEntry(params.id, body, requestActor(req)) });
  },
});

api.add({
  method: 'delete',
  path: '/:id',
  summary: 'Delete an IP entry',
  params: idParamsSchema,
  responses: {
    204: { description: 'Deleted' },
    404: { description: 'Not found (ip.not_found)' },
  },
  handler: async ({ params }, req, res) => {
    await deleteIpEntry(params.id, requestActor(req));
    res.status(204).send();
  },
});

export default api;
