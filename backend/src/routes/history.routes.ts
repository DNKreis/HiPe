import { pageEnvelope } from '@hipe/shared/schemas/common.ts';
import { historyEntrySchema, historyParamsSchema, historyQuerySchema } from '@hipe/shared/schemas/ip.schemas.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { listHistoryForEntry } from '../services/history.service.ts';

const api = new ApiRouter('/history', { access: 'ips:read', tags: ['History'] });

api.add({
  method: 'get',
  path: '/:ipEntryId',
  summary: 'History of an IP entry (newest first)',
  description: 'Creation, updates (with the fields that changed) and deletion.',
  params: historyParamsSchema,
  query: historyQuerySchema,
  responses: { 200: { description: 'Page of history lines', schema: pageEnvelope(historyEntrySchema) } },
  handler: async ({ params, query }, _req, res) => {
    res.json({ success: true, ...(await listHistoryForEntry(params.ipEntryId, query.page, query.limit)) });
  },
});

export default api;
