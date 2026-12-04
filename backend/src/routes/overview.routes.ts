import { dataEnvelope } from '@hipe/shared/schemas/common.ts';
import { overviewSchema } from '@hipe/shared/schemas/overview.schemas.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { getOverview } from '../services/overview.service.ts';

const api = new ApiRouter('/overview', { access: 'ips:read', tags: ['Overview'] });

api.add({
  method: 'get',
  path: '/',
  summary: 'Counts per list, forward-auth decisions over 24 hours, and operations for administrators',
  description:
    'The `operations` part (jobs, connectors, items needing attention) is null without the admin permission.',
  responses: { 200: { description: 'Overview', schema: dataEnvelope(overviewSchema) } },
  handler: async (_input, req, res) => {
    const isAdmin = req.principal?.permissions.has('admin') ?? false;
    res.json({ success: true, data: await getOverview(isAdmin) });
  },
});

export default api;
