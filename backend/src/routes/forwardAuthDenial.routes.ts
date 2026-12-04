import { dataEnvelope, idParamsSchema, pageEnvelope } from '@hipe/shared/schemas/common.ts';
import { denialDetailSchema, denialQuerySchema, denialSchema } from '@hipe/shared/schemas/forwardAuthDenial.schemas.ts';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import {
  clearForwardAuthDenials,
  deleteForwardAuthDenial,
  getForwardAuthDenial,
  listForwardAuthDenials,
} from '../services/forwardAuthDenial.service.ts';

// Journal of the addresses refused by forward-auth (Refused access page).
const api = new ApiRouter('/forward-auth-denials', { access: 'admin', tags: ['Integrations'] });

api.add({
  method: 'get',
  path: '/',
  summary: 'Addresses refused by forward-auth, one line per address',
  description:
    'Refusals are recorded a few seconds after the request (written in batches). Disabled by the ' +
    '`observability.forwardAuthDenialLog` setting; kept `retention.forwardAuthDenialsDays` after the last refusal.',
  query: denialQuerySchema,
  responses: { 200: { description: 'Page of refused addresses', schema: pageEnvelope(denialSchema) } },
  handler: async ({ query }, _req, res) => {
    res.json({ success: true, ...(await listForwardAuthDenials(query)) });
  },
});

api.add({
  method: 'get',
  path: '/:id',
  summary: 'One refused address, with its last refused requests (host, path, method, user agent)',
  params: idParamsSchema,
  responses: {
    200: { description: 'Refused address', schema: dataEnvelope(denialDetailSchema) },
    404: { description: 'Not found (forward_auth_denial.not_found)' },
  },
  handler: async ({ params }, _req, res) => {
    res.json({ success: true, data: await getForwardAuthDenial(params.id) });
  },
});

api.add({
  method: 'delete',
  path: '/:id',
  summary: 'Forget a refused address',
  description: 'It comes back at its next refusal.',
  params: idParamsSchema,
  responses: {
    204: { description: 'Forgotten' },
    404: { description: 'Not found (forward_auth_denial.not_found)' },
  },
  handler: async ({ params }, req, res) => {
    await deleteForwardAuthDenial(params.id, requestActor(req));
    res.status(204).send();
  },
});

api.add({
  method: 'delete',
  path: '/',
  summary: 'Empty the journal of refused addresses',
  responses: {
    200: {
      description: 'Number of addresses forgotten',
      schema: dataEnvelope(z.object({ deleted: z.number().int() })),
    },
  },
  handler: async (_input, req, res) => {
    res.json({ success: true, data: { deleted: await clearForwardAuthDenials(requestActor(req)) } });
  },
});

export default api;
