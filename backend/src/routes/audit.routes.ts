import { dateTimeSchema, pageEnvelope, paginationQuerySchema } from '@hipe/shared/schemas/common.ts';
import { z } from 'zod';
import { ApiRouter } from '../http/apiRouter.ts';
import { listAuditEvents } from '../services/audit.service.ts';

// Audit journal of administrative actions (journal page).
const api = new ApiRouter('/audit', { access: 'admin', tags: ['Journal'] });

const auditEventSchema = z
  .object({
    _id: z.string(),
    action: z.string().meta({ example: 'user.update' }),
    targetType: z.string(),
    targetId: z.string(),
    targetName: z.string(),
    actor: z.string(),
    actorKind: z.string().nullable(),
    fields: z.array(z.string()).meta({ description: 'Names of the fields changed, never their values' }),
    createdAt: z.string(),
  })
  .meta({ id: 'AuditEvent' });

api.add({
  method: 'get',
  path: '/',
  summary: 'Audit events, newest first',
  query: paginationQuerySchema({ defaultLimit: 50, maxLimit: 200 }).extend({
    action: z.string().trim().max(100).optional().meta({ description: 'Action prefix, e.g. "user." or "settings"' }),
    actor: z.string().trim().max(100).optional(),
    from: dateTimeSchema.optional(),
    to: dateTimeSchema.optional(),
  }),
  responses: { 200: { description: 'Page of events', schema: pageEnvelope(auditEventSchema) } },
  handler: async ({ query }, _req, res) => {
    const { page, limit, ...filters } = query;
    res.json({ success: true, ...(await listAuditEvents(filters, page, limit)) });
  },
});

export default api;
