import { IP_LISTS, type IpList } from '@hipe/shared/constants.ts';
import { ipListSchema } from '@hipe/shared/schemas/ip.schemas.ts';
import type { Response } from 'express';
import { z } from 'zod';
import { AppError } from '../errors.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { IpEntryModel } from '../models/ip.model.ts';
import { findUsableCredential } from '../services/credential.service.ts';
import { activeEntryFilter } from '../services/rangeIndex.ts';
import { getSetting } from '../services/settings.service.ts';

// Plain-text export of one list for firewalls. A credential with the feed:read scope authenticates it, either in a
// header (bearer token, or basic auth with the token as password) or, for firewalls that cannot send either, in the
// URL path.
const api = new ApiRouter('/firewall-feed', { access: 'feed:read', tags: ['Integrations'] });

const querySchema = z.object({
  offset: z.coerce.number().int().min(0).default(0).meta({ description: 'Index of the first entry' }),
  limit: z.coerce
    .number()
    .int()
    .min(1)
    .optional()
    .meta({ description: 'Page size; at most, and by default, the performance.firewallFeedMaxLines setting (100000)' }),
});

// The page size the firewall gets: what it asked for, within the setting.
function pageSize(limit: number | undefined): number {
  const max = getSetting('performance.firewallFeedMaxLines');
  if (limit !== undefined && limit > max) {
    throw new AppError(400, 'request.validation_failed', `limit must be at most ${max}`);
  }
  return limit ?? max;
}

const feedResponse = {
  description: 'CIDRs, one per line',
  schema: z.string().meta({ example: '192.0.2.0/24\n198.51.100.7/32' }),
  contentType: 'text/plain',
};

const PAGINATION_NOTE = 'Paginate with offset/limit beyond 100000 entries; the order is stable between calls.';

async function sendFeed(res: Response, list: IpList, query: z.output<typeof querySchema>) {
  const page = { offset: query.offset, limit: pageSize(query.limit) };
  const entries = await IpEntryModel.find({ list, ...activeEntryFilter() })
    .sort({ _id: 1 }) // stable order: offset pagination stays consistent between calls
    .skip(page.offset)
    .limit(page.limit)
    .select('cidr -_id');
  res.type('text/plain').send(entries.map((e) => e.cidr).join('\n'));
}

api.add({
  method: 'get',
  path: '/:list',
  summary: 'Active CIDRs of one list, one per line',
  description: `Basic auth: any user name, the token as password. ${PAGINATION_NOTE}`,
  params: z.object({ list: ipListSchema }),
  query: querySchema,
  responses: { 200: feedResponse },
  handler: async ({ params, query }, _req, res) => {
    await sendFeed(res, params.list, query);
  },
});

api.add({
  method: 'get',
  path: '/:token/:list',
  access: 'urlToken',
  summary: 'Active CIDRs of one list, token in the URL',
  description:
    'For firewalls that cannot send credentials. The URL is then a secret: restrict access to this route at the ' +
    `reverse proxy as well, and prefer the header form when the firewall supports it. ${PAGINATION_NOTE}`,
  params: z.object({
    token: z.string().meta({ description: 'A credential token with the feed:read scope. A wrong one answers 404.' }),
    list: ipListSchema,
  }),
  query: querySchema,
  manualValidation: true,
  responses: {
    200: feedResponse,
    400: { description: 'Invalid list or pagination (request.validation_failed)' },
    404: { description: 'Wrong token: identical to an unknown route, so that the route is not revealed' },
  },
  handler: async (_input, req, res) => {
    // The token is checked before anything else: a wrong token must not tell that the route exists.
    const credential = await findUsableCredential(String(req.params.token));
    if (!credential?.scopes.includes('feed:read')) {
      res.status(404).send('');
      return;
    }
    const list = ipListSchema.safeParse(req.params.list);
    const query = querySchema.safeParse(req.query);
    if (!list.success || !query.success) {
      throw new AppError(
        400,
        'request.validation_failed',
        `list must be one of ${IP_LISTS.join(', ')}; offset >= 0; limit >= 1`
      );
    }
    await sendFeed(res, list.data, query.data);
  },
});

export default api;
