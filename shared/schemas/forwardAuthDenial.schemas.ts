import { z } from 'zod';
import { IP_LISTS } from '../constants.ts';
import { paginationQuerySchema } from './common.ts';
import { geoTagSchema } from './geoip.schemas.ts';

// Journal of the addresses refused by forward-auth (Refused access page): one record per address.

// Why an address was refused: the list of the entry covering it, an inactive entry, or no entry at all.
export const DENIAL_REASONS = ['unknown', 'inactive', 'blacklist', 'greylist'] as const;
export type DenialReason = (typeof DENIAL_REASONS)[number];

export const DENIAL_PERIODS = ['24h', '7d', '30d', 'all'] as const;
export const DENIAL_SORTS = ['lastSeen', 'attempts'] as const;

export const denialQuerySchema = paginationQuerySchema({ defaultLimit: 50, maxLimit: 200 }).extend({
  search: z.string().trim().max(100).optional().meta({ description: 'IP, CIDR (addresses inside it) or prefix' }),
  reason: z.enum(DENIAL_REASONS).optional().meta({ description: 'Reason of the last refusal' }),
  period: z.enum(DENIAL_PERIODS).default('7d').meta({ description: 'Refused at least once within this period' }),
  sort: z.enum(DENIAL_SORTS).default('lastSeen'),
});

const reasonCountsSchema = z.object(
  Object.fromEntries(DENIAL_REASONS.map((r) => [r, z.number().int()]))
) as z.ZodObject<Record<DenialReason, z.ZodNumber>>;

export const denialSchema = z
  .object({
    _id: z.string(),
    ip: z.string(),
    version: z.union([z.literal(4), z.literal(6)]),
    attempts: z.number().int().meta({ description: 'Refused requests since the address entered the journal' }),
    reasons: reasonCountsSchema,
    lastReason: z.enum(DENIAL_REASONS),
    matchedCidr: z.string().nullable().meta({ description: 'Entry covering the address at the last refusal' }),
    matchedList: z.enum(IP_LISTS).nullable(),
    hosts: z.array(z.string()).meta({ description: 'Hosts targeted (X-Forwarded-Host), 20 at most' }),
    firstSeenAt: z.string(),
    lastSeenAt: z.string(),
    geo: geoTagSchema.optional(),
    listed: z
      .object({ list: z.enum(IP_LISTS), cidr: z.string() })
      .nullable()
      .optional()
      .meta({ description: 'Active entry the address is in now (it may have been listed since it was refused)' }),
  })
  .meta({ id: 'ForwardAuthDenial' });
export type ForwardAuthDenial = z.infer<typeof denialSchema>;

export const denialAttemptSchema = z.object({
  at: z.string(),
  reason: z.enum(DENIAL_REASONS),
  method: z.string(),
  host: z.string(),
  uri: z.string(),
  userAgent: z.string(),
});

export const denialDetailSchema = denialSchema
  .extend({ recent: z.array(denialAttemptSchema).meta({ description: 'Last refused requests, newest first (20)' }) })
  .meta({ id: 'ForwardAuthDenialDetail' });
export type ForwardAuthDenialDetail = z.infer<typeof denialDetailSchema>;
