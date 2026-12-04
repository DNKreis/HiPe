import { z } from 'zod';
import {
  ACTOR_KINDS,
  BULK_CATEGORY_MODES,
  BULK_MAX_ENTRIES,
  HISTORY_ACTIONS,
  IP_CATEGORIES,
  IP_LISTS,
  IP_SORTS,
  IP_SOURCES,
} from '../constants.ts';
import { booleanQuerySchema, dateTimeSchema, objectIdSchema, paginationQuerySchema } from './common.ts';
import { geoTagSchema } from './geoip.schemas.ts';

export const ipListSchema = z.enum(IP_LISTS).meta({ id: 'IpList' });
export const ipSourceSchema = z.enum(IP_SOURCES).meta({ id: 'IpSource' });
export const ipCategorySchema = z.enum(IP_CATEGORIES).meta({ id: 'IpCategory' });

// --- Requests -----------------------------------------------------------------------------------------------------

// The value is parsed (and normalised to a CIDR) by the service, which reports `ip.invalid_value`.
const ipValueSchema = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .meta({ description: 'IP address or CIDR', example: '192.0.2.0/24' });

export const createIpEntryBodySchema = z.object({
  value: ipValueSchema,
  list: ipListSchema,
  source: ipSourceSchema,
  categories: z.array(ipCategorySchema).max(IP_CATEGORIES.length).optional(),
  notes: z.string().max(1000).optional(),
  expiresAt: dateTimeSchema.nullable().optional(),
});

export const updateIpEntryBodySchema = z.object({
  list: ipListSchema.optional(),
  active: z.boolean().optional(),
  categories: z.array(ipCategorySchema).max(IP_CATEGORIES.length).optional(),
  notes: z.string().max(1000).optional(),
  expiresAt: dateTimeSchema.nullable().optional(),
});

// Filters of the IP list; also the target of a bulk update ("every entry matching these filters").
export const ipFiltersSchema = z.object({
  list: ipListSchema.optional(),
  source: ipSourceSchema.optional(),
  category: ipCategorySchema.optional(),
  version: z
    .enum(['4', '6'])
    .transform((v) => Number(v) as 4 | 6)
    .optional(),
  active: booleanQuerySchema.optional(),
  search: z
    .string()
    .trim()
    .max(64)
    .optional()
    .meta({ description: 'IP or CIDR (entries whose range overlaps it), otherwise a prefix of the CIDR' }),
  sort: z
    .enum(IP_SORTS)
    .optional()
    .meta({ description: 'newest / oldest: creation date (default: newest); ip_asc / ip_desc: numeric address order' }),
});

export const ipListQuerySchema = paginationQuerySchema({ defaultLimit: 50, maxLimit: 500 }).extend(
  ipFiltersSchema.shape
);

export const bulkUpdateBodySchema = z
  .object({
    ids: z.array(objectIdSchema).min(1).max(BULK_MAX_ENTRIES).optional(),
    filters: ipFiltersSchema.omit({ sort: true }).optional(),
    changes: z
      .object({
        list: ipListSchema.optional(),
        categories: z
          .object({ mode: z.enum(BULK_CATEGORY_MODES), values: z.array(ipCategorySchema).max(IP_CATEGORIES.length) })
          .optional(),
        active: z.boolean().optional().meta({ description: 'Enable (true) or disable (false) the entries' }),
      })
      .refine(
        (c) => c.list !== undefined || c.categories !== undefined || c.active !== undefined,
        'No change requested'
      ),
  })
  .refine((b) => (b.ids === undefined) !== (b.filters === undefined), {
    message: 'Provide either ids or filters, not both',
    path: ['ids'],
  });

// Target of a bulk deletion: explicit ids, or every entry matching the filters.
export const bulkDeleteBodySchema = z
  .object({
    ids: z.array(objectIdSchema).min(1).max(BULK_MAX_ENTRIES).optional(),
    filters: ipFiltersSchema.omit({ sort: true }).optional(),
  })
  .refine((b) => (b.ids === undefined) !== (b.filters === undefined), {
    message: 'Provide either ids or filters, not both',
    path: ['ids'],
  });

export const bulkDeleteResultSchema = z.object({ deleted: z.number().int() }).meta({ id: 'BulkDeleteResult' });

export const lookupParamsSchema = z.object({ ip: z.string().min(1).max(64) });

export const historyParamsSchema = z.object({ ipEntryId: objectIdSchema });
export const historyQuerySchema = paginationQuerySchema({ defaultLimit: 50, maxLimit: 200 });

// --- Responses ----------------------------------------------------------------------------------------------------

export const ipOriginSchema = z
  .object({
    kind: z.literal('crowdsec'),
    instanceId: z.string(),
    decisionUuid: z.string(),
    scenario: z.string().optional(),
    expiresAt: z.string(),
  })
  .meta({ id: 'IpOrigin', description: 'Connector decision that keeps the entry alive' });

export const ipEntrySchema = z
  .object({
    _id: z.string(),
    cidr: z.string().meta({ example: '192.0.2.0/24' }),
    ipStart: z.string().meta({ description: 'First address, zero-padded decimal' }),
    ipEnd: z.string().meta({ description: 'Last address, zero-padded decimal' }),
    prefixLength: z.number().int(),
    version: z.union([z.literal(4), z.literal(6)]),
    list: ipListSchema,
    source: ipSourceSchema,
    categories: z.array(ipCategorySchema),
    active: z.boolean(),
    notes: z.string(),
    addedBy: z.string(),
    expiresAt: z.string().nullable(),
    origins: z.array(ipOriginSchema).optional(),
    createdAt: z.string(),
    updatedAt: z.string(),
    geo: geoTagSchema.optional(),
  })
  .meta({ id: 'IpEntry' });

export const ipLookupResultSchema = z
  .object({ ip: z.string(), matched: z.boolean(), entry: ipEntrySchema.optional(), geo: geoTagSchema.optional() })
  .meta({ id: 'IpLookupResult' });

export const bulkUpdateResultSchema = z
  .object({
    matched: z.number().int(),
    modified: z.number().int(),
    unchanged: z.number().int(),
    promotedToManual: z.number().int(),
    errors: z.array(z.object({ cidr: z.string(), error: z.string() })),
  })
  .meta({ id: 'BulkUpdateResult' });

export const historyEntrySchema = z
  .object({
    _id: z.string(),
    ipEntryId: z.string(),
    cidr: z.string(),
    action: z.enum(HISTORY_ACTIONS),
    changes: z.record(z.string(), z.object({ before: z.unknown(), after: z.unknown() })),
    performedBy: z.string(),
    actorKind: z.enum(ACTOR_KINDS).nullable().optional(),
    createdAt: z.string(),
  })
  .meta({ id: 'HistoryEntry' });
