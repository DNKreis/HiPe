import { z } from 'zod';
import { CREDENTIAL_SCOPES, IP_CATEGORIES, IP_LISTS, THREAT_FEED_FORMATS } from '../constants.ts';
import { objectIdSchema } from './common.ts';
import { ipCategorySchema, ipListSchema } from './ip.schemas.ts';

// --- API credentials ---------------------------------------------------------------------------------------------

export const credentialScopeSchema = z.enum(CREDENTIAL_SCOPES).meta({ id: 'CredentialScope' });

export const createCredentialBodySchema = z.object({
  name: z.string().trim().min(1).max(100).meta({ example: 'firewall-datacenter' }),
  scopes: z
    .array(credentialScopeSchema)
    .min(1)
    .transform((scopes) => [...new Set(scopes)]),
  expiresAt: z.iso
    .datetime({ offset: true })
    .nullable()
    .default(null)
    .refine((value) => value === null || Date.parse(value) > Date.now(), 'expiresAt must be in the future')
    .meta({ description: 'Optional expiry; null: never expires' }),
});

export const credentialSchema = z
  .object({
    _id: z.string(),
    name: z.string(),
    scopes: z.array(credentialScopeSchema),
    tokenPrefix: z
      .string()
      .meta({ description: 'First characters of the token, to recognise it without revealing it' }),
    createdAt: z.string(),
    createdBy: z.string(),
    expiresAt: z.string().nullable(),
    lastUsedAt: z.string().nullable(),
    revokedAt: z.string().nullable(),
    revokedBy: z.string().nullable(),
  })
  .meta({ id: 'Credential' });

export const createdCredentialSchema = z
  .object({
    credential: credentialSchema,
    token: z.string().meta({ description: 'The secret, shown once, in this response only' }),
  })
  .meta({ id: 'CreatedCredential' });

export type Credential = z.infer<typeof credentialSchema>;
export type CreatedCredential = z.infer<typeof createdCredentialSchema>;

// --- Threat feed sources ------------------------------------------------------------------------------------------

const threatFeedFormatSchema = z.enum(THREAT_FEED_FORMATS).meta({ id: 'ThreatFeedFormat' });

export const createThreatFeedSourceBodySchema = z.object({
  name: z.string().trim().min(1).max(64),
  url: z.url({ protocol: /^https?$/ }),
  format: threatFeedFormatSchema,
  commentPrefix: z.string().max(5).optional(),
  category: ipCategorySchema,
  list: ipListSchema.optional(),
  active: z.boolean().optional(),
});

export const updateThreatFeedSourceBodySchema = createThreatFeedSourceBodySchema.omit({ name: true }).partial();

export const setThreatFeedSourcesActiveBodySchema = z.object({
  ids: z.array(objectIdSchema).min(1).max(200),
  active: z.boolean(),
});

export const threatFeedSyncSummarySchema = z
  .object({
    fetched: z.number().int(),
    created: z.number().int(),
    refreshed: z.number().int(),
    skippedExisting: z.number().int(),
    skippedInvalid: z.number().int(),
    skippedRfc1918: z.number().int(),
    skippedCovered: z.number().int().optional(),
    error: z.string().optional(),
  })
  .meta({ id: 'ThreatFeedSyncSummary' });

export const threatFeedSourceSchema = z
  .object({
    _id: z.string(),
    name: z.string(),
    url: z.string(),
    format: threatFeedFormatSchema,
    commentPrefix: z.string(),
    category: z.enum(IP_CATEGORIES),
    list: z.enum(IP_LISTS),
    active: z.boolean(),
    lastSyncAt: z.string().nullable(),
    lastSyncSummary: threatFeedSyncSummarySchema.nullable(),
    createdAt: z.string(),
    updatedAt: z.string(),
  })
  .meta({ id: 'ThreatFeedSource' });

// --- Threat feed catalog ------------------------------------------------------------------------------------------

// A catalog lists the sources an administrator can add in one click (first-run setup, Threat feeds page). It is the
// file bundled with HiPe (shared/catalog/threat-feeds.json), a file given by the operator (HIPE_THREAT_FEEDS_FILE) or
// a file downloaded from a URL (setting network.threatFeedCatalogUrl, by default the public hipe-threat-feeds
// repository).
//
// Two levels of versioning:
// - `version` is the structure of the file. A breaking change gets a new version, published at a new path (v1/, v2/…
//   in the repository): an instance only reads the version it knows.
// - within a version, a source may use a format, category or list this instance does not know yet, or ask for a newer
//   HiPe (`minHipeVersion`). A downloaded catalog keeps its other sources usable: such a source is only shown as
//   unsupported. The operator's own file stays strict (an unknown value there is a mistake).
export const THREAT_FEED_CATALOG_VERSION = 1;

const semverSchema = z.string().regex(/^\d+\.\d+\.\d+$/, 'must be a version like 2.6.0');

export const threatFeedCatalogEntrySchema = createThreatFeedSourceBodySchema.omit({ active: true }).extend({
  description: z.string().trim().max(300).optional(),
  minHipeVersion: semverSchema.optional().meta({ description: 'Oldest HiPe version able to use this source' }),
});
export type ThreatFeedCatalogEntry = z.infer<typeof threatFeedCatalogEntrySchema>;

const uniqueNames = (sources: { name: string }[]) => new Set(sources.map((s) => s.name)).size === sources.length;
const revisionSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, 'must be a date like 2026-10-25')
  .optional()
  .meta({ description: 'Date of the last change of the content' });

// Strict: every source must be usable by this HiPe version (bundled catalog, operator's file).
export const threatFeedCatalogFileSchema = z.object({
  version: z.literal(THREAT_FEED_CATALOG_VERSION),
  revision: revisionSchema,
  sources: z.array(threatFeedCatalogEntrySchema).min(1).max(200).refine(uniqueNames, 'source names must be unique'),
});
export type ThreatFeedCatalogFile = z.infer<typeof threatFeedCatalogFileSchema>;

// Tolerant: only the structure is checked, each source is then read on its own (downloaded catalog).
export const threatFeedCatalogLooseFileSchema = z.object({
  version: z.number().int(),
  revision: z.string().max(40).optional(),
  sources: z
    .array(z.looseObject({ name: z.string().trim().min(1).max(64) }))
    .min(1)
    .max(200)
    .refine(uniqueNames, 'source names must be unique'),
});

export const THREAT_FEED_CATALOG_ORIGINS = ['builtin', 'file', 'remote'] as const;
export type ThreatFeedCatalogOrigin = (typeof THREAT_FEED_CATALOG_ORIGINS)[number];

export const threatFeedCatalogSchema = z
  .object({
    origin: z.enum(THREAT_FEED_CATALOG_ORIGINS).meta({
      description: 'builtin: bundled with HiPe; file: HIPE_THREAT_FEEDS_FILE; remote: downloaded from the catalog URL',
    }),
    revision: z.string().nullable().meta({ description: 'Date of the last change of the catalog content' }),
    url: z.string().nullable().meta({ description: 'Catalog URL in force (setting), even when it could not be read' }),
    remoteError: z
      .string()
      .nullable()
      .meta({ description: 'Why the catalog URL could not be read (the bundled catalog is shown instead)' }),
    fetchedAt: z.string().nullable().meta({ description: 'When the remote catalog was downloaded' }),
    entries: z.array(
      z.object({
        name: z.string(),
        description: z.string().optional(),
        // Not narrowed to the known values: an unsupported entry may hold values of a newer HiPe.
        url: z.string().optional(),
        format: z.string().optional(),
        commentPrefix: z.string().optional(),
        category: z.string().optional(),
        list: z.string().optional(),
        minHipeVersion: z.string().optional(),
        status: z.enum(['available', 'installed', 'update', 'unsupported']).meta({
          description:
            'available: no source has this name; installed: a source has it, with the same settings; update: a ' +
            'source has it, with other settings (URL, format, category, list); unsupported: needs a newer HiPe',
        }),
        unsupportedReason: z.string().nullable(),
      })
    ),
  })
  .meta({ id: 'ThreatFeedCatalog' });
export type ThreatFeedCatalog = z.infer<typeof threatFeedCatalogSchema>;
export type ThreatFeedCatalogItem = ThreatFeedCatalog['entries'][number];

export const applyThreatFeedCatalogBodySchema = z.object({
  names: z.array(z.string().trim().min(1).max(64)).min(1).max(200),
});

export const appliedThreatFeedCatalogSchema = z
  .object({
    created: z.array(z.string()).meta({ description: 'Sources added' }),
    updated: z.array(z.string()).meta({ description: 'Sources brought in line with the catalog (activation kept)' }),
    unchanged: z.array(z.string()).meta({ description: 'Sources already in line with the catalog' }),
  })
  .meta({ id: 'AppliedThreatFeedCatalog' });
export type AppliedThreatFeedCatalog = z.infer<typeof appliedThreatFeedCatalogSchema>;

// --- Secret vault -------------------------------------------------------------------------------------------------

export const rotatePassphraseBodySchema = z.object({
  currentPassphrase: z.string().min(1).max(1024),
  newPassphrase: z.string().min(16, 'newPassphrase must be at least 16 characters').max(1024),
});

// --- Prometheus export --------------------------------------------------------------------------------------------

export const metricsConfigBodySchema = z.object({
  enabled: z.boolean().optional(),
  port: z.number().int().min(1024).max(65_535).optional(),
});
