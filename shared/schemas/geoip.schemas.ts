import { z } from 'zod';

// The sources of the GeoIP lists, in priority order (a tie between countries goes to the first source).
export const GEOIP_SOURCE_NAMES = ['ipinfo', 'iplocate', 'ip2location', 'rir'] as const;
export const geoipSourceNameSchema = z.enum(GEOIP_SOURCE_NAMES);
export type GeoipSourceName = z.infer<typeof geoipSourceNameSchema>;
export const GEOIP_WEIGHT_RANGE = { min: 1, max: 10 } as const;

// The files the sources are read from: one per registry, one per add-on. Each one can be refreshed on its own.
export const GEOIP_REGISTRIES = ['afrinic', 'apnic', 'arin', 'lacnic', 'ripencc'] as const;
export const GEOIP_FILE_NAMES = [...GEOIP_REGISTRIES, 'ipinfo', 'iplocate', 'ip2location'] as const;
export const geoipFileNameSchema = z.enum(GEOIP_FILE_NAMES);
export type GeoipFileName = z.infer<typeof geoipFileNameSchema>;
export const geoipFileSource = (file: GeoipFileName): GeoipSourceName =>
  (GEOIP_REGISTRIES as readonly string[]).includes(file) ? 'rir' : (file as GeoipSourceName);

// Manual refreshes, to stay within what each provider allows: a pause between two refreshes of a file, and for the
// providers that limit downloads, a cap on the downloads (scheduled or manual) in a sliding window. IPinfo allows 10
// downloads a day (2 kept for the job); IP2Location asks for one a month and disables accounts that download too often.
export interface GeoipRefreshRule {
  cooldownMinutes: number;
  quota: { downloads: number; hours: number } | null;
  limit: 'daily' | 'monthly' | null; // the provider's own limit, shown in the UI
}
const REGISTRY_RULE: GeoipRefreshRule = { cooldownMinutes: 10, quota: null, limit: null };
export const GEOIP_REFRESH_RULES: Record<GeoipFileName, GeoipRefreshRule> = {
  afrinic: REGISTRY_RULE,
  apnic: REGISTRY_RULE,
  arin: REGISTRY_RULE,
  lacnic: REGISTRY_RULE,
  ripencc: REGISTRY_RULE,
  iplocate: { cooldownMinutes: 10, quota: null, limit: null },
  ipinfo: { cooldownMinutes: 30, quota: { downloads: 8, hours: 24 }, limit: 'daily' },
  ip2location: { cooldownMinutes: 24 * 60, quota: { downloads: 3, hours: 30 * 24 }, limit: 'monthly' },
};

const providerSchema = z.object({
  name: geoipSourceNameSchema,
  weight: z.number().int().meta({ description: 'Points of the source when sources disagree' }),
  checksum: z.string(),
  v4Placed: z.number().int().meta({ description: 'IPv4 addresses the source gives a country to' }),
  v4Agreed: z.number().int().meta({ description: 'Of which the lists keep its country' }),
  snapshots: z
    .array(z.object({ source: z.string(), checksum: z.string() }))
    .optional()
    .meta({ description: 'The downloaded files the source was read from (one per registry)' }),
});

export const geoipStatusSchema = z
  .object({
    ready: z.boolean().meta({ description: 'false until the first synchronisation completes (lists answer 503)' }),
    syncedAt: z.string().nullable(),
    sources: z.array(
      z.object({ name: z.string(), checksum: z.string(), bytes: z.number().int(), records: z.number().int() })
    ),
    countries: z.array(
      z.object({
        code: z.string(),
        v4Addresses: z.number().int(),
        v4Disputed: z
          .number()
          .int()
          .meta({ description: 'IPv4 addresses where at least one source gave another country (outvoted)' }),
        v4Cidrs: z.number().int(),
        v6Cidrs: z.number().int(),
      })
    ),
    providers: z
      .array(providerSchema)
      .meta({ description: 'The sources the lists were built from, in priority order' }),
    ipinfo: z.boolean().meta({ description: 'The lists include IPinfo data (attribution: see attribution)' }),
    attribution: z
      .string()
      .nullable()
      .meta({ description: 'Licence notices of the sources used (CC BY-SA 4.0), joined by " | "; null: none needed' }),
    groups: z.array(z.object({ name: z.string(), expression: z.string(), builtin: z.boolean() })),
  })
  .meta({ id: 'GeoipStatus' });
export type GeoipStatus = z.infer<typeof geoipStatusSchema>;

export const geoipRunSchema = z
  .object({
    unchanged: z.boolean().meta({ description: 'Every published file was the one already stored: nothing rewritten' }),
    countries: z.number().int(),
    v4Ranges: z.number().int(),
    v6Ranges: z.number().int(),
    ipinfo: z.boolean(),
    providers: z.array(providerSchema),
    downloaded: z.array(z.string()).meta({ description: 'Files downloaded by this run (the others were unchanged)' }),
    refreshed: z.string().nullable().meta({ description: 'The file a manual refresh asked for, else null' }),
    sources: geoipStatusSchema.shape.sources,
  })
  .meta({ id: 'GeoipRunResult' });
export type GeoipRun = z.infer<typeof geoipRunSchema>;

const sourceStateSchema = z.object({
  enabled: z.boolean(),
  weight: z.number().int(),
  hasToken: z.boolean().meta({ description: 'A token is stored (IPinfo, IP2Location); never returned' }),
  fetchedAt: z.string().nullable().meta({ description: 'Last download of its file (kept between runs)' }),
  updatedBy: z.string().nullable(),
  updatedAt: z.string().nullable(),
});

export const geoipSourcesSchema = z
  .object({
    rir: sourceStateSchema,
    ipinfo: sourceStateSchema,
    ip2location: sourceStateSchema,
    iplocate: sourceStateSchema,
    vaultAvailable: z.boolean().meta({ description: 'Tokens go to the secret vault: false means it is locked' }),
    files: z
      .record(
        geoipFileNameSchema,
        z.object({
          fetchedAt: z.string().nullable().meta({ description: 'Last download of the file' }),
          refreshedAt: z.string().nullable().meta({ description: 'Last manual refresh asked for' }),
          recentDownloads: z.number().int().meta({ description: 'Downloads within the quota window (or 24 h)' }),
          nextRefreshAt: z.string().nullable().meta({ description: 'Earliest next manual refresh; null: now' }),
        })
      )
      .meta({ description: 'Each file of the sources: downloads and manual refreshes' }),
  })
  .meta({ id: 'GeoipSources' });
export type GeoipSources = z.infer<typeof geoipSourcesSchema>;

export const geoipLookupSchema = z
  .object({
    ip: z.string(),
    family: z.union([z.literal(4), z.literal(6)]),
    country: z.string().nullable().meta({ description: 'null: in no list (unallocated, reserved, private)' }),
    cidr: z.string().nullable().meta({ description: 'The CIDR of the lists that holds the address' }),
    source: geoipSourceNameSchema
      .nullable()
      .meta({ description: 'The first source (priority order) that gives the country kept' }),
    votes: z
      .array(z.object({ source: geoipSourceNameSchema, weight: z.number().int(), country: z.string().nullable() }))
      .meta({ description: 'What each source of the lists says about the address (null: no country)' }),
  })
  .meta({ id: 'GeoipLookup' });
export type GeoipLookup = z.infer<typeof geoipLookupSchema>;

export const geoipPreviewSchema = z
  .object({
    countries: z.array(z.string()),
    lines: z.number().int(),
    bytes: z.number().int(),
    sample: z.array(z.string()).meta({ description: 'First lines of the list' }),
  })
  .meta({ id: 'GeoipPreview' });
export type GeoipPreview = z.infer<typeof geoipPreviewSchema>;

export const updateGeoipSourceBodySchema = z
  .object({
    enabled: z.boolean().optional(),
    token: z
      .string()
      .trim()
      .min(8)
      .max(200)
      .optional()
      .meta({ description: 'Token of the account (IPinfo, IP2Location; checked first)' }),
    weight: z
      .number()
      .int()
      .min(GEOIP_WEIGHT_RANGE.min)
      .max(GEOIP_WEIGHT_RANGE.max)
      .optional()
      .meta({ description: 'Points of the source when sources disagree' }),
  })
  .refine((b) => b.enabled !== undefined || b.token !== undefined || b.weight !== undefined, {
    message: 'Give enabled, token, weight, or several',
  });
export type UpdateGeoipSourceBody = z.infer<typeof updateGeoipSourceBodySchema>;

// Country of an address or a CIDR, added to the rows of the IP lists, refused addresses and CrowdSec decisions. null:
// no GeoIP data yet.
export const geoTagSchema = z
  .object({
    country: z
      .string()
      .nullable()
      .meta({ description: 'ISO code (or EU / AP); null: in no list (private, reserved…)' }),
    mixed: z.boolean().meta({ description: 'A CIDR that spans several countries' }),
  })
  .nullable()
  .meta({ id: 'GeoTag' });
export type GeoTag = z.infer<typeof geoTagSchema>;
