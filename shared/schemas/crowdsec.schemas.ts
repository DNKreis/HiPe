import { z } from 'zod';
import { objectIdSchema } from './common.ts';
import { ipCategorySchema } from './ip.schemas.ts';

const ORIGIN_PATTERN = /^[A-Za-z0-9._-]{1,32}$/;
const MAX_DURATION_SECONDS = 30 * 24 * 3600;
// Same rule as the relay (crowdsec-relay/src/validate.ts): never a leading "-", which cscli would read as a flag.
const ALLOWLIST_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_ALLOWLIST_SECONDS = 365 * 24 * 3600;

// --- Instances ----------------------------------------------------------------------------------------------------

const instanceFields = {
  name: z.string().trim().min(1).max(64),
  lapiUrl: z.string().min(1).max(2048).meta({ example: 'https://crowdsec.example.org:8080' }),
  allowInsecureHttp: z.boolean().optional(),
  tlsVerify: z.boolean().optional(),
  caCertPem: z
    .string()
    .max(32 * 1024)
    .nullable()
    .optional(),
  active: z.boolean().optional(),
  syncWhitelist: z.boolean().optional(),
  importDecisions: z.boolean().optional(),
  allowlistName: z.string().trim().regex(ALLOWLIST_NAME, 'Invalid allowlistName').optional(),
  relayUrl: z
    .string()
    .max(2048)
    .nullable()
    .optional()
    .meta({ description: 'URL of the allowlist relay (empty or null: read-only allowlists)' }),
  relayAllowInsecureHttp: z.boolean().optional(),
  minDecisionSeconds: z.number().int().min(0).max(31_536_000).optional(),
  recidiveThreshold: z.number().int().min(0).max(1000).optional(),
  maxEntriesPerCycle: z.number().int().min(1).max(10_000).optional(),
  pollIntervalSeconds: z.number().int().min(10).max(3600).optional(),
  importOrigins: z.array(z.string().trim().regex(ORIGIN_PATTERN, 'Invalid origin')).min(1).max(10).optional(),
  categoryMapping: z
    .array(z.object({ scenario: z.string().min(1).max(128), category: ipCategorySchema }))
    .max(200)
    .optional(),
  // Write-only credentials: never returned by the API.
  machineId: z.string().min(1).max(256).optional(),
  machinePassword: z.string().min(1).max(512).optional(),
  bouncerKey: z.string().min(1).max(512).optional(),
  relayToken: z.string().min(32).max(512).optional(),
};

export const createCrowdSecInstanceBodySchema = z.object(instanceFields);

export const updateCrowdSecInstanceBodySchema = z.object({
  ...instanceFields,
  name: instanceFields.name.optional(),
  lapiUrl: instanceFields.lapiUrl.optional(),
  clearCredentials: z
    .array(z.enum(['machine', 'bouncer', 'relay']))
    .max(3)
    .optional()
    .meta({
      description: 'Credentials to remove ("machine", "bouncer", "relay"); absent credentials are left unchanged',
    }),
});

// Instances are returned by the service as a fixed, secret-free shape (toPublicInstance).
export const crowdSecInstanceSchema = z
  .object({
    _id: z.string(),
    name: z.string(),
    lapiUrl: z.string(),
    active: z.boolean(),
    hasMachineCredentials: z.boolean(),
    hasBouncerKey: z.boolean(),
    lapiReachable: z.boolean().nullable(),
    lastSyncAt: z.string().nullable(),
    lastError: z.string().nullable(),
  })
  .loose()
  .meta({ id: 'CrowdSecInstance' });

// --- Decisions and actions ----------------------------------------------------------------------------------------

const commaList = z
  .string()
  .max(600)
  .transform((v) =>
    v
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );

export const decisionsQuerySchema = z.object({
  instanceIds: commaList
    .pipe(z.array(objectIdSchema))
    .optional()
    .meta({ description: 'Comma-separated instance ids (default: every active instance)' }),
  search: z.string().max(100).optional(),
  type: z.string().max(32).optional(),
  origins: commaList.optional().meta({ description: 'Comma-separated origins, or "*" for every origin' }),
  page: z.coerce.number().int().min(1).max(100_000).optional(),
  limit: z.coerce.number().int().min(1).max(200).optional(),
});

const targetSchema = z.string().trim().min(1).max(64).meta({ description: 'IP address or CIDR' });
const instanceIdsSchema = z.array(objectIdSchema).max(20).optional();

export const unblockBodySchema = z.object({
  target: targetSchema,
  instanceIds: instanceIdsSchema,
  includeRanges: z.boolean().optional(),
  whitelistTtlSeconds: z.number().int().min(60).max(MAX_DURATION_SECONDS).optional(),
});

export const banBodySchema = z.object({
  target: targetSchema,
  durationSeconds: z.number().int().min(60).max(MAX_DURATION_SECONDS),
  reason: z.string().max(200).optional(),
  category: ipCategorySchema.optional(),
  instanceIds: instanceIdsSchema,
});

// --- Allowlists ---------------------------------------------------------------------------------------------------

const allowlistNameSchema = z.string().trim().regex(ALLOWLIST_NAME, 'Invalid allowlist name');

export const allowlistsQuerySchema = z.object({
  instanceIds: commaList
    .pipe(z.array(objectIdSchema))
    .optional()
    .meta({ description: 'Comma-separated instance ids (default: every active instance)' }),
});

export const allowlistAddBodySchema = z.object({
  instanceId: objectIdSchema,
  allowlist: allowlistNameSchema.optional(),
  value: targetSchema,
  durationSeconds: z.number().int().min(60).max(MAX_ALLOWLIST_SECONDS).optional(),
  comment: z.string().max(200).optional(),
});

export const allowlistRemoveBodySchema = z.object({
  instanceId: objectIdSchema,
  allowlist: allowlistNameSchema,
  value: targetSchema,
  removeHipeWhitelist: z.boolean().optional(),
});

export const allowlistCreateBodySchema = z.object({
  instanceId: objectIdSchema,
  name: allowlistNameSchema.optional(),
});

// --- Settings -----------------------------------------------------------------------------------------------------

export const networkSettingsBodySchema = z.object({
  allowedPrivateHosts: z.array(z.string().min(1).max(255)).max(100),
});
