import { z } from 'zod';
import { IP_LISTS } from '../constants.ts';
import { denialSchema } from './forwardAuthDenial.schemas.ts';

// The overview page: counts for everyone who can read IP entries, operations for administrators.

const listCountSchema = z.object({
  total: z.number().int(),
  v4: z.number().int(),
  v6: z.number().int(),
  addresses: z
    .object({
      v4: z.number().int(),
      v6: z.string().regex(/^\d+$/).meta({ description: 'Decimal string: up to 2^128' }),
    })
    .meta({ description: 'Distinct addresses covered (overlapping entries count once)' }),
});

export const overviewSchema = z
  .object({
    lists: z.record(z.enum(IP_LISTS), listCountSchema).meta({ description: 'Active, unexpired entries per list' }),
    expiringWithin24h: z.number().int(),
    forwardAuth: z.object({
      hours: z.array(z.object({ hour: z.string(), allowed: z.number().int(), denied: z.number().int() })),
      allowed: z.number().int(),
      denied: z.number().int(),
    }),
    operations: z
      .object({
        jobs: z.array(
          z.object({
            name: z.string(),
            schedule: z.string(),
            running: z.boolean(),
            nextRunAt: z.string().nullable(),
            last: z
              .object({ at: z.string(), ok: z.boolean(), durationMs: z.number(), error: z.string().optional() })
              .nullable(),
          })
        ),
        connectors: z.array(
          z.object({
            id: z.string(),
            name: z.string(),
            active: z.boolean(),
            reachable: z.boolean().nullable(),
            lastError: z.string().nullable(),
            lastSyncAt: z.string().nullable(),
          })
        ),
        topDenials: z
          .array(denialSchema)
          .meta({ description: 'The 5 addresses refused the most among those refused within 24 hours' }),
        attention: z.array(
          z.discriminatedUnion('kind', [
            z.object({ kind: z.literal('feed_failing'), name: z.string(), error: z.string() }),
            z.object({ kind: z.literal('credential_expiring'), name: z.string(), expiresAt: z.string() }),
            z.object({ kind: z.literal('crowdsec_error'), name: z.string(), error: z.string() }),
            z.object({ kind: z.literal('job_failed'), name: z.string(), error: z.string() }),
          ])
        ),
      })
      .nullable()
      .meta({ description: 'Jobs, connectors and items needing attention (administrators only, otherwise null)' }),
  })
  .meta({ id: 'Overview' });
export type Overview = z.infer<typeof overviewSchema>;
