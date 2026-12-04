import { z } from 'zod';
import { checkGeoipGroups } from './geoip.ts';

// Registry of the in-app settings: one definition per setting, shared by the API (validation, defaults) and the UI
// (forms). The value in force is, in this order: the environment variable when set (the field is then locked in the
// UI), the value saved from the UI, the default.

// The settings page: one tab per group, a titled section per domain inside it. Keys keep their former prefix
// (jobs., network.…): saved values, exports and environment variables stay valid.
export const SETTING_GROUPS = ['integrations', 'geoip', 'maintenance', 'system'] as const;
export type SettingGroup = (typeof SETTING_GROUPS)[number];

// Section → its tab, in the order shown.
export const SETTING_SECTIONS = {
  threatFeeds: 'integrations',
  crowdsec: 'integrations',
  privateHosts: 'integrations',
  geoipDownload: 'geoip',
  geoipGroups: 'geoip',
  supernet: 'maintenance',
  retention: 'maintenance',
  logging: 'system',
  limits: 'system',
} as const satisfies Record<string, SettingGroup>;
export type SettingSection = keyof typeof SETTING_SECTIONS;

// Cron expression with 5 fields (minute hour day month weekday), or empty: not scheduled (manual runs only).
const cron = z
  .string()
  .trim()
  .regex(/^$|^(\S+\s+){4}\S+$/, 'settings.invalidCron');

const days = z.number().int().min(0).max(3650); // 0: kept forever
const LOG_LEVELS = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'] as const;
const LOG_LEVEL_CHOICES = ['error', 'warn', 'info', 'debug'] as const; // offered in the UI

// How the UI edits a setting.
export type SettingInput =
  | { kind: 'cron' }
  | { kind: 'number'; unit: 'seconds' | 'hours' | 'days' | 'entries' | 'lines'; zeroMeansUnlimited?: boolean }
  | { kind: 'choice'; options: readonly string[] }
  | { kind: 'boolean' }
  | { kind: 'list' }
  | { kind: 'url' }
  | { kind: 'geoipGroups' };

interface Definition<S extends z.ZodType> {
  section: SettingSection;
  schema: S;
  default: z.output<S>;
  env: string; // environment variable that forces the value
  input: SettingInput;
}

const define = <S extends z.ZodType>(d: Definition<S>) => ({ ...d, group: SETTING_SECTIONS[d.section] });

export const SETTINGS = {
  'jobs.threatFeedsSchedule': define({
    section: 'threatFeeds',
    schema: cron,
    default: '0 */6 * * *',
    env: 'HIPE_SETTING_THREAT_FEEDS_SCHEDULE',
    input: { kind: 'cron' },
  }),
  'jobs.supernetSchedule': define({
    section: 'supernet',
    schema: cron,
    default: '0 3 * * *',
    env: 'HIPE_SETTING_SUPERNET_SCHEDULE',
    input: { kind: 'cron' },
  }),
  'jobs.retentionSchedule': define({
    section: 'retention',
    schema: cron,
    default: '0 4 * * *',
    env: 'HIPE_SETTING_RETENTION_SCHEDULE',
    input: { kind: 'cron' },
  }),
  // Empty by default: the GeoIP lists download about 50 MB from the five registries, only once enabled.
  'jobs.geoipSchedule': define({
    section: 'geoipDownload',
    schema: cron,
    default: '',
    env: 'HIPE_SETTING_GEOIP_SCHEDULE',
    input: { kind: 'cron' },
  }),
  'jobs.threatFeedsTtlHours': define({
    section: 'threatFeeds',
    schema: z.number().int().min(1).max(8760),
    default: 24,
    env: 'HIPE_SETTING_THREAT_FEEDS_TTL_HOURS',
    input: { kind: 'number', unit: 'hours' },
  }),
  'jobs.crowdsecFullResyncSeconds': define({
    section: 'crowdsec',
    schema: z.number().int().min(60).max(86_400),
    default: 600,
    env: 'HIPE_SETTING_CROWDSEC_FULL_RESYNC_SECONDS',
    input: { kind: 'number', unit: 'seconds' },
  }),
  'retention.humanDays': define({
    section: 'retention',
    schema: days,
    default: 365,
    env: 'HIPE_SETTING_RETENTION_HUMAN_DAYS',
    input: { kind: 'number', unit: 'days', zeroMeansUnlimited: true },
  }),
  'retention.automatedDays': define({
    section: 'retention',
    schema: days,
    default: 90,
    env: 'HIPE_SETTING_RETENTION_AUTOMATED_DAYS',
    input: { kind: 'number', unit: 'days', zeroMeansUnlimited: true },
  }),
  'retention.auditDays': define({
    section: 'retention',
    schema: days,
    default: 365,
    env: 'HIPE_SETTING_RETENTION_AUDIT_DAYS',
    input: { kind: 'number', unit: 'days', zeroMeansUnlimited: true },
  }),
  'retention.jobReportsDays': define({
    section: 'retention',
    schema: days,
    default: 90,
    env: 'HIPE_SETTING_RETENTION_JOB_REPORTS_DAYS',
    input: { kind: 'number', unit: 'days', zeroMeansUnlimited: true },
  }),
  'retention.forwardAuthDenialsDays': define({
    section: 'retention',
    schema: days,
    default: 30,
    env: 'HIPE_SETTING_RETENTION_FORWARD_AUTH_DENIALS_DAYS',
    input: { kind: 'number', unit: 'days', zeroMeansUnlimited: true },
  }),
  'network.allowedPrivateHosts': define({
    section: 'privateHosts',
    schema: z.array(z.string().trim().min(1).max(253)).max(100),
    default: [] as string[],
    env: 'HIPE_SETTING_ALLOWED_PRIVATE_HOSTS',
    input: { kind: 'list' },
  }),
  // The catalog maintained at github.com/DNKreis/hipe-threat-feeds; empty: only the copy bundled with HiPe (no
  // outgoing request). HTTPS only: what it lists can be added to every instance in one click.
  'network.threatFeedCatalogUrl': define({
    section: 'threatFeeds',
    schema: z
      .string()
      .trim()
      .pipe(z.union([z.literal(''), z.url({ protocol: /^https$/, message: 'settings.invalidHttpsUrl' })])),
    default: 'https://raw.githubusercontent.com/DNKreis/hipe-threat-feeds/main/v1/threat-feeds.json',
    env: 'HIPE_SETTING_THREAT_FEED_CATALOG_URL',
    input: { kind: 'url' },
  }),
  // Named GeoIP groups: name → expression (FR+BE+NL, ALL-RU-CN, @europe-RU…), served at /geoip/groups/<name>.
  'geoip.groups': define({
    section: 'geoipGroups',
    schema: z
      .record(z.string(), z.string().trim().min(1).max(1000))
      .refine((groups) => Object.keys(groups).length <= 100, 'settings.geoipTooManyGroups')
      .superRefine((groups, ctx) => {
        const problem = checkGeoipGroups(groups);
        if (problem) ctx.addIssue({ code: 'custom', message: problem });
      }),
    default: {} as Record<string, string>,
    env: 'HIPE_SETTING_GEOIP_GROUPS',
    input: { kind: 'geoipGroups' },
  }),
  'performance.lookupCacheTtlSeconds': define({
    section: 'limits',
    schema: z.number().int().min(1).max(86_400),
    default: 60,
    env: 'HIPE_SETTING_LOOKUP_CACHE_TTL_SECONDS',
    input: { kind: 'number', unit: 'seconds' },
  }),
  'performance.bulkMaxEntries': define({
    section: 'limits',
    schema: z.number().int().min(100).max(50_000),
    default: 5000,
    env: 'HIPE_SETTING_BULK_MAX_ENTRIES',
    input: { kind: 'number', unit: 'entries' },
  }),
  'performance.firewallFeedMaxLines': define({
    section: 'limits',
    schema: z.number().int().min(1000).max(1_000_000),
    default: 100_000,
    env: 'HIPE_SETTING_FIREWALL_FEED_MAX_LINES',
    input: { kind: 'number', unit: 'lines' },
  }),
  'observability.logLevel': define({
    section: 'logging',
    schema: z.enum(LOG_LEVELS),
    default: 'info',
    env: 'HIPE_LOG_LEVEL',
    input: { kind: 'choice', options: LOG_LEVEL_CHOICES },
  }),
  'observability.forwardAuthDenialLog': define({
    section: 'logging',
    schema: z.boolean(),
    default: true,
    env: 'HIPE_SETTING_FORWARD_AUTH_DENIAL_LOG',
    input: { kind: 'boolean' },
  }),
};

export type SettingKey = keyof typeof SETTINGS;
export type SettingValue<K extends SettingKey> = z.output<(typeof SETTINGS)[K]['schema']>;
export type SettingValues = { [K in SettingKey]: SettingValue<K> };
export const SETTING_KEYS = Object.keys(SETTINGS) as SettingKey[];

export function isSettingKey(key: string): key is SettingKey {
  return Object.hasOwn(SETTINGS, key);
}

const BOOLEAN_TEXT: Record<string, boolean> = {
  true: true,
  '1': true,
  yes: true,
  on: true,
  false: false,
  '0': false,
  no: false,
  off: false,
};

// "west=FR+BE+NL; no_ru=ALL-RU" → { west: 'FR+BE+NL', no_ru: 'ALL-RU' } (entries separated by ; or new lines).
function parseGeoipGroupsText(raw: string): Record<string, string> | string {
  const out: Record<string, string> = {};
  for (const entry of raw
    .split(/[;\n]/)
    .map((e) => e.trim())
    .filter(Boolean)) {
    const at = entry.indexOf('=');
    if (at < 1) return raw; // left to the schema, which refuses it
    out[entry.slice(0, at).trim()] = entry.slice(at + 1).trim();
  }
  return out;
}

// Reads a value given as an environment variable (always text): numbers, booleans, comma-separated lists.
export function parseSettingFromEnv(key: SettingKey, raw: string): z.ZodSafeParseResult<unknown> {
  const { schema, input } = SETTINGS[key];
  const value =
    input.kind === 'number'
      ? raw.trim() === ''
        ? Number.NaN
        : Number(raw)
      : input.kind === 'boolean'
        ? (BOOLEAN_TEXT[raw.trim().toLowerCase()] ?? raw)
        : input.kind === 'list'
          ? raw
              .split(',')
              .map((v) => v.trim())
              .filter(Boolean)
          : input.kind === 'geoipGroups'
            ? parseGeoipGroupsText(raw)
            : raw;
  return (schema as z.ZodType).safeParse(value);
}

// --- API shapes -----------------------------------------------------------------------------------------------------

export const settingStateSchema = z
  .object({
    key: z.string(),
    group: z.enum(SETTING_GROUPS),
    value: z.unknown(),
    default: z.unknown(),
    source: z.enum(['env', 'saved', 'default']).meta({ description: 'Where the value in force comes from' }),
    env: z.string().meta({ description: 'Environment variable that forces the value (locks it in the UI)' }),
    updatedBy: z.string().nullable(),
    updatedAt: z.string().nullable(),
  })
  .meta({ id: 'SettingState' });
export type SettingState = z.infer<typeof settingStateSchema>;

export const updateSettingsBodySchema = z.object({
  values: z
    .record(z.string(), z.unknown())
    .meta({ description: 'Setting key → new value; null resets to the default' }),
});
