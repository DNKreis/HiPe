import { readFileSync } from 'node:fs';
import { ROLES, type Role } from '@hipe/shared/constants.ts';
import { type ThreatFeedCatalogFile, threatFeedCatalogFileSchema } from '@hipe/shared/schemas/admin.schemas.ts';
import { MIN_PASSWORD_LENGTH } from '@hipe/shared/schemas/auth.schemas.ts';
import { parseSettingFromEnv, SETTING_KEYS, SETTINGS, type SettingKey } from '@hipe/shared/settings.ts';
import { type ParsedCidr, parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { z } from 'zod';

// The process configuration: the only place that reads process.env. Validated once, on first access (server
// startup), so a misconfiguration stops the process with a clear message instead of failing later.
//
// Every variable also accepts a `<NAME>_FILE` variant holding a path to a file with the value (Docker / Nomad
// secrets). Setting both is an error.
//
// The in-app settings (shared/settings.ts) can be forced from the environment too (HIPE_SETTING_*, HIPE_LOG_LEVEL):
// they are validated here with the rest, and locked in the UI.

const EXAMPLE_VALUE = /change[_-]?me/i;
const MIN_SECRET_LENGTH = 16;

const port = (fallback: number) => z.coerce.number().int().min(0).max(65_535).default(fallback);

const secret = (name: string) =>
  z
    .string()
    .min(MIN_SECRET_LENGTH, `${name} must be at least ${MIN_SECRET_LENGTH} characters`)
    .refine((v) => !EXAMPLE_VALUE.test(v), `${name} still holds the example value: generate a real secret`);

// Comma-separated IPs / CIDRs, e.g. "10.20.0.0/24, 10.0.0.5".
const cidrList = z
  .string()
  .default('')
  .transform((value, ctx) => {
    const out: ParsedCidr[] = [];
    for (const item of value
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean)) {
      try {
        out.push(parseToCidr(item));
      } catch {
        ctx.addIssue({ code: 'custom', message: `invalid IP or CIDR "${item}"` });
      }
    }
    return out;
  });

// An empty value counts as unset (e.g. "HIPE_ROOT_API_KEY=" left blank in an .env file).
const optional = <T extends z.ZodType>(inner: T) =>
  z.preprocess((value) => (value === '' ? undefined : value), inner.optional());

// Comma-separated names, e.g. "hipe-admins, ops".
const nameList = z
  .string()
  .default('')
  .transform((value) =>
    value
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean)
  );

// An HTTP header name, compared lower-cased.
const headerName = z
  .string()
  .trim()
  .regex(/^[A-Za-z0-9-]+$/, 'must be an HTTP header name')
  .transform((v) => v.toLowerCase());

// A threat feed catalog in JSON (same format as shared/catalog/threat-feeds.json), strict: every source must be usable.
const threatFeedCatalog = z.string().transform((value, ctx) => {
  let json: unknown;
  try {
    json = JSON.parse(value);
  } catch {
    ctx.addIssue({ code: 'custom', message: 'not valid JSON' });
    return z.NEVER;
  }
  const parsed = threatFeedCatalogFileSchema.safeParse(json);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    ctx.addIssue({ code: 'custom', message: `${issue?.path.join('.') || 'catalog'}: ${issue?.message}` });
    return z.NEVER;
  }
  return parsed.data;
});

const schema = z
  .object({
    NODE_ENV: z.enum(['development', 'production', 'test']).default('production'),

    HIPE_PORT: port(3000),
    HIPE_MONGO_URI: z.string().regex(/^mongodb(\+srv)?:\/\//, 'HIPE_MONGO_URI must be a mongodb:// URI'),
    HIPE_REDIS_URL: z.string().regex(/^rediss?:\/\//, 'HIPE_REDIS_URL must be a redis:// or rediss:// URL'),
    HIPE_METRICS_PORT: port(9102),
    // Reverse proxies whose X-Forwarded-For header is trusted (forward-auth, rate limits). Empty: the client address is
    // the connection address and forwarding headers are ignored.
    HIPE_TRUSTED_PROXIES: cidrList,

    // Optional: the secret vault stays closed without it (startup is refused if stored secrets need it).
    HIPE_SECRET_PASSPHRASE: z.string().optional(),

    // Address people use to reach HiPe, e.g. https://hipe.example.org. Decides whether session cookies are marked
    // Secure; without it, the request scheme decides (X-Forwarded-Proto from a trusted proxy).
    HIPE_PUBLIC_URL: optional(
      z
        .url({ protocol: /^https?$/, message: 'HIPE_PUBLIC_URL must be an http(s) URL' })
        .transform((value) => value.replace(/\/+$/, ''))
    ),

    // Break-glass API access with every permission. Optional: people sign in with user accounts.
    HIPE_ROOT_API_KEY: optional(secret('HIPE_ROOT_API_KEY')),

    // First administrator, created at startup when no account exists yet (otherwise: setup screen with a one-time
    // code written to the logs). Both or neither.
    HIPE_INIT_ADMIN_USER: optional(z.string().trim().min(1).max(64)),
    HIPE_INIT_ADMIN_PASSWORD: optional(
      z
        .string()
        .min(MIN_PASSWORD_LENGTH, `HIPE_INIT_ADMIN_PASSWORD must be at least ${MIN_PASSWORD_LENGTH} characters`)
        .refine((v) => !EXAMPLE_VALUE.test(v), 'HIPE_INIT_ADMIN_PASSWORD still holds the example value')
    ),

    // Threat feed catalog replacing the one bundled with HiPe (and the catalog URL setting), usually given as a file:
    // HIPE_THREAT_FEEDS_FILE=/path/to/threat-feeds.json.
    HIPE_THREAT_FEEDS: optional(threatFeedCatalog),
    // First run (no account yet): "default" adds every source of the catalog, "none" leaves the list empty (the
    // setup screen still offers them).
    HIPE_INIT_THREAT_FEEDS: z.enum(['none', 'default']).default('none'),

    // Sign-in through a trusted reverse proxy that authenticates people itself (Authelia, oauth2-proxy, Traefik with
    // an OIDC plugin…) and passes the username in a header. Only believed from HIPE_TRUSTED_PROXIES; the proxy must
    // remove the same headers from the requests it receives.
    HIPE_AUTH_PROXY_USER_HEADER: optional(headerName),
    HIPE_AUTH_PROXY_GROUPS_HEADER: optional(headerName),
    HIPE_AUTH_PROXY_NAME_HEADER: optional(headerName),

    // Sign-in with an OpenID Connect provider (Keycloak, Authentik, Entra ID, Google…). The provider must allow the
    // redirect URI <HIPE_PUBLIC_URL>/api/v1/auth/oidc/callback.
    HIPE_AUTH_OIDC_ISSUER: optional(
      z.url({ protocol: /^https?$/, message: 'HIPE_AUTH_OIDC_ISSUER must be an http(s) URL' })
    ),
    HIPE_AUTH_OIDC_CLIENT_ID: optional(z.string().min(1)),
    HIPE_AUTH_OIDC_CLIENT_SECRET: optional(z.string().min(1)), // unset: public client (PKCE only)
    HIPE_AUTH_OIDC_SCOPES: z.string().default('openid profile email'),
    HIPE_AUTH_OIDC_USERNAME_CLAIM: z.string().default('preferred_username'),
    HIPE_AUTH_OIDC_GROUPS_CLAIM: z.string().default('groups'),
    HIPE_AUTH_OIDC_LABEL: z.string().max(40).default('SSO'), // sign-in button: "Se connecter avec <label>"

    // Roles of people signed in through an identity provider or a proxy, from their groups (the highest wins).
    // Without a matching group: HIPE_AUTH_DEFAULT_ROLE, or no access when it is unset.
    HIPE_AUTH_ADMIN_GROUPS: nameList,
    HIPE_AUTH_OPERATOR_GROUPS: nameList,
    HIPE_AUTH_VIEWER_GROUPS: nameList,
    HIPE_AUTH_DEFAULT_ROLE: optional(z.enum(ROLES)),
  })
  .refine((e) => (e.HIPE_INIT_ADMIN_USER === undefined) === (e.HIPE_INIT_ADMIN_PASSWORD === undefined), {
    message: 'set both HIPE_INIT_ADMIN_USER and HIPE_INIT_ADMIN_PASSWORD, or neither',
    path: ['HIPE_INIT_ADMIN_USER'],
  })
  .refine((e) => e.HIPE_AUTH_OIDC_ISSUER === undefined || (e.HIPE_AUTH_OIDC_CLIENT_ID && e.HIPE_PUBLIC_URL), {
    message: 'HIPE_AUTH_OIDC_ISSUER needs HIPE_AUTH_OIDC_CLIENT_ID and HIPE_PUBLIC_URL (for the redirect URI)',
    path: ['HIPE_AUTH_OIDC_ISSUER'],
  })
  .refine((e) => e.HIPE_AUTH_PROXY_USER_HEADER === undefined || e.HIPE_TRUSTED_PROXIES.length > 0, {
    message: 'set HIPE_TRUSTED_PROXIES with HIPE_AUTH_PROXY_USER_HEADER: the header is only believed from them',
    path: ['HIPE_AUTH_PROXY_USER_HEADER'],
  })
  .refine(
    (e) =>
      e.HIPE_AUTH_PROXY_USER_HEADER !== undefined ||
      (e.HIPE_AUTH_PROXY_GROUPS_HEADER === undefined && e.HIPE_AUTH_PROXY_NAME_HEADER === undefined),
    {
      message: 'HIPE_AUTH_PROXY_GROUPS_HEADER and _NAME_HEADER need HIPE_AUTH_PROXY_USER_HEADER',
      path: ['HIPE_AUTH_PROXY_USER_HEADER'],
    }
  );

type Env = z.infer<typeof schema>;

export interface Config {
  nodeEnv: Env['NODE_ENV'];
  port: number;
  mongoUri: string;
  redisUrl: string;
  metricsPort: number; // 0 = metrics export disabled by the operator
  trustedProxies: ParsedCidr[];
  secretPassphrase: string | null;
  publicUrl: string | null;
  rootApiKey: string | null;
  initAdmin: { username: string; password: string } | null;
  threatFeedCatalog: ThreatFeedCatalogFile | null; // null: bundled catalog, or the catalog URL setting
  initThreatFeeds: boolean;
  auth: {
    proxy: { userHeader: string; groupsHeader: string | null; nameHeader: string | null } | null;
    oidc: {
      issuer: string;
      clientId: string;
      clientSecret: string | null;
      scopes: string;
      usernameClaim: string;
      groupsClaim: string;
      label: string;
      redirectUri: string;
    } | null;
    roleGroups: Record<Role, string[]>;
    defaultRole: Role | null;
  };
  // Settings forced by the environment (shared/settings.ts); absent keys follow the UI or the default.
  settingOverrides: Partial<Record<SettingKey, unknown>>;
}

export class ConfigError extends Error {
  issues: string[];

  constructor(issues: string[]) {
    super(`Invalid configuration:\n${issues.map((i) => `  - ${i}`).join('\n')}`);
    this.name = 'ConfigError';
    this.issues = issues;
  }
}

// Resolves `<NAME>_FILE` variables into `<NAME>` (a trailing newline in the file is ignored).
export function resolveFileVariables(env: NodeJS.ProcessEnv): Record<string, string | undefined> {
  const resolved: Record<string, string | undefined> = { ...env };
  const issues: string[] = [];
  for (const [key, path] of Object.entries(env)) {
    if (!key.endsWith('_FILE') || !path) continue;
    const name = key.slice(0, -'_FILE'.length);
    if (env[name] !== undefined && env[name] !== '') {
      issues.push(`${name} and ${key} are both set: keep only one`);
      continue;
    }
    try {
      resolved[name] = readFileSync(path, 'utf8').replace(/\r?\n$/, '');
    } catch (err) {
      issues.push(`${key}: cannot read ${path} (${(err as NodeJS.ErrnoException).code ?? 'error'})`);
    }
  }
  if (issues.length > 0) throw new ConfigError(issues);
  return resolved;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const resolved = resolveFileVariables(env);
  const parsed = schema.safeParse(resolved);
  const { overrides: settingOverrides, issues: settingIssues } = readSettingOverrides(resolved);
  if (!parsed.success || settingIssues.length > 0) {
    throw new ConfigError([
      ...(parsed.success ? [] : parsed.error.issues).map((issue) => {
        const name = issue.path.join('.');
        // Cross-variable rules: their message names the variables.
        if (issue.code === 'custom' && /HIPE_[A-Z_]+.*HIPE_[A-Z_]+/.test(issue.message)) return issue.message;
        return resolved[name] === undefined ? `${name} is required` : `${name}: ${issue.message}`;
      }),
      ...settingIssues,
    ]);
  }
  const e = parsed.data;
  return {
    nodeEnv: e.NODE_ENV,
    port: e.HIPE_PORT,
    mongoUri: e.HIPE_MONGO_URI,
    redisUrl: e.HIPE_REDIS_URL,
    metricsPort: e.HIPE_METRICS_PORT,
    trustedProxies: e.HIPE_TRUSTED_PROXIES,
    secretPassphrase: e.HIPE_SECRET_PASSPHRASE || null,
    publicUrl: e.HIPE_PUBLIC_URL ?? null,
    rootApiKey: e.HIPE_ROOT_API_KEY ?? null,
    initAdmin:
      e.HIPE_INIT_ADMIN_USER && e.HIPE_INIT_ADMIN_PASSWORD
        ? { username: e.HIPE_INIT_ADMIN_USER, password: e.HIPE_INIT_ADMIN_PASSWORD }
        : null,
    threatFeedCatalog: e.HIPE_THREAT_FEEDS ?? null,
    initThreatFeeds: e.HIPE_INIT_THREAT_FEEDS === 'default',
    auth: {
      proxy: e.HIPE_AUTH_PROXY_USER_HEADER
        ? {
            userHeader: e.HIPE_AUTH_PROXY_USER_HEADER,
            groupsHeader: e.HIPE_AUTH_PROXY_GROUPS_HEADER ?? null,
            nameHeader: e.HIPE_AUTH_PROXY_NAME_HEADER ?? null,
          }
        : null,
      oidc:
        e.HIPE_AUTH_OIDC_ISSUER && e.HIPE_AUTH_OIDC_CLIENT_ID && e.HIPE_PUBLIC_URL
          ? {
              issuer: e.HIPE_AUTH_OIDC_ISSUER,
              clientId: e.HIPE_AUTH_OIDC_CLIENT_ID,
              clientSecret: e.HIPE_AUTH_OIDC_CLIENT_SECRET ?? null,
              scopes: e.HIPE_AUTH_OIDC_SCOPES,
              usernameClaim: e.HIPE_AUTH_OIDC_USERNAME_CLAIM,
              groupsClaim: e.HIPE_AUTH_OIDC_GROUPS_CLAIM,
              label: e.HIPE_AUTH_OIDC_LABEL,
              redirectUri: `${e.HIPE_PUBLIC_URL}/api/v1/auth/oidc/callback`,
            }
          : null,
      roleGroups: {
        admin: e.HIPE_AUTH_ADMIN_GROUPS,
        operator: e.HIPE_AUTH_OPERATOR_GROUPS,
        viewer: e.HIPE_AUTH_VIEWER_GROUPS,
      },
      defaultRole: e.HIPE_AUTH_DEFAULT_ROLE ?? null,
    },
    settingOverrides,
  };
}

// Settings given in the environment. An empty value is "not set", except for a schedule ("not scheduled") and a URL
// ("none").
function readSettingOverrides(resolved: Record<string, string | undefined>): {
  overrides: Partial<Record<SettingKey, unknown>>;
  issues: string[];
} {
  const overrides: Partial<Record<SettingKey, unknown>> = {};
  const issues: string[] = [];
  for (const key of SETTING_KEYS) {
    const { env, input } = SETTINGS[key];
    const raw = resolved[env];
    if (raw === undefined || (raw === '' && input.kind !== 'cron' && input.kind !== 'url')) continue;
    const parsed = parseSettingFromEnv(key, raw);
    if (parsed.success) overrides[key] = parsed.data;
    else issues.push(`${env}: ${parsed.error.issues[0]?.message ?? 'invalid value'}`);
  }
  return { overrides, issues };
}

let current: Config | null = null;

// Loaded on first access and then cached for the life of the process.
export function getConfig(): Config {
  current ??= loadConfig();
  return current;
}

// Tests only: forget the cached configuration so that the next access re-reads process.env.
export function _resetConfigForTests(): void {
  current = null;
}
