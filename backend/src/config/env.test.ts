import { mkdtempSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { ConfigError, loadConfig } from './env.ts';

const minimal = {
  HIPE_MONGO_URI: 'mongodb://mongo:27017/hipe',
  HIPE_REDIS_URL: 'redis://redis:6379',
  HIPE_ROOT_API_KEY: 'a-real-root-key-0123456789',
};

function issuesOf(env: NodeJS.ProcessEnv): string[] {
  try {
    loadConfig(env);
  } catch (err) {
    if (err instanceof ConfigError) return err.issues;
    throw err;
  }
  throw new Error('expected a ConfigError');
}

function secretFile(content: string): string {
  const file = path.join(mkdtempSync(path.join(os.tmpdir(), 'hipe-env-')), 'secret');
  writeFileSync(file, content);
  return file;
}

describe('loadConfig', () => {
  test('applies defaults around the required variables', () => {
    const config = loadConfig(minimal);
    expect(config).toMatchObject({
      nodeEnv: 'production',
      port: 3000,
      mongoUri: minimal.HIPE_MONGO_URI,
      redisUrl: minimal.HIPE_REDIS_URL,
      metricsPort: 9102,
      secretPassphrase: null,
      settingOverrides: {}, // no setting forced: they follow the UI or their default
    });
  });

  test('the root key, the public URL and the first administrator are optional; blank counts as unset', () => {
    const { HIPE_ROOT_API_KEY: _ignored, ...withoutRoot } = minimal;
    expect(loadConfig({ ...withoutRoot, HIPE_PUBLIC_URL: '' })).toMatchObject({
      rootApiKey: null,
      publicUrl: null,
      initAdmin: null,
    });
    expect(loadConfig({ ...minimal, HIPE_ROOT_API_KEY: '' }).rootApiKey).toBeNull();
    expect(loadConfig({ ...minimal, HIPE_PUBLIC_URL: 'https://hipe.example.org/' }).publicUrl).toBe(
      'https://hipe.example.org'
    );
    expect(issuesOf({ ...minimal, HIPE_PUBLIC_URL: 'ftp://x' })[0]).toMatch(/http\(s\) URL/);
  });

  test('the first administrator needs both a name and a long enough password', () => {
    expect(
      loadConfig({ ...minimal, HIPE_INIT_ADMIN_USER: 'admin', HIPE_INIT_ADMIN_PASSWORD: 'a-long-password-1' }).initAdmin
    ).toEqual({ username: 'admin', password: 'a-long-password-1' });
    expect(issuesOf({ ...minimal, HIPE_INIT_ADMIN_USER: 'admin' })).toEqual([
      'set both HIPE_INIT_ADMIN_USER and HIPE_INIT_ADMIN_PASSWORD, or neither',
    ]);
    expect(issuesOf({ ...minimal, HIPE_INIT_ADMIN_USER: 'admin', HIPE_INIT_ADMIN_PASSWORD: 'short' })[0]).toMatch(
      /at least 12/
    );
  });

  test('proxy sign-in needs trusted proxies, and its optional headers need the user header', () => {
    const proxy = { ...minimal, HIPE_AUTH_PROXY_USER_HEADER: 'Remote-User' };
    expect(issuesOf(proxy)).toEqual([
      'set HIPE_TRUSTED_PROXIES with HIPE_AUTH_PROXY_USER_HEADER: the header is only believed from them',
    ]);
    expect(
      loadConfig({ ...proxy, HIPE_TRUSTED_PROXIES: '10.0.0.1', HIPE_AUTH_ADMIN_GROUPS: 'admins, ops ' }).auth
    ).toEqual({
      proxy: { userHeader: 'remote-user', groupsHeader: null, nameHeader: null },
      oidc: null,
      roleGroups: { admin: ['admins', 'ops'], operator: [], viewer: [] },
      defaultRole: null,
    });
    expect(issuesOf({ ...minimal, HIPE_AUTH_PROXY_GROUPS_HEADER: 'Remote-Groups' })).toEqual([
      'HIPE_AUTH_PROXY_GROUPS_HEADER and _NAME_HEADER need HIPE_AUTH_PROXY_USER_HEADER',
    ]);
    expect(issuesOf({ ...minimal, HIPE_AUTH_DEFAULT_ROLE: 'root' })[0]).toMatch(/^HIPE_AUTH_DEFAULT_ROLE:/);
  });

  test('OIDC needs a client id and the public URL, from which the redirect URI is built', () => {
    const issuer = { ...minimal, HIPE_AUTH_OIDC_ISSUER: 'https://sso.example.org/realms/main' };
    expect(issuesOf(issuer)).toEqual([
      'HIPE_AUTH_OIDC_ISSUER needs HIPE_AUTH_OIDC_CLIENT_ID and HIPE_PUBLIC_URL (for the redirect URI)',
    ]);
    const oidc = loadConfig({
      ...issuer,
      HIPE_AUTH_OIDC_CLIENT_ID: 'hipe',
      HIPE_PUBLIC_URL: 'https://hipe.example.org/',
    }).auth.oidc;
    expect(oidc).toMatchObject({
      clientSecret: null,
      scopes: 'openid profile email',
      usernameClaim: 'preferred_username',
      groupsClaim: 'groups',
      redirectUri: 'https://hipe.example.org/api/v1/auth/oidc/callback',
    });
  });

  test('reports every missing required variable at once', () => {
    expect(issuesOf({})).toEqual(['HIPE_MONGO_URI is required', 'HIPE_REDIS_URL is required']);
  });

  test('coerces numbers and validates their range', () => {
    expect(loadConfig({ ...minimal, HIPE_PORT: '8080', HIPE_METRICS_PORT: '0' })).toMatchObject({
      port: 8080,
      metricsPort: 0,
    });
    expect(issuesOf({ ...minimal, HIPE_PORT: '70000' })[0]).toMatch(/^HIPE_PORT:/);
    expect(issuesOf({ ...minimal, HIPE_SETTING_THREAT_FEEDS_TTL_HOURS: 'abc' })[0]).toMatch(
      /^HIPE_SETTING_THREAT_FEEDS_TTL_HOURS:/
    );
  });

  test('parses the trusted proxies and rejects invalid ones', () => {
    const config = loadConfig({ ...minimal, HIPE_TRUSTED_PROXIES: '10.20.0.0/24, 10.0.0.5' });
    expect(config.trustedProxies.map((p) => p.cidr)).toEqual(['10.20.0.0/24', '10.0.0.5/32']);
    expect(loadConfig(minimal).trustedProxies).toEqual([]);
    expect(issuesOf({ ...minimal, HIPE_TRUSTED_PROXIES: '10.20.0.0/24, traefik' })[0]).toMatch(
      /invalid IP or CIDR "traefik"/
    );
  });

  test('validates URI schemes', () => {
    expect(issuesOf({ ...minimal, HIPE_MONGO_URI: 'http://mongo' })[0]).toMatch(/mongodb:\/\//);
    expect(loadConfig({ ...minimal, HIPE_REDIS_URL: 'rediss://user:pw@redis:6380' }).redisUrl).toBe(
      'rediss://user:pw@redis:6380'
    );
  });

  test('refuses example values and short secrets', () => {
    expect(issuesOf({ ...minimal, HIPE_ROOT_API_KEY: 'change_me_in_production' })[0]).toMatch(/example value/);
    expect(issuesOf({ ...minimal, HIPE_ROOT_API_KEY: 'short' })[0]).toMatch(/at least 16/);
    expect(issuesOf({ ...minimal, HIPE_ROOT_API_KEY: 'changeme-0123456789' })[0]).toMatch(/example value/);
  });

  test('settings forced by the environment: an empty schedule means "not scheduled", other empty values "unset"', () => {
    const config = loadConfig({
      ...minimal,
      HIPE_SETTING_SUPERNET_SCHEDULE: '',
      HIPE_SETTING_BULK_MAX_ENTRIES: '',
      HIPE_SETTING_RETENTION_HUMAN_DAYS: '30',
      HIPE_SETTING_ALLOWED_PRIVATE_HOSTS: 'crowdsec.lan, 10.0.0.0/24',
      HIPE_LOG_LEVEL: 'debug',
      HIPE_SETTING_FORWARD_AUTH_DENIAL_LOG: 'off',
    });
    expect(config.settingOverrides).toEqual({
      'jobs.supernetSchedule': '',
      'retention.humanDays': 30,
      'network.allowedPrivateHosts': ['crowdsec.lan', '10.0.0.0/24'],
      'observability.logLevel': 'debug',
      'observability.forwardAuthDenialLog': false,
    });
    expect(issuesOf({ ...minimal, HIPE_SETTING_FORWARD_AUTH_DENIAL_LOG: 'maybe' })[0]).toMatch(
      /^HIPE_SETTING_FORWARD_AUTH_DENIAL_LOG:/
    );
  });

  test('an invalid setting in the environment stops the startup', () => {
    expect(issuesOf({ ...minimal, HIPE_SETTING_THREAT_FEEDS_TTL_HOURS: '0', HIPE_LOG_LEVEL: 'loud' })).toEqual([
      expect.stringMatching(/^HIPE_SETTING_THREAT_FEEDS_TTL_HOURS:/),
      expect.stringMatching(/^HIPE_LOG_LEVEL:/),
    ]);
  });

  test('reads <NAME>_FILE variables, ignoring the trailing newline', () => {
    const config = loadConfig({
      ...minimal,
      HIPE_ROOT_API_KEY: undefined,
      HIPE_ROOT_API_KEY_FILE: secretFile('root-key-from-a-file-0123\n'),
      HIPE_SECRET_PASSPHRASE_FILE: secretFile('a long vault passphrase'),
    });
    expect(config.rootApiKey).toBe('root-key-from-a-file-0123');
    expect(config.secretPassphrase).toBe('a long vault passphrase');
  });

  test('refuses a variable set both directly and through a file, or an unreadable file', () => {
    expect(issuesOf({ ...minimal, HIPE_ROOT_API_KEY_FILE: secretFile('another-root-key-0123456') })).toEqual([
      'HIPE_ROOT_API_KEY and HIPE_ROOT_API_KEY_FILE are both set: keep only one',
    ]);
    expect(issuesOf({ ...minimal, HIPE_SECRET_PASSPHRASE_FILE: '/nonexistent/secret' })[0]).toMatch(
      /^HIPE_SECRET_PASSPHRASE_FILE: cannot read/
    );
  });
  test('reads a threat feed catalog from HIPE_THREAT_FEEDS or its _FILE variant', () => {
    const catalog = {
      version: 1,
      sources: [{ name: 'internal', url: 'https://feeds.example/bad.txt', format: 'plain', category: 'scanner' }],
    };
    expect(loadConfig(minimal)).toMatchObject({ threatFeedCatalog: null, initThreatFeeds: false });
    const config = loadConfig({
      ...minimal,
      HIPE_THREAT_FEEDS_FILE: secretFile(JSON.stringify(catalog)),
      HIPE_INIT_THREAT_FEEDS: 'default',
    });
    expect(config).toMatchObject({ threatFeedCatalog: catalog, initThreatFeeds: true });

    expect(issuesOf({ ...minimal, HIPE_THREAT_FEEDS: '{nope' })).toEqual(['HIPE_THREAT_FEEDS: not valid JSON']);
    const duplicate = { version: 1, sources: [catalog.sources[0], catalog.sources[0]] };
    expect(issuesOf({ ...minimal, HIPE_THREAT_FEEDS: JSON.stringify(duplicate) })).toEqual([
      'HIPE_THREAT_FEEDS: sources: source names must be unique',
    ]);
    // The operator's own file is strict: an unknown format is a mistake, not a newer catalog.
    const unknownFormat = { version: 1, sources: [{ ...catalog.sources[0], format: 'csv' }] };
    expect(issuesOf({ ...minimal, HIPE_THREAT_FEEDS: JSON.stringify(unknownFormat) })[0]).toMatch(
      /^HIPE_THREAT_FEEDS: sources\.0\.format: /
    );
    expect(issuesOf({ ...minimal, HIPE_INIT_THREAT_FEEDS: 'all' })[0]).toMatch(/^HIPE_INIT_THREAT_FEEDS: /);
  });
  test('an empty catalog URL in the environment turns the remote catalog off', () => {
    expect(loadConfig({ ...minimal, HIPE_SETTING_THREAT_FEED_CATALOG_URL: '' }).settingOverrides).toEqual({
      'network.threatFeedCatalogUrl': '',
    });
    expect(issuesOf({ ...minimal, HIPE_SETTING_THREAT_FEED_CATALOG_URL: 'http://catalog.example/x.json' })).toEqual([
      'HIPE_SETTING_THREAT_FEED_CATALOG_URL: settings.invalidHttpsUrl',
    ]);
  });
});
