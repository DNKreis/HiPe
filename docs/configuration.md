# Configuration

HiPe has two layers of configuration:

- **Environment variables** for what the process needs before it can start: where its databases are, its secrets,
  how people sign in. They are validated at startup; a mistake stops the process with a message naming the variable.
- **In-app settings**, changed by an administrator on the Settings page: schedules, retention, limits. They are stored
  in MongoDB, apply to every replica without a restart, and are recorded in the audit journal.

Every variable accepts a `<NAME>_FILE` variant holding the path of a file that contains the value (Docker, Kubernetes
or Nomad secrets). A trailing newline in the file is ignored. Setting both forms is an error.

## Environment variables

### Required

| Variable         | Description                                                                                                     |
| ---------------- | --------------------------------------------------------------------------------------------------------------- |
| `HIPE_MONGO_URI` | MongoDB connection string (`mongodb://` or `mongodb+srv://`). MongoDB 8 is tested.                              |
| `HIPE_REDIS_URL` | Redis URL (`redis://` or `rediss://`). Redis 8 is tested. Holds sessions, the lookup cache, locks and counters. |

### Recommended

| Variable                 | Default | Description                                                                                                                                                                                                                                                                                                                           |
| ------------------------ | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HIPE_PUBLIC_URL`        |         | Address people use to reach HiPe, e.g. `https://hipe.example.org`. Marks the session cookie `Secure` when https; required for OpenID Connect.                                                                                                                                                                                         |
| `HIPE_TRUSTED_PROXIES`   |         | Comma-separated IPs or CIDRs of the reverse proxies in front of HiPe. Only their `X-Forwarded-For` / `X-Forwarded-Proto` headers are believed. **Required for forward authentication behind a proxy**: without it, HiPe sees the proxy address as the client.                                                                         |
| `HIPE_SECRET_PASSPHRASE` |         | Passphrase of the secret vault that encrypts the CrowdSec credentials (16 characters at least). Without it the vault stays locked and CrowdSec instances cannot store credentials; once secrets exist, HiPe refuses to start without it. Change it from the API (`POST /api/v1/secrets/rotate-passphrase`), then update the variable. |

### Server

| Variable            | Default | Description                                                                                                                 |
| ------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------- |
| `HIPE_PORT`         | `3000`  | Port of the web UI and the API.                                                                                             |
| `HIPE_METRICS_PORT` | `9102`  | Port of the Prometheus export, when an administrator enables it. `0` disables the export for good (the UI shows it locked). |

### First administrator

| Variable                                           | Description                                                                                                                                                                                                               |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HIPE_INIT_ADMIN_USER`, `HIPE_INIT_ADMIN_PASSWORD` | Create this local administrator at startup when no account exists yet (both or neither; password of 12 characters at least). Without them, HiPe writes a one-time setup code to its logs and the first visit asks for it. |
| `HIPE_INIT_THREAT_FEEDS`                           | `default` adds every source of the threat feed catalog at startup while no account exists yet; `none` (default) leaves the list empty. The setup screen offers the same choice.                                           |
| `HIPE_ROOT_API_KEY`                                | Break-glass API key with every permission (16 characters at least). Optional: scripts should use API credentials, created in the UI.                                                                                      |

### Threat feed catalog

| Variable                                                               | Description                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HIPE_THREAT_FEEDS_FILE` (or `HIPE_THREAT_FEEDS` with the JSON itself) | Catalog replacing the one bundled with HiPe and the catalog URL setting. Same format as [`shared/catalog/threat-feeds.json`](../shared/catalog/threat-feeds.json): `{"version": 1, "revision"?, "sources": [{"name", "url", "format", "commentPrefix"?, "category", "list"?, "description"?, "minHipeVersion"?}]}`. Checked at startup: every source must be usable by this HiPe version. |

The catalog only offers sources: nothing is added without an administrator (setup screen, **Catalog** button of the
Threat feeds page) or `HIPE_INIT_THREAT_FEEDS=default`. A newer catalog never changes a source already added: when its
URL, format, category or list differ, the source is flagged "update available" and the administrator applies it.
The catalog is maintained at [hipe-threat-feeds](https://github.com/DNKreis/hipe-threat-feeds); each HiPe release
bundles a copy of it, used offline or when the repository cannot be reached.

Catalog versions: `version` is the structure of the file; a breaking change gets a new version, published at a new
path of the repository (`v1/`, `v2/`…), and each HiPe release reads the path of the version it knows. Within a version,
a downloaded catalog may list sources made for a newer HiPe (unknown format, category or list, or `minHipeVersion`
above the running version): they are shown as needing a newer version and cannot be added, the other sources stay
usable. `revision` (a date) tells which state of the content is shown.

### Sign-in with OpenID Connect

| Variable                        | Default                | Description                                                                                                                                                                                           |
| ------------------------------- | ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HIPE_AUTH_OIDC_ISSUER`         |                        | Issuer URL of the provider (Keycloak, Authentik, Entra ID, Google…). Needs `HIPE_AUTH_OIDC_CLIENT_ID` and `HIPE_PUBLIC_URL`. Register the redirect URI `<HIPE_PUBLIC_URL>/api/v1/auth/oidc/callback`. |
| `HIPE_AUTH_OIDC_CLIENT_ID`      |                        | Client id.                                                                                                                                                                                            |
| `HIPE_AUTH_OIDC_CLIENT_SECRET`  |                        | Client secret; leave unset for a public client (PKCE only).                                                                                                                                           |
| `HIPE_AUTH_OIDC_SCOPES`         | `openid profile email` | Requested scopes.                                                                                                                                                                                     |
| `HIPE_AUTH_OIDC_USERNAME_CLAIM` | `preferred_username`   | Claim used as the username.                                                                                                                                                                           |
| `HIPE_AUTH_OIDC_GROUPS_CLAIM`   | `groups`               | Claim holding the groups (for the roles below).                                                                                                                                                       |
| `HIPE_AUTH_OIDC_LABEL`          | `SSO`                  | Label of the sign-in button.                                                                                                                                                                          |

### Sign-in through an authenticating reverse proxy

For proxies that authenticate people themselves (Authelia, oauth2-proxy, Traefik with an OIDC plugin…) and pass the
user in headers. The headers are only believed from `HIPE_TRUSTED_PROXIES`, and the proxy must strip them from the
requests it receives.

| Variable                        | Description                                                                   |
| ------------------------------- | ----------------------------------------------------------------------------- |
| `HIPE_AUTH_PROXY_USER_HEADER`   | Header holding the username, e.g. `Remote-User`. Enables this sign-in method. |
| `HIPE_AUTH_PROXY_GROUPS_HEADER` | Header holding comma-separated groups, e.g. `Remote-Groups`.                  |
| `HIPE_AUTH_PROXY_NAME_HEADER`   | Header holding the display name, e.g. `Remote-Name`.                          |

### Roles from groups

For people signed in through OpenID Connect or a proxy. The highest matching role wins.

| Variable                    | Description                                                                                          |
| --------------------------- | ---------------------------------------------------------------------------------------------------- |
| `HIPE_AUTH_ADMIN_GROUPS`    | Comma-separated groups that get the `admin` role.                                                    |
| `HIPE_AUTH_OPERATOR_GROUPS` | Groups that get the `operator` role.                                                                 |
| `HIPE_AUTH_VIEWER_GROUPS`   | Groups that get the `viewer` role.                                                                   |
| `HIPE_AUTH_DEFAULT_ROLE`    | Role of people in none of these groups (`viewer`, `operator` or `admin`). Unset: they get no access. |

An external identity never takes over a local account with the same username.

## In-app settings

Changed on the Settings page (administrators), or through `GET`/`PUT /api/v1/settings`. They can be exported and
imported as JSON. Setting the environment variable of a setting **forces** its value and locks the field in the UI,
which suits deployments managed as code.

| Setting                         | Variable                                           | Default                                                           | Description                                                                                                                                                                                                                                                                                                                       |
| ------------------------------- | -------------------------------------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Threat feed schedule            | `HIPE_SETTING_THREAT_FEEDS_SCHEDULE`               | `0 */6 * * *`                                                     | Cron expression; empty = not scheduled.                                                                                                                                                                                                                                                                                           |
| Supernetting schedule           | `HIPE_SETTING_SUPERNET_SCHEDULE`                   | `0 3 * * *`                                                       |                                                                                                                                                                                                                                                                                                                                   |
| Retention purge schedule        | `HIPE_SETTING_RETENTION_SCHEDULE`                  | `0 4 * * *`                                                       |                                                                                                                                                                                                                                                                                                                                   |
| GeoIP lists schedule            | `HIPE_SETTING_GEOIP_SCHEDULE`                      | (none)                                                            | Off by default (about 50 MB downloaded per run); e.g. `30 2 * * *`.                                                                                                                                                                                                                                                               |
| Threat feed entry lifetime      | `HIPE_SETTING_THREAT_FEEDS_TTL_HOURS`              | `24`                                                              | An address no longer listed by its feed expires after this delay.                                                                                                                                                                                                                                                                 |
| CrowdSec full resynchronisation | `HIPE_SETTING_CROWDSEC_FULL_RESYNC_SECONDS`        | `600`                                                             | Interval between full reconciliations of each instance.                                                                                                                                                                                                                                                                           |
| History of human actions        | `HIPE_SETTING_RETENTION_HUMAN_DAYS`                | `365`                                                             | Days kept; `0` = forever.                                                                                                                                                                                                                                                                                                         |
| History of automated actions    | `HIPE_SETTING_RETENTION_AUTOMATED_DAYS`            | `90`                                                              | Connectors and jobs.                                                                                                                                                                                                                                                                                                              |
| Audit journal                   | `HIPE_SETTING_RETENTION_AUDIT_DAYS`                | `365`                                                             |                                                                                                                                                                                                                                                                                                                                   |
| Job run reports                 | `HIPE_SETTING_RETENTION_JOB_REPORTS_DAYS`          | `90`                                                              |                                                                                                                                                                                                                                                                                                                                   |
| Refused addresses               | `HIPE_SETTING_RETENTION_FORWARD_AUTH_DENIALS_DAYS` | `30`                                                              | An address not refused again for this long leaves the journal of refused access.                                                                                                                                                                                                                                                  |
| Allowed private hosts           | `HIPE_SETTING_ALLOWED_PRIVATE_HOSTS`               | (none)                                                            | Private host names, IPs or CIDRs that threat feeds and CrowdSec instances may reach (outbound calls to private addresses are refused otherwise). Comma-separated in the variable.                                                                                                                                                 |
| Threat feed catalog URL         | `HIPE_SETTING_THREAT_FEED_CATALOG_URL`             | [hipe-threat-feeds](https://github.com/DNKreis/hipe-threat-feeds) | HTTPS address of a catalog file, read at most once an hour and only when an administrator opens the catalog (through the outbound guard). Empty (also in the variable): only the copy bundled with HiPe, no outgoing request; that copy is also shown when the file cannot be read. Ignored when `HIPE_THREAT_FEEDS_FILE` is set. |
| GeoIP groups                    | `HIPE_SETTING_GEOIP_GROUPS`                        | (none)                                                            | Named groups, `name=expression` separated by `;` in the variable, e.g. `west=FR+BE+NL; no_ru=ALL-RU`. Names: lowercase letters, digits, `_`.                                                                                                                                                                                      |
| Lookup cache lifetime           | `HIPE_SETTING_LOOKUP_CACHE_TTL_SECONDS`            | `60`                                                              |                                                                                                                                                                                                                                                                                                                                   |
| Bulk operation limit            | `HIPE_SETTING_BULK_MAX_ENTRIES`                    | `5000`                                                            | Entries changed by one bulk request at most.                                                                                                                                                                                                                                                                                      |
| Firewall feed page size         | `HIPE_SETTING_FIREWALL_FEED_MAX_LINES`             | `100000`                                                          | Lines per firewall feed response at most.                                                                                                                                                                                                                                                                                         |
| Log level                       | `HIPE_LOG_LEVEL`                                   | `info`                                                            | `error`, `warn`, `info` or `debug` (`debug` also logs allowed forward-auth requests).                                                                                                                                                                                                                                             |
| Journal of refused access       | `HIPE_SETTING_FORWARD_AUTH_DENIAL_LOG`             | `true`                                                            | Records each address refused by forward-auth (attempts, reasons, hosts and paths targeted) for the Refused access page. `true` / `false`.                                                                                                                                                                                         |

## Logs

JSON on stdout, one line per event. Each domain event has a stable snake_case `event` field
(`forward_auth_deny`, `threat_feed_sync`, `supernet_run`, `job_done`…) with its details in separate fields.
Secrets, tokens and authentication headers are never logged.
