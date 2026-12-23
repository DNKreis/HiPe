# Architecture

HiPe is one Node.js process that serves an Express API and the built React UI on the same origin, backed by MongoDB
(state) and Redis (cache, sessions, coordination). Several replicas can run side by side.

```
                 ┌────────────── HiPe (one image, N replicas) ──────────────┐
 browser ──────► │  web UI (static)   /api/v1 (Express)   /metrics (own port)│
 reverse proxy ─►│        forward-auth · firewall feed · lookup              │
 firewall ──────►│  scheduler: supernet · threat feeds · retention           │
                 │  CrowdSec workers (one per active instance)               │
                 └───────────────┬────────────────────────────┬─────────────┘
                                 │                            │
                             MongoDB 8                    Redis 8
                 entries, history, audit, users,   lookup cache, sessions, locks,
                 credentials, settings, reports    settings pub/sub, counters
```

## Repository

| Path              | Contents                                                                                                                        |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `backend/`        | API and jobs. Node.js 26 runs the TypeScript sources directly (type stripping, ESM): no build step.                             |
| `frontend/`       | React 19 UI, built by Vite and served by the backend.                                                                           |
| `shared/`         | Constants, zod schemas, settings registry, IP utilities: imported by both sides as `@hipe/shared`.                              |
| `crowdsec-relay/` | Optional relay deployed next to a CrowdSec LAPI: writes allowlists through `cscli` (the LAPI cannot). Own image, no dependency. |
| `infra/`          | Docker Compose files and the environment example.                                                                               |
| `Dockerfile`      | Builds the UI, installs production dependencies, runs the backend as the `node` user.                                           |

### Backend

| Directory               | Role                                                                                                                  |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `server.ts`, `start.ts` | Validate the configuration, connect, run migrations, start the server, jobs and workers; graceful shutdown.           |
| `config/`               | Environment (`env.ts`, the only reader of `process.env`), logger, Redis client, metric definitions.                   |
| `http/`                 | `ApiRouter` (route declarations with schemas and permissions), OpenAPI generation, static UI serving.                 |
| `routes/`               | One file per area: declares its routes, validates through the shared schemas, calls services.                         |
| `services/`             | Domain logic: IP entries, bulk operations, supernetting, threat feeds, GeoIP lists, CrowdSec, settings, audit, vault. |
| `auth/`                 | Actors, sessions, passwords (argon2id), OpenID Connect, proxy headers, role mapping, login throttling.                |
| `middleware/`           | Authentication and permission checks, client IP from trusted proxies, rate limits.                                    |
| `models/`               | Mongoose models.                                                                                                      |
| `scheduler/`, `jobs/`   | Cron scheduler with Redis locks; the job definitions.                                                                 |
| `migrations/`           | Data migrations, applied once at startup.                                                                             |

### Frontend

`app/` (shell, routes), `features/<page>/` (one directory per page: Overview, IP addresses, Threat feeds, CrowdSec,
Access, Audit journal, Settings), `api/` (typed calls), `hooks/` (TanStack Query), `components/` (UI kit on Base UI,
forms with react-hook-form + zod), `i18n/` (English and French, with a parity test). Each page is its own chunk.

## Key decisions

**Everything is a CIDR.** A single address is a `/32` or `/128`; there is no separate "single IP" type. The bounds of
each range are stored as zero-padded decimal strings (10 digits for IPv4, 39 for IPv6), so MongoDB can compare them
lexicographically (`$lte` / `$gte`) and find the ranges covering an address with an index. IPv6 is stored in RFC 5952
form. Overlaps are allowed; a lookup returns the most specific active range (longest prefix match).

**One write path.** Every change to IP entries, from the API, the jobs or the connectors, goes through
`services/ip.service.ts`, which writes the history line and invalidates the cache. Connector-managed entries carry
**origins** (connector instance and decision id); an entry without origin is manual and connectors never modify it.

**Cache by version.** Lookups are cached in Redis under a global version number that every write increments: one
increment invalidates every cached answer, which per-address invalidation could not do with ranges.

**One schema, everywhere.** The zod schemas in `shared/schemas/` are the single definition of each request and
response: TypeScript types, backend validation, UI forms and the OpenAPI document all derive from them.

**Errors are data.** Expected errors are `AppError`s with a stable `code` and are sent as RFC 9457 problem documents;
the UI translates the code. Anything else is logged and answered as a generic 500.

**Who did it.** Every request resolves to an **actor** (person, API credential, root key, job or connector). Services
take the actor explicitly; the entry history and the audit journal record it. Human and automated history have
separate retention periods.

**Configuration in two layers.** The environment holds what is needed to start (validated once, `_FILE` variants for
secrets). Everything else is an in-app setting declared in `shared/settings.ts` (schema, default, environment
override); saved values live in MongoDB and are pushed to every replica through Redis pub/sub. An environment value
locks the setting in the UI.

**Replicas.** Scheduled jobs claim each tick in Redis, so one replica runs it; a "running" lock prevents overlaps
between scheduled and manual runs. Each CrowdSec instance is synchronised by one replica at a time, under a lock.
Migrations run under a lock too. Sessions and rate-limit counters live in Redis.

**Outbound calls are guarded.** Threat feed and CrowdSec URLs are typed by administrators: outbound requests refuse
reserved and private addresses (unless allowed by a setting), check the address actually connected to (DNS rebinding),
follow no redirect, and bound time and size.

**Secrets at rest.** CrowdSec credentials are encrypted with AES-256-GCM by a data key, itself wrapped by a key derived
from `HIPE_SECRET_PASSPHRASE` (scrypt). Each value is bound to its instance and field (additional authenticated data).
API credentials and the root key are compared in constant time; only hashes of credentials are stored.

## Jobs

| Job          | Default schedule | What it does                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------ | ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Supernetting | daily 03:00      | Merges active entries of the same list and IP version that exactly fill a parent block (never a partial merge that would widen coverage). Skips RFC 1918 ranges and connector entries. Threat feed entries are merged within their own feed only: the parent stays an entry of that feed and its synchronisation keeps refreshing it. The parent is created before the children are deleted, so coverage never drops. |
| Threat feeds | every 6 hours    | Fetches each active source, creates missing entries, refreshes the expiry of those still listed.                                                                                                                                                                                                                                                                                                                      |
| Retention    | daily 04:00      | Deletes history, audit events and job reports older than their retention period.                                                                                                                                                                                                                                                                                                                                      |
| GeoIP lists  | off (opt-in)     | Downloads the five RIR delegation files (skipped when their MD5 is unchanged), rebuilds one document per country as a new generation, then switches to it: readers never see a partial dataset. Never touches IP entries.                                                                                                                                                                                             |
| CrowdSec     | continuous       | One worker per active instance polls the decision stream (deltas), with a periodic full reconciliation.                                                                                                                                                                                                                                                                                                               |

Each run writes a report (outcome, figures, detailed lines) shown in the Audit journal page, and updates the job
metrics.

## Security model

- Fail-closed forward authentication: only an active whitelist entry lets a client through.
- People: local accounts (argon2id, login throttling per account and per address), OpenID Connect (code flow with
  PKCE), or headers from a trusted authenticating proxy. Sessions are HttpOnly cookies (`__Host-` prefix over HTTPS,
  12 h idle, 7 days at most); state-changing browser requests from another site are refused.
- Machines: scoped API credentials, revocable, optionally expiring.
- `X-Forwarded-*` headers are only read from `HIPE_TRUSTED_PROXIES`.
- Strict Content Security Policy for the UI (same-origin scripts only).
- Logs and metrics never carry secrets; metric labels never carry IP addresses.
