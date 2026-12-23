# HiPe: Hub for IP Evaluation

HiPe keeps lists of IP addresses and ranges (whitelist, blacklist, greylist) and serves them to the systems that
enforce them: firewalls, reverse proxies, scripts. It is a source of truth with a web UI, an API, an audit trail and
connectors that fill the lists for you.

## Features

- **Three lists of CIDRs** (IPv4 and IPv6). A single address is a `/32` or `/128`; overlapping ranges are resolved by
  longest prefix match. Entries can expire, carry categories and notes, and keep a full change history.
- **Search and check**: every search box takes an address or a CIDR and finds the entries (or CrowdSec decisions,
  or refused addresses) whose range overlaps it; the overview's check card tells which entry covers an address or a
  range and lets you add it to a list when nothing does.
- **Integrations**
  - reverse-proxy forward authentication (Traefik `forwardAuth`, nginx `auth_request`…): only whitelisted clients get
    through; refused addresses are journaled (attempts, reasons, hosts and paths targeted);
  - plain-text firewall feed, one CIDR per line, for firewalls that import external block lists;
  - lookup API for scripts and applications;
  - Prometheus metrics on a separate port.
- **Connectors**
  - public threat feeds (Feodo Tracker, URLhaus, Blocklist.de, FireHOL, Emerging Threats, Spamhaus DROP, or your own),
    picked from a versioned catalog ([hipe-threat-feeds](https://github.com/DNKreis/hipe-threat-feeds), a bundled copy,
    or your own file or URL) and synchronised on a schedule;
  - GeoIP lists: CIDRs by country, unions and exclusions (`FR+BE+NL`, `ALL-RU-CN`) and groups, from the five
    Regional Internet Registries (opt-in daily sync), optionally refined by the IPinfo Lite, IPLocate and IP2Location LITE add-ons (weighted vote where they disagree);
  - CrowdSec: decisions of one or more LAPIs imported into the blacklist, whitelisted addresses cleaned from CrowdSec,
    manual ban / unblock on HiPe and CrowdSec at once, CrowdSec allowlists listed and edited (through an optional
    [relay](crowdsec-relay/README.md)).
- **Supernetting**: a nightly job merges adjacent entries into their exact parent block, never widening coverage.
- **People and access**: local accounts, OpenID Connect, or a trusted authenticating proxy; roles viewer / operator /
  admin; scoped API credentials for machines; an audit journal of every administrative action.
- **Operations**: in-app settings with hot reload across replicas, retention purge, job run reports, one Docker image.

## Quick start

Requirements: Docker with Docker Compose.

```bash
cd infra
cp .env.example .env
```

Fill in `.env`: `MONGO_PASS` (and the same password in `HIPE_MONGO_URI`) and `HIPE_SECRET_PASSPHRASE` at least. HiPe
refuses to start while a secret still holds an example value; generate them, e.g. with `openssl rand -hex 32`.

```bash
docker compose up -d
docker compose logs hipe    # without HIPE_INIT_ADMIN_*, the first-run setup code is printed here
```

Open http://localhost:3000 and create the first administrator. For anything beyond a local test, put a TLS reverse
proxy in front and set `HIPE_PUBLIC_URL` and `HIPE_TRUSTED_PROXIES`.

The image is `ghcr.io/dnkreis/hipe` (amd64 and arm64). It runs as a non-root user, listens on port 3000 (UI and API)
and 9102 (Prometheus, when enabled), and needs MongoDB 8 or 9 and Redis 8.

## Documentation

- [Configuration](docs/configuration.md): environment variables and in-app settings.
- [Integrations](docs/integrations.md): forward authentication, firewall feed, lookup, Prometheus, CrowdSec.
- [GeoIP lists](docs/geoip.md): design and decisions of the country-based lists.
- [HTTP API](docs/API.md): authentication, errors, conventions. The full reference is served by every instance at
  `/api/v1/docs` (OpenAPI 3.1, also at `/api/v1/openapi.json`).
- [Architecture](ARCHITECTURE.md): how the code is organised and why.
- [Security](SECURITY.md): how to report a vulnerability, and a deployment checklist.

## Development

Requirements: Node.js 26, Docker (for MongoDB and Redis, and for the integration tests).

```bash
npm ci
docker compose -f infra/docker-compose.dev.yml up -d   # MongoDB and Redis on localhost
cp backend/.env.example backend/.env
npm run dev:backend                                    # API on http://localhost:3000
npm run dev:frontend                                   # UI on http://localhost:5173, /api proxied to the backend
```

| Command             | What it does                                                                    |
| ------------------- | ------------------------------------------------------------------------------- |
| `npm test`          | every test (the integration tests start throwaway MongoDB and Redis containers) |
| `npm run test:unit` | tests that need no service                                                      |
| `npm run typecheck` | TypeScript, every workspace                                                     |
| `npm run check`     | Biome lint and format check (`check:fix` to apply)                              |

The repository is an npm workspace: `backend/` (Express API), `frontend/` (React UI), `shared/` (types, zod schemas
and IP utilities used by both). Continuous integration runs the same checks, builds the image and checks that it
serves the UI and the API.

## License

[GNU Affero General Public License v3.0 or later](LICENSE). You may use, modify and redistribute HiPe;
if you run a modified version as a network service, you must offer its source code to its users.
