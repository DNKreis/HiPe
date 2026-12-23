# HTTP API

The web UI uses the same API as scripts and integrations: everything the UI does can be automated.

- **Reference**: every instance serves its OpenAPI 3.1 description at `/api/v1/openapi.json` and an interactive
  reference at `/api/v1/docs`. It is generated from the request and response schemas the server validates with, so it
  cannot drift from the code.
- **Base path**: `/api/v1`. `GET /health` (unversioned, no authentication) answers `{"success":true,"status":"ok"}`.
- **Format**: JSON in and out, except the firewall feed (plain text) and the forward-auth check (text / HTML).

## Authentication

| Caller                         | How                                                                                                                                                                                                                                              |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Scripts, firewalls, monitoring | An **API credential** (see [Integrations](integrations.md#integrations)): `Authorization: Bearer <token>`, `x-api-key: <token>`, or basic auth with the token as password.                                                                       |
| People                         | A **session** opened by `POST /api/v1/auth/login` (local account), the OpenID Connect redirect, or a trusted authenticating proxy. The session is an HttpOnly cookie; state-changing requests from another site are refused (`auth.cross_site`). |
| Break-glass                    | `HIPE_ROOT_API_KEY`, sent like a credential token, with every permission.                                                                                                                                                                        |

Each route requires one permission. People get theirs from their role, credentials from their scopes:

| Permission                                                             | viewer | operator | admin | Credential scope                   |
| ---------------------------------------------------------------------- | :----: | :------: | :---: | ---------------------------------- |
| `ips:read` (entries, history)                                          |   ✓    |    ✓     |   ✓   | `ips:read`                         |
| `ips:write` (create, change, delete entries)                           |        |    ✓     |   ✓   | `ips:write`                        |
| `lookup`                                                               |   ✓    |    ✓     |   ✓   | `lookup` (or `ips:read`)           |
| `feed:read` (firewall feed)                                            |        |          |   ✓   | `feed:read`                        |
| `geoip:read` (GeoIP lists)                                             |   ✓    |    ✓     |   ✓   | `geoip:read`                       |
| `metrics:scrape`                                                       |        |          |   ✓   | `metrics:scrape`                   |
| `admin` (users, credentials, connectors, settings, audit, maintenance) |        |          |   ✓   | none: people and the root key only |

`401` means no valid authentication, `403` a missing permission.

## Responses

Success:

```json
{ "success": true, "data": { "...": "..." } }
```

Lists are paginated with `?page=` and `?limit=`:

```json
{ "success": true, "data": [], "pagination": { "page": 1, "limit": 50, "total": 132, "totalPages": 3 } }
```

Errors follow [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) (`application/problem+json`) with a stable
machine-readable `code`; branch on `code`, not on `detail` (English text for humans):

```json
{
  "type": "about:blank",
  "title": "Conflict",
  "status": 409,
  "detail": "198.51.100.0/24 already exists",
  "code": "ip.duplicate"
}
```

Validation errors (`request.validation_failed`, 400) list the faulty fields:

```json
{ "status": 400, "code": "request.validation_failed", "errors": [{ "path": "body.list", "message": "Invalid option" }] }
```

## Example: manage entries from a script

```bash
API=https://hipe.example.org/api/v1
AUTH="Authorization: Bearer $TOKEN"     # credential with the ips:write scope

# Block an address for 24 hours
curl -X POST "$API/ips" -H "$AUTH" -H 'Content-Type: application/json' -d '{
  "value": "203.0.113.9", "list": "blacklist", "source": "script",
  "categories": ["scanner"], "notes": "port scan",
  "expiresAt": "2026-10-14T12:00:00Z"
}'

# Find it, then delete it
ID=$(curl -s "$API/ips?search=203.0.113.9" -H "$AUTH" | jq -r '.data[0]._id')
curl -X DELETE "$API/ips/$ID" -H "$AUTH"
```

Field values:

- `list`: `whitelist`, `blacklist`, `greylist`;
- `source`: `manual`, `script`, `external_feed` (set by the threat feed connector);
- `categories`: `malware`, `botnet`, `scanner`, `spam`, `brute_force`, `tor_exit`, `other`;
- `value`: an IPv4 / IPv6 address or CIDR; addresses are stored as `/32` or `/128`, CIDRs normalised to their network,
  IPv6 in RFC 5952 form;
- `expiresAt`: ISO 8601 with a time zone, or `null` for no expiry.

Each change is recorded in the entry history (`GET /api/v1/history/{id}`) with the name of the credential or person.

## Routes

| Area                   | Routes                                                                                                                                                                                                                                                                                                                                   | Permission               |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| Sign-in                | `/auth/status`, `/auth/setup`, `/auth/login`, `/auth/logout`, `/auth/oidc/login`, `/auth/oidc/callback`                                                                                                                                                                                                                                  | public                   |
| Session                | `GET /auth/me`, `PUT /auth/password`                                                                                                                                                                                                                                                                                                     | signed in                |
| IP entries             | `GET/POST /ips`, `GET/PUT/DELETE /ips/{id}`, `PATCH /ips/bulk`, `POST /ips/bulk-delete`                                                                                                                                                                                                                                                  | `ips:read` / `ips:write` |
| Lookup                 | `GET /ips/lookup/{ip}`                                                                                                                                                                                                                                                                                                                   | `lookup`                 |
| History                | `GET /history/{ipEntryId}`                                                                                                                                                                                                                                                                                                               | `ips:read`               |
| Overview               | `GET /overview`                                                                                                                                                                                                                                                                                                                          | `ips:read`               |
| Forward auth           | `GET /forward-auth/check`                                                                                                                                                                                                                                                                                                                | public (trusted proxies) |
| Refused access         | `GET/DELETE /forward-auth-denials`, `GET/DELETE /forward-auth-denials/{id}`                                                                                                                                                                                                                                                              | `admin`                  |
| Firewall feed          | `GET /firewall-feed/{list}`, `GET /firewall-feed/{token}/{list}`                                                                                                                                                                                                                                                                         | `feed:read`              |
| GeoIP lists            | `GET /geoip/lists/{expression}`, `GET /geoip/groups/{name}`, `GET /geoip/t/{token}/…`                                                                                                                                                                                                                                                    | `geoip:read`             |
| GeoIP status and tools | `GET /geoip/status`, `GET /geoip/lookup/{ip}`, `GET /geoip/preview/{expression}`                                                                                                                                                                                                                                                         | signed in                |
| GeoIP sources          | `GET /geoip/sources`, `PUT /geoip/sources/{rir,ipinfo,ip2location,iplocate}` (enabled, token, weight), `DELETE /geoip/sources/{ipinfo,ip2location,iplocate}`, `POST /geoip/sources/{ipinfo,ip2location}/test`, `POST /geoip/files/{file}/refresh` (one registry or add-on; paused and capped per provider, `429 geoip.refresh_too_soon`) | `admin`                  |
| Users                  | `GET/POST /users`, `PATCH/DELETE /users/{id}`                                                                                                                                                                                                                                                                                            | `admin`                  |
| API credentials        | `GET/POST /credentials`, `DELETE /credentials/{id}` (revoke), `DELETE /credentials/revoked` (purge)                                                                                                                                                                                                                                      | `admin`                  |
| Threat feeds           | `GET/POST /threat-feeds`, `PUT/DELETE /threat-feeds/{id}`, `PATCH /threat-feeds/bulk`, `GET /threat-feeds/catalog`, `POST /threat-feeds/catalog/apply`                                                                                                                                                                                   | `admin`                  |
| CrowdSec               | `/crowdsec/status`, `/crowdsec/instances…`, `/crowdsec/decisions`, `/crowdsec/actions/{ban,unblock}`, `/crowdsec/allowlists`, `/crowdsec/allowlists/{add,remove,create}`                                                                                                                                                                 | `admin`                  |
| Secret vault           | `POST /secrets/rotate-passphrase`                                                                                                                                                                                                                                                                                                        | `admin`                  |
| Jobs                   | `POST /maintenance/{supernet,retention,threat-feeds/sync,geoip/sync}`, `GET /job-reports…`                                                                                                                                                                                                                                               | `admin`                  |
| Audit journal          | `GET /audit`                                                                                                                                                                                                                                                                                                                             | `admin`                  |
| Settings               | `GET/PUT /settings`, `GET /settings/export`, `POST /settings/import`                                                                                                                                                                                                                                                                     | `admin`                  |
| Prometheus export      | `GET /metrics/status`, `PUT /metrics/config`                                                                                                                                                                                                                                                                                             | `admin`                  |

Rows of IP entries, refused addresses and CrowdSec decisions, and the lookup result, carry `geo: { country, mixed }`:
the country of the address or CIDR from the GeoIP lists (`mixed`: a CIDR over several countries; `null` before the
first GeoIP synchronisation).

The reference at `/api/v1/docs` has the parameters, bodies and responses of each route.
