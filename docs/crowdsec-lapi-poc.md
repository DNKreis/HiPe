# CrowdSec LAPI: test results

Test bench run to check the assumptions of the HiPe ↔ CrowdSec connector before writing its workers.
Run on 2026-10-12 against a **CrowdSec v1.8.1** LAPI (`crowdsecurity/crowdsec:latest`, throwaway container,
`DISABLE_AGENT=true`, `DISABLE_ONLINE_API=true`, ephemeral SQLite database).

## Summary

| Need                                  | Result                                                                                                                |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Reachability                          | ✅ `GET /health` → `200 {"status":"up"}`                                                                              |
| Bouncer authentication                | ✅ `X-Api-Key` header; `403 {"message":"access forbidden"}` when invalid                                              |
| Machine authentication                | ✅ `POST /v1/watchers/login` → `200` + JWT (**valid 1 h**); `401` on wrong credentials                                |
| Decision stream (B)                   | ✅ `GET /v1/decisions/stream?startup=true                                                                             | false`with the bouncer key,`new`/`deleted` deltas |
| Creating a ban (C)                    | ✅ `POST /v1/alerts` (machine JWT) with `decisions[]`                                                                 |
| Deleting a decision (C)               | ✅ `DELETE /v1/decisions?ip=…` and `DELETE /v1/decisions/{id}` (machine JWT); refused with a bouncer key (401)        |
| **Reading** allowlists                | ✅ `GET /v1/allowlists`, `GET /v1/allowlists/{name}?with_content=true`, `GET /v1/allowlists/check/{ip}` (machine JWT) |
| **Writing** allowlists (A)            | ❌ **no REST endpoint**: create/add/remove/delete go through `cscli` with **direct database access**                  |
| Allowlist applied to pushed decisions | ⚠️ **no**: a ban pushed through `POST /v1/alerts` on an allowlisted IP is created anyway                              |

## Main consequence for (A)

"HiPe whitelist → CrowdSec allowlist" **cannot be done through the REST API** of LAPI v1.8.1. The
`cscli allowlists create/add/remove/delete` subcommands run with `module=db` (no HTTP request): they need access to the
CrowdSec container (or its database). The plausible write paths answer `405`
(`POST|PUT|PATCH|DELETE /v1/allowlists[/{name}]`) or `404` (`…/{name}/items`).

Design decisions that follow:

1. **Level 1, REST only (portable, part of HiPe)**: decision clean-up. On each cycle, HiPe deletes
   (`DELETE /v1/decisions`) the CrowdSec decisions on an IP covered by its whitelist. Bouncers see it at once (the
   deletion shows up in the `deleted` part of their stream). Limit: the agent may create a decision again on its next
   detection; the IP is then blocked again until the next cycle (at most the poll interval).
2. **Level 2, a real allowlist (optional, outside the product)**: a small relay running `cscli allowlists add/remove`
   (script, sidecar or job), driven by HiPe's whitelist export. HiPe does not depend on it; it only **reads** the
   allowlist (REST) to show its state and spot differences.
3. The UI must show clearly which level is active for each instance.

## Notes for (B) and (C)

- **Loop guard**: bans created by HiPe carry `origin: "hipe"` (a free field accepted in `decisions[]`). The import
  worker (B) must **exclude** them (otherwise HiPe would import its own bans back); the `origins=` parameter of the
  stream is an inclusion filter, so the exclusion happens in HiPe.
- **Duration format**: Go durations (`"1h59m59s"`, `"3h0m0s"`, `"59m58s"`), converted to `expiresAt`. The `deleted`
  entries of the stream have `duration: "0s"`.
- **Identity**: each decision has an `id` (integer, local to the LAPI) and a `uuid` (stable). The `uuid` is the
  idempotency key.
- **Stream per bouncer**: the LAPI remembers the position of each bouncer key; one key per HiPe instance, and
  `startup=true` on each worker start.
- **Machine JWT**: expires after 1 h; the client logs in again on 401 or before the expiry.
- **Scope**: `scopes=ip,range` works on the stream; `range` decisions are handled as CIDRs in HiPe, not as single IPs.

## Not checked (limits of the test)

- **Effect of the allowlist on the agent and AppSec**: the agent was disabled, so this test cannot confirm that
  allowlisted IPs are ignored by detection (CrowdSec documents it; to check on a real stack).
- **Allowlist and alerts raised by the agent**: only the `POST /v1/alerts` path was tested.
- **TLS / mTLS**: the LAPI was tested over plain HTTP.
- **Older versions**: centralised allowlists do not exist before CrowdSec 1.6.8; other versions were not tested.

## Reproduce

```bash
docker run -d --rm --name hipe-poc-crowdsec \
  -e DISABLE_AGENT=true -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
  -p 127.0.0.1:18080:8080 crowdsecurity/crowdsec:latest

docker exec hipe-poc-crowdsec cscli machines add poc-machine --password '<password>' --force
docker exec hipe-poc-crowdsec cscli bouncers add hipe-poc -o raw        # bouncer key
docker exec hipe-poc-crowdsec cscli allowlists create hipe-whitelist -d "HiPe"
docker exec hipe-poc-crowdsec cscli allowlists list --debug             # shows the REST requests actually sent
```

## Addendum: found during the end-to-end test of the workers

- **User-Agent required for the machine login**: `POST /v1/watchers/login` answers
  `401 {"message":"incorrect Username or Password"}` when the request has **no `User-Agent` header**, even with good
  credentials (v1.8.1). Node sends none by default; the HiPe client always sends `User-Agent: HiPe-CrowdSecConnector/1.0`.
  Without it, the connection test would wrongly report invalid credentials. Covered by a regression test.
- The results above (stream, manual ban, deletion) still hold; the whole pipeline (stream → HiPe entries, deletion of
  decisions on whitelisted IPs, delta, reconciliation, key revocation) was replayed against a real LAPI v1.8.1.

## Addendum: allowlists, re-checked on v1.8.2 (2026-11-18)

- Still **no write route**: `POST|PUT|PATCH|DELETE /v1/allowlists/{name}` answer `405`, `POST …/{name}/items` `404`.
  Level 2 is now the HiPe relay ([crowdsec-relay](../crowdsec-relay/README.md)).
- **Read**: `GET /v1/allowlists?with_content=true` returns every list with its items in one call (machine JWT; a bouncer
  key gets `401`). An item without expiry has `"expiration": "0001-01-01T00:00:00.000Z"`. A missing list on
  `GET /v1/allowlists/{name}` answers `500` with `allowlist '…' not found`.
- **cscli**: `add` on a missing list exits 1 (`allowlist '…' not found`); a value already present only logs a warning
  (exit 0); **an invalid address logs `level=error` but exits 0**, so the relay checks every value itself. `-e` takes Go
  durations and days (`3600s`, `7d`). `remove` of an absent value exits 0.
- A second container with the same `/etc/crowdsec` and `/var/lib/crowdsec/data` volumes runs cscli against the LAPI
  database (SQLite) without trouble: this is how the relay image is deployed.
- The machine login (`POST /v1/watchers/login`) refused a User-Agent made of a bare word (`hipe`) and accepted
  `HiPe-CrowdSecConnector/1.0`, `curl/8`…: keep a `name/version` User-Agent.
