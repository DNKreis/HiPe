# HiPe CrowdSec relay

The CrowdSec Local API can **read** allowlists but has no route to **change** them: `cscli allowlists add/remove`
writes to the CrowdSec database directly (see [the LAPI notes](../docs/crowdsec-lapi-poc.md)). This relay is a small
HTTP service that runs `cscli allowlists` next to the LAPI, so that HiPe can add and remove allowlist entries.

HiPe works without it: the **Allowlists** tab then stays read-only (it reads through the LAPI with the machine account).

## What it does

| Route                              | Body                                         | cscli                                       |
| ---------------------------------- | -------------------------------------------- | ------------------------------------------- |
| `GET /health`                      | —                                            | none (no authentication, for health checks) |
| `GET /v1/info`                     | —                                            | `cscli version`                             |
| `POST /v1/allowlists`              | `{ name, description? }`                     | `cscli allowlists create`                   |
| `POST /v1/allowlists/:name/add`    | `{ values[], expirationSeconds?, comment? }` | `cscli allowlists add`                      |
| `POST /v1/allowlists/:name/remove` | `{ values[] }`                               | `cscli allowlists remove`                   |

Every `/v1` route needs `Authorization: Bearer <RELAY_TOKEN>`. Values must be IPs or CIDRs (at most 100 per request);
an addition broader than /16 (IPv4) or /32 (IPv6) is refused. cscli runs without a shell, one call at a time, and its
output is only written to the relay logs: HiPe gets an error code (`allowlist_not_found`, `list_not_allowed`,
`cscli_failed`…).

## Configuration

| Variable                                    | Default       | Meaning                                                                                                                                                                                         |
| ------------------------------------------- | ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RELAY_TOKEN` / `RELAY_TOKEN_FILE`          | — (required)  | Shared secret, 32 characters at least. Put the same value in the HiPe instance.                                                                                                                 |
| `RELAY_ALLOWED_LISTS`                       | every list    | Comma-separated allowlists the relay may create or change, e.g. `hipe-whitelist`. Recommended. Names: letters, digits, `.`, `_`, `-`, starting with a letter or a digit, 64 characters at most. |
| `RELAY_PORT`                                | `8090`        | Listening port.                                                                                                                                                                                 |
| `RELAY_LISTEN`                              | `0.0.0.0`     | Listening address.                                                                                                                                                                              |
| `RELAY_TLS_CERT_FILE`, `RELAY_TLS_KEY_FILE` | —             | Serve HTTPS. Without them the relay speaks plain HTTP: keep it on a private network.                                                                                                            |
| `CSCLI_PATH`                                | `cscli`       | cscli binary.                                                                                                                                                                                   |
| `CSCLI_CONFIG`                              | cscli default | CrowdSec configuration file (`/etc/crowdsec/config.yaml`).                                                                                                                                      |

Generate a token with `openssl rand -hex 32`.

## Deployment with Docker

The image is built on the CrowdSec image, so it carries the `cscli` of the same version. **Use the same CrowdSec
version as the LAPI** (`CROWDSEC_VERSION` build argument, `v1.8.2` by default): cscli writes to the database with
the schema of its own version.

The relay shares the configuration and data volumes of the LAPI container:

```yaml
services:
  crowdsec:
    image: crowdsecurity/crowdsec:v1.8.2
    volumes:
      - crowdsec-config:/etc/crowdsec
      - crowdsec-data:/var/lib/crowdsec/data
    # …

  hipe-crowdsec-relay:
    build:
      context: ./crowdsec-relay # or the published image
      args:
        CROWDSEC_VERSION: v1.8.2
    restart: unless-stopped
    environment:
      RELAY_TOKEN_FILE: /run/secrets/relay_token
      RELAY_ALLOWED_LISTS: hipe-whitelist
    secrets: [relay_token]
    volumes:
      - crowdsec-config:/etc/crowdsec
      - crowdsec-data:/var/lib/crowdsec/data
    ports:
      - "8090:8090" # reachable by HiPe only (firewall, private network)
    depends_on: [crowdsec]

secrets:
  relay_token:
    file: ./relay_token.txt
```

With an external database (PostgreSQL, MySQL), cscli reaches it with the settings of `config.yaml`: the data volume is
then not needed.

## Deployment without Docker

On the LAPI host, with Node.js 22.18 or later (it runs the TypeScript sources directly) and as a user that may run
`cscli`:

```sh
RELAY_TOKEN=… RELAY_ALLOWED_LISTS=hipe-whitelist node crowdsec-relay/src/main.ts
```

## In HiPe

On the CrowdSec page, edit the instance: **Allowlist relay** → address (e.g. `http://crowdsec.lan:8090`, with
"allow http" if not HTTPS), token, and the **managed allowlist** (`hipe-whitelist` by default). The relay uses the TLS
settings of the instance (verification, custom CA), and a private address must be allowed in Settings › Integrations,
as for the LAPI. **Test** shows the relay state and its cscli version.

If the managed allowlist does not exist yet, the Allowlists tab offers to create it.

## Security notes

- The token lets its holder change the allowlists, so it can stop CrowdSec from acting on any address: keep it secret,
  restrict `RELAY_ALLOWED_LISTS`, and expose the relay to HiPe only.
- HiPe refuses to change an allowlist managed from the CrowdSec console (the console would overwrite the change); it
  checks this with the machine account of the instance.
- Every change is written to the relay logs (one JSON line: action, list, number of values, outcome) and to the HiPe
  audit journal (`crowdsec.allowlist.add`, `.remove`, `.create`).
