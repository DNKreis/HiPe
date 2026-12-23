# Integrations

Machines talk to HiPe with **API credentials**, created by an administrator on the Access page. A credential is a
token (`hipe_…`, shown once; HiPe only stores its SHA-256 hash) with one or more scopes:

| Scope            | Grants                                                |
| ---------------- | ----------------------------------------------------- |
| `ips:read`       | read IP entries and their history (includes `lookup`) |
| `ips:write`      | create, change and delete IP entries                  |
| `lookup`         | check one address                                     |
| `feed:read`      | download the firewall feed                            |
| `metrics:scrape` | scrape the Prometheus endpoint                        |

A credential can expire and can be revoked at any time (effective immediately). Its name appears in the history of
the entries it changes. It is sent as `Authorization: Bearer <token>`, as `x-api-key: <token>`, or as the password of
HTTP basic authentication (any username).

## Forward authentication (reverse proxy)

`GET /api/v1/forward-auth/check` lets a reverse proxy ask HiPe before each request whether the client may pass.
Only an address covered by an **active whitelist entry** gets `200`; everything else (unknown, greylisted,
blacklisted, inactive, no client address) gets `403` with an HTML block page. The route needs no credential.

HiPe reads the client address from `X-Forwarded-For`, and only believes that header from the proxies listed in
`HIPE_TRUSTED_PROXIES`. Set it to the address (or network) of your proxy, or every request is judged on the proxy's
own address.

> **Keep `HIPE_TRUSTED_PROXIES` narrow.** List the proxies only, never a network where clients live: a client whose
> own address is trusted can write the `X-Forwarded-For` value HiPe believes, and so pick a whitelisted address. For
> the same reason, mind broad whitelist entries: a `0.0.0.0/0` whitelist entry lets everybody through.

Traefik (dynamic configuration):

```yaml
http:
  middlewares:
    hipe-whitelist:
      forwardAuth:
        address: "http://hipe:3000/api/v1/forward-auth/check"
  routers:
    my-app:
      rule: "Host(`app.example.org`)"
      middlewares: ["hipe-whitelist"]
      service: my-app
```

nginx:

```nginx
location / {
    auth_request /_hipe;
    error_page 403 = @blocked;
    proxy_pass http://my-app;
}
location = /_hipe {
    internal;
    proxy_pass http://hipe:3000/api/v1/forward-auth/check;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
}
```

The decisions are counted (Overview page, `hipe_forward_auth_decisions_total`); refusals are logged
(`forward_auth_deny`), allowed requests only at the `debug` log level.

### Refused access

Each refused address is also recorded on the **Refused access** page (administrators): one line per address, with its
number of attempts, the reason of each refusal (unknown address, inactive entry, blacklist, greylist), the entry
covering it, the hosts targeted and its last 20 requests (host, path, method, user agent). The overview lists the
addresses refused the most over 24 hours.

The host, path and method come from the proxy: Traefik sends `X-Forwarded-Host`, `X-Forwarded-Uri` and
`X-Forwarded-Method` by itself; with nginx, set the headers shown above. Refusals are written in batches every few
seconds, so a scan costs a handful of database writes. The journal can be turned off
(`HIPE_SETTING_FORWARD_AUTH_DENIAL_LOG`); an address leaves it once not refused for
`HIPE_SETTING_RETENTION_FORWARD_AUTH_DENIALS_DAYS` days (30 by default).

## Firewall feed

A plain-text list of the active CIDRs of one list, one per line, for firewalls that import external block lists
(FortiGate external threat feeds, pfSense URL tables, OPNsense aliases, MikroTik scripts…). It needs a credential with
the `feed:read` scope.

```bash
curl -H "Authorization: Bearer $TOKEN" https://hipe.example.org/api/v1/firewall-feed/blacklist
curl -u feed:$TOKEN https://hipe.example.org/api/v1/firewall-feed/blacklist       # basic auth, any username
```

For firewalls that cannot send credentials, the token can go in the path instead:
`/api/v1/firewall-feed/<token>/blacklist` (a wrong token answers `404`). The URL is then a secret: restrict that route
at your reverse proxy too.

Lists: `whitelist`, `blacklist`, `greylist`. A response holds at most the "firewall feed page size" setting (100 000
lines by default); page beyond it with `?offset=` and `?limit=`, the order is stable between calls.

## GeoIP lists

CIDRs by country, for firewalls that allow or block by geography, from the delegation files of the five Regional
Internet Registries (RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC). A block belongs to the country it is **registered** in,
not where its hosts are: the same meaning as free country databases, without an account or a licence key. These lists
are a separate read-only service: they create no IP entry. Design and decisions: [geoip.md](geoip.md).

Off by default: schedule the download in Settings › GeoIP (or `HIPE_SETTING_GEOIP_SCHEDULE`), or run
it from the GeoIP lists page. A run downloads about 50 MB, checks each file against its published MD5 and skips the
download when nothing changed; a failure keeps the lists in force. Until the first run, lists answer `503`
(`geoip.not_ready`): a firewall keeps its previous list instead of getting an empty one.

It needs a credential with the `geoip:read` scope (people: every role).

```bash
curl -u fw:$TOKEN https://hipe.example.org/api/v1/geoip/lists/FR                 # one country
curl -u fw:$TOKEN "https://hipe.example.org/api/v1/geoip/lists/FR+BE+NL?family=4" # union, IPv4 only
curl -u fw:$TOKEN https://hipe.example.org/api/v1/geoip/lists/ALL-RU-CN           # every country but two
curl -u fw:$TOKEN https://hipe.example.org/api/v1/geoip/groups/europe             # a group
```

- **Expressions**: country codes (ISO 3166-1, any case) joined by `+` or `,` (union) and `-` (exclusion), read from
  left to right; `ALL` is every country of the data, `@name` a group (`@europe-RU`). The registries also use `EU` and
  `AP` for blocks registered for the European Union or Asia-Pacific as a whole: `EU` is that code, never Europe.
- **Groups**: built-in `africa`, `americas`, `asia`, `europe`, `oceania` (UN M49 continents) and `eu_members`; custom
  ones in Settings › GeoIP (`HIPE_SETTING_GEOIP_GROUPS="west=FR+BE+NL; no_ru=ALL-RU"`).
- **Format**: one CIDR per line, IPv4 first; `?family=4` or `?family=6` for one version. Ranges of several countries
  are merged into the fewest CIDRs (`ALL` in IPv4 is about 23 000 lines).
- **Token in the URL**, for firewalls that cannot send credentials: `/api/v1/geoip/t/<token>/lists/FR` and
  `/api/v1/geoip/t/<token>/groups/<name>` (a wrong token answers `404`).

The GeoIP lists page has three tabs: **Lists** (URL builder, groups, countries), **Sources** (administrators, one
sub-tab each: overview and points, registries, IPinfo, IP2Location, IPLocate) and **Test** (country of an address and
what each source says about it, number of lines and size of a list before giving it to a firewall, configuration
examples). The registries are the default source and can be turned off; with no source enabled, the synchronisation
fails (`geoip.no_source`) and the lists in force stay.

### Several sources: points

The add-ons below place addresses where they are **used**; the registries, where they are **registered**. When
several sources are enabled and disagree on an address, each one gives its **points** to the country it says and the
country with the most points wins; a tie goes to the first source in the order IPinfo, IPLocate, IP2Location,
registries. A source that says nothing about an address does not vote.

| Source               | Points (default) | Places addresses        | Refreshed | Account     |
| -------------------- | ---------------- | ----------------------- | --------- | ----------- |
| IPinfo Lite          | 5                | where used              | daily     | free, token |
| IPLocate             | 4                | where used              | daily     | none        |
| IP2Location LITE DB1 | 3                | where used (to the /24) | monthly   | free, token |
| Registries (RIR)     | 2                | where registered        | daily     | none        |

With these defaults, two sources that agree outweigh any single one, except IPinfo against IP2Location and the
registries (5 against 5: IPinfo wins the tie). Points go from 1 to 10 (Sources › Overview and points, or
`PUT /api/v1/geoip/sources/{name}` with `{"weight": n}`); changing them rebuilds the lists at the next run without
downloading anything again. The overview shows, for each source, the share of the IPv4 addresses it places that keep
its country; the countries table shows the share of each country's addresses that were disputed. Measured on the
real files (IPLocate, IP2Location, registries): the sources disagree on about 7 % of IPv4 addresses.

Each file is kept once read (a snapshot, one per registry and one per add-on): a file whose published checksum did
not change is not downloaded again, and a lookup shows what every source says about an address.

### Refreshing one file

Sources › Overview and points › **Files of the sources** lists every file (the five registries, IPinfo, IP2Location,
IPLocate) with its last download, and a refresh button for each (also in each source's sub-tab). A refresh checks that
file with its provider and downloads it only if it changed (IP2Location: downloaded, whatever the month); the other
files are read from their last download, so a slow or unreachable registry does not hold the others back; then the
lists are rebuilt. It runs under the GeoIP job's lock (`409 job.already_running` while a run is going).

To stay within what providers allow, the server refuses (`429 geoip.refresh_too_soon`, with `retryAt`) a refresh that
comes too soon; the button shows when it is possible again:

| File                 | Pause between two refreshes | Quota (scheduled and manual downloads) | Provider's limit           |
| -------------------- | --------------------------- | -------------------------------------- | -------------------------- |
| Registries, IPLocate | 10 min                      | —                                      | —                          |
| IPinfo               | 30 min                      | 8 downloads in 24 h                    | 10 downloads a day         |
| IP2Location          | 24 h                        | 3 downloads in 30 days                 | one download a month asked |

IPinfo and IP2Location are highlighted, and ask for a confirmation showing the downloads already used. API:
`POST /api/v1/geoip/files/{file}/refresh` (`afrinic`, `apnic`, `arin`, `lacnic`, `ripencc`, `ipinfo`, `iplocate`,
`ip2location`; administrators); `GET /api/v1/geoip/sources` gives each file's `fetchedAt`, `recentDownloads` and
`nextRefreshAt`.

### IPinfo add-on (optional)

[IPinfo Lite](https://ipinfo.io/lite) places addresses where they are **used**, refreshed daily: more precise than the
registries for transferred or leased blocks. It is free with an IPinfo account. Enable it in the Sources tab of the GeoIP lists page
with the account's token: HiPe checks the token with IPinfo, then encrypts it in the secret vault (`HIPE_SECRET_PASSPHRASE`
required; once a token is stored, HiPe refuses to start without the passphrase, as for CrowdSec credentials).

From the next synchronisation, IPinfo votes with the most points (5 by default): with the registries alone, an
address gets IPinfo's country wherever IPinfo has one, and the registries' country elsewhere. Lists get much
longer (FR: about 150 000 lines instead of 4 000; the 27 EU members: about 700 000): check the firewall's entry limit
with the Test tab. The file (`ipinfo_lite.csv.gz`, several million ranges) is read
as a stream, checked against IPinfo's published SHA-256, and only downloaded when it changed (IPinfo allows 10
downloads a day). Disabling or removing the add-on goes back to the registries alone at the next run.

IPinfo Lite is licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/): lists built with it
answer with `X-HiPe-GeoIP-Attribution: IP address data is powered by IPinfo…` (and `X-HiPe-GeoIP-Sources:
ipinfo,rir`), and the GeoIP lists page shows the attribution. Lists you pass on to others stay under that licence.
The same goes for IPLocate and IP2Location below (their notices are joined by `|` in the header).

### IP2Location add-on (optional)

[IP2Location LITE](https://lite.ip2location.com) DB1 (country), free with an IP2Location account, CC BY-SA 4.0. Enable
it in Sources › IP2Location with the account's download token (IP2Location account › Download): HiPe checks it by
asking for a download link, without downloading the file, then encrypts it in the secret vault.

HiPe downloads `DB1LITECSVIPV6`, the IPv6 CSV, which holds IPv4 too (as IPv4-mapped addresses): one file of about 12 MB
for both IP versions, read as a stream from the ZIP archive and checked against its CRC. The BIN and MMDB formats would
need a reader, and the CIDR files one download per IP version. IP2Location publishes LITE monthly and asks for one
download a month (accounts that download too often are disabled): HiPe keeps what it read and downloads again only in
a new month, from the 3rd (UTC). Changing the token downloads again at the next run. Lists built with it carry the
notice IP2Location asks for ("…uses the IP2Location LITE database for IP geolocation").

### IPLocate add-on (optional)

[IPLocate.io](https://www.iplocate.io)'s free "IP to Country" database, CC BY-SA 4.0, published daily in a public
GitHub repository ([iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)), no account: a
switch in Sources › IPLocate. The archive (`ip-to-country.csv.zip`, about 9 MB, 2.2 million ranges) is stored with
Git LFS: HiPe reads the SHA-256 and size from the LFS pointer first, and downloads the archive only when they changed.
Lists built with it carry `IP address data powered by IPLocate.io…` in `X-HiPe-GeoIP-Attribution`.

## Lookup

`GET /api/v1/ips/lookup/{ip}` returns the active entry covering an address (longest prefix match), served from a Redis
cache invalidated on every change. Scope `lookup` or `ips:read`.

```bash
curl -H "Authorization: Bearer $TOKEN" https://hipe.example.org/api/v1/ips/lookup/198.51.100.7
```

```json
{
  "success": true,
  "data": {
    "ip": "198.51.100.7",
    "matched": true,
    "entry": { "cidr": "198.51.100.0/24", "list": "blacklist", "...": "..." }
  }
}
```

Scripts that maintain entries use `POST/PUT/DELETE /api/v1/ips` with an `ips:write` credential; see the
[HTTP API](API.md).

## Prometheus

An administrator enables the export on the Settings page (Prometheus section); it can also choose the port
(`HIPE_METRICS_PORT`, 9102 by default, `0` disables it for good). The export listens on its own port, separate from
the UI and the API, and serves only `/metrics`, to a credential with the `metrics:scrape` scope.

```yaml
scrape_configs:
  - job_name: hipe
    authorization:
      credentials_file: /etc/prometheus/hipe-token
    static_configs:
      - targets: ["hipe:9102"]
```

Main series: `hipe_ip_entries{list,version}`, `hipe_forward_auth_decisions_total{decision,reason}`,
`hipe_lookup_cache_total{result}`, `hipe_threat_feed_*`, `hipe_supernet_*`, `hipe_job_*`, `hipe_crowdsec_*`,
`hipe_http_requests_total` and `hipe_http_request_duration_seconds` (labelled by route pattern, never the raw URL),
`hipe_dependency_up{dependency}`, plus the default Node.js metrics. No label carries an IP address or a secret.

## Threat feeds

The Threat feeds page lists the public sources HiPe synchronises. A new installation has none: the setup screen offers
to add the recommended ones, and the **Catalog** button adds them later (Blocklist.de, FireHOL level 1,
Emerging Threats, CINS Army, Spamhaus DROP, Tor exit nodes… in the bundled catalog). The catalog can be replaced by your own file or
downloaded from a URL, see [configuration](configuration.md#threat-feed-catalog). Add your own sources in `plain`
format (one IP or CIDR per line, with a comment prefix) or `urlHost` format (one URL per line, only literal IP hosts
are kept, names are never resolved). Each source sets the list and the category of the entries it creates.

A synchronisation creates the entries that are missing and refreshes the expiry of those it created before; an address
that leaves the feed expires after the "threat feed entry lifetime" setting. It never touches manual entries, and
private ranges (RFC 1918) are always skipped. Outbound requests refuse private and reserved addresses unless the host
is in the "allowed private hosts" setting.

The supernetting job also merges the entries of a feed that exactly fill a parent block (never entries of two
different feeds). The parent stays an entry of that feed: each synchronisation refreshes it while its addresses are
still listed, and lets it expire otherwise.

## CrowdSec

On the CrowdSec page an administrator adds one or more CrowdSec Local APIs (LAPI). HiPe needs:

- a **bouncer key** (`cscli bouncers add hipe`), to read the decision stream;
- optionally a **machine account** (`cscli machines add hipe --password …`), to delete decisions, to ban from HiPe and
  to read allowlists;
- optionally the **allowlist relay** ([crowdsec-relay](../crowdsec-relay/README.md)), to change allowlists from HiPe.

Credentials are encrypted in the database by the secret vault (`HIPE_SECRET_PASSPHRASE`) and never returned by the
API. Private LAPI addresses must be listed in the "allowed private hosts" setting.

For each active instance, HiPe:

- **imports decisions** into the blacklist, one origin per decision, with the decision's expiry and a category derived
  from the scenario (or from your mapping). Bans set by HiPe itself, community lists (unless you add their origin),
  very wide ranges and private ranges are skipped;
- **cleans whitelisted addresses**: a decision on an address whitelisted in HiPe is deleted on the CrowdSec side
  (needs the machine account). The LAPI has no API to write allowlists, so this is a clean-up of decisions, not a
  CrowdSec allowlist; see [the LAPI notes](crowdsec-lapi-poc.md);
- never modifies nor deletes a manual entry, and stops managing an entry an administrator moved to another list.

The **Allowlists** tab lists the entries of the CrowdSec allowlists (CrowdSec 1.6.8 or later) of every active instance,
with their HiPe state (whitelisted, covered by a larger whitelist entry, blacklisted). With a relay, an entry can be
removed (optionally from the HiPe whitelist too, then banned in one more click when the address is not legitimate) and
addresses can be added, to the instance's managed allowlist (`hipe-whitelist` by default) or another one. Lists managed
from the CrowdSec console are left alone. Without a relay the tab is read-only.

The **Unblock** and **Ban** actions apply to HiPe and to every active instance at once (optionally a temporary
whitelist after an unblock, so that a new decision is cleaned at once). The Decisions tab shows the active decisions of
every instance. Metrics: `hipe_crowdsec_*`.
