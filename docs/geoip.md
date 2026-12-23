# GeoIP lists (design)

> Status: **v1 implemented** (sync job, storage, list serving, groups, UI page, IPinfo, IPLocate and IP2Location
> add-ons, weighted vote). Usage:
> [integrations](integrations.md#geoip-lists). Forward-auth by country (part 3) remains for later.

## Goal

Serve lists of CIDRs by country tag (`FR`, `NL`, `US`…) and custom combinations (`FR+BE+NL`), for firewalls and
scripts that need geo-based allow or block lists.

Constraints: low RAM usage, trustworthy sources only, no paid API, per-country lists, custom unions.

HiPe has to serve ranges per country, not answer "which country is this IP?". No GeoIP database (MMDB) is required
for that, so the design generates lists from the public registry data.

## Data source

The delegation files published daily by the five Regional Internet Registries (RIRs): RIPE NCC, ARIN, APNIC, LACNIC
and AFRINIC (`delegated-<rir>-extended-latest`). They are the primary, official source: free, no account, no key.

| Source                                      | Reliability       | Cost / constraint                               | Decision          |
| ------------------------------------------- | ----------------- | ----------------------------------------------- | ----------------- |
| RIR `delegated-*-extended` files            | Primary, official | Free, no account, daily                         | **Chosen**        |
| DB-IP Lite Country                          | Good              | Free, CC BY 4.0 (attribution required), monthly | Optional fallback |
| MaxMind GeoLite2                            | Good              | Account and licence key, restrictive EULA       | Rejected          |
| Third-party GitHub repositories, ipdeny.com | Derived from RIRs | Third party                                     | Rejected          |

Limit: RIR data gives the country a block is **registered** in, not where the host physically is. This is enough for
country filtering and as precise as free country-level databases.

## Decisions

- **Source: RIR files only.** No third-party dataset (ip-location-db, DB-IP, MaxMind) in the first version. The data
  keeps one meaning ("country the block is registered in"), which is stable and easy to explain.
- **No BGP-derived "routed" mode.** It would map a prefix to the country of the AS announcing it, which fixes
  transferred or leased blocks, but it needs a list of global AS (CDNs, clouds) to ignore, conflict rules for
  multi-origin prefixes, an extra routing-table source, and its results change daily. Not planned; to be reconsidered
  only if concrete errors show up with the registry data.
- Worth borrowing from other implementations: atomic swap of the dataset on reload, and validation of a downloaded
  file (size limit, format check) before replacing the stored data.

## Architecture

It reuses what HiPe already has: scheduler with locks, hot-reloaded settings, MongoDB, Redis, the SSRF guard.

### 1. Synchronisation job

- Off by default (setting `jobs.geoipSchedule`, about 50 MB per run); "run now" like the other jobs.
- Downloads the five files from a fixed allow-list of RIR hosts (through the existing network guard).
- Parses them as a stream, line by line; each file is checked against its published MD5 and must hold at least 1000
  blocks. The download is skipped when every published MD5 is the stored one.
- Converts IPv4 ranges (`start + number of addresses`) into minimal CIDRs, then merges adjacent blocks (the supernet
  code can be reused).
- Stores one MongoDB document per country (`FR`, `NL`, `US`…) with its merged IPv4 and IPv6 ranges. The largest
  country (US) is about 1 MB, far below the 16 MB document limit. Measured on the real files: 333 000 blocks, 239
  countries, under 3 seconds of parsing.
- Writes a new generation, switches the dataset document to it, then deletes the old one: readers always see one
  complete dataset, and a failure on any file keeps the lists in force. Reports go to the job reports.

### 2. Serving lists

Plain text, one CIDR per line (same format as the firewall feed):

- `GET /api/v1/geoip/lists/FR`: one country.
- `GET /api/v1/geoip/lists/FR+BE+NL`: ad hoc union; `ALL-RU-CN`: exclusions, read from left to right; `@name`: a group.
- Named groups defined in the settings (`geoip.groups`, e.g. `west_europe = FR+BE+NL`), served at
  `/api/v1/geoip/groups/west_europe`. Names are lowercase, without `-` (the exclusion operator).
- Continents come from a static UN M49 mapping in `shared/geoip.ts`, as built-in groups (`europe`, `africa`…, plus
  `eu_members`). Not as codes: the registries themselves use `EU` (and `AP`) for some blocks.
- Countries partition the allocated space, so an expression comes down to a set of country codes: no range
  subtraction. Ranges of several countries are merged, then written as CIDRs in batches; only the ranges are held in
  memory (`ALL` in IPv4: about 23 000 CIDRs).
- `?family=4|6` for one IP version. Access: credential scope `geoip:read` (every role), in a header or in the URL
  (`/api/v1/geoip/t/<token>/…`).

### 3. Using the data inside HiPe (phase 2, optional)

**Flags (done):** the IP lists, the refused addresses and the CrowdSec decisions show the country of each address or
CIDR (a globe when a CIDR spans several countries), from an in-memory index built at startup and after each sync:
sorted range starts and ends per IP version (IPv6 on its first 64 bits), binary search, about 25 MB with IPinfo. API
rows carry `geo: { country, mixed }` (null without GeoIP data). Flags are the flag-icons SVG files (MIT), one asset per
country, fetched only when shown.

Allow or deny in forward authentication by client country. This needs an IP → country lookup: a sorted
`Uint32Array` of range starts for IPv4 (and an equivalent for IPv6) built at startup and searched by binary search,
roughly 1–3 MB of RAM.

## Scope

- **v1**: sync job, storage, list serving (parts 1 and 2), settings, docs, tests.
- **Later**: forward-auth by country (part 3), DB-IP fallback source.
- Geo lists are a separate read-only service. They do not create entries in the whitelist, blacklist or greylist, and
  the supernet job never touches them.

## IPinfo add-on

Added after v1 at the user's request: the registries stay the default source, and IPinfo Lite (CC BY-SA 4.0, free
account) can be enabled as an add-on, like a CrowdSec instance: off until an administrator gives the account token,
which is checked with IPinfo and encrypted in the secret vault.

- Precedence: IPinfo's country (where an address is used, refreshed daily) wins wherever IPinfo has one; the
  registries' country (where the block is registered) fills the rest. Countries still partition the space, so
  expressions keep working on country codes.
- Format: the CSV (`network`, `country_code` are the only columns used), gzip, read as a stream. The file is sorted:
  touching ranges of a country are joined as they are read, so its millions of lines do not stay in memory.
- Checks: SHA-256 from IPinfo's checksum endpoint (which does not count in the 10 downloads a day), a minimum of 100 000
  ranges, and the CSV header. The download is skipped when nothing changed; a failure keeps the lists in force.
- The token never leaves the vault: URLs in error messages lose their query, the API only says whether a token exists.
- Attribution: response headers `X-HiPe-GeoIP-Sources` / `X-HiPe-GeoIP-Attribution` and a line on the GeoIP page.
- Sources tab: the registries are enabled by default and can be turned off (IPinfo alone then); with no source
  enabled the synchronisation fails and the lists in force stay. Both enabled: one combined list, IPinfo first (no
  per-URL choice of source).
- Measured on the real files: lists get much longer with IPinfo (FR 4 174 → about 150 000 lines, US IPv4 227 000),
  hence the preview in the Test tab. Address lookups use the chunk bounds (`first`/`last`) and a stored copy of
  IPinfo's coverage (`@ipinfo`) to tell the source.
- Not used yet: the ASN columns (possible lists by AS later).

## IPLocate and IP2Location add-ons, points

Added at the user's request: two more free sources of the country where addresses are used, and a vote to
settle what the sources disagree on.

- **Vote**: each enabled source gives its points (weight, 1 to 10, set per source) to the country it says for an
  address; the most points win, a tie goes to the first source in the order ipinfo, iplocate, ip2location, rir.
  Defaults 5 / 4 / 3 / 2: two sources that agree outweigh any single one, except IPinfo against the two weakest (a tie
  IPinfo wins). A first try with 4 / 3 / 2 / 1 let IPLocate win every dispute against IP2Location and the registries
  together (3 against 2 + 1, a tie): measured on the real files, IPLocate kept its country on 100 % of its addresses.
  With 5 / 4 / 3 / 2: IPLocate 99.1 %, IP2Location 98.9 %, registries 94.5 %; 7.3 % of IPv4 addresses are disputed.
- **Algorithm**: each source is held as sorted, non-overlapping ranges in typed arrays (10 bytes a range in IPv4, 34 in
  IPv6), touching ranges of a country joined as they are read; a k-way sweep over the sources yields every segment
  where the same sources vote, and its winner. Measured on IPLocate + IP2Location + registries: 1.15 million segments,
  248 countries, about 17 s (mostly reading the files) and about 425 MB resident, below the former IPinfo-only peak.
- **Snapshots** (`geoip_snapshots`, `geoip_source_ranges`): what each source said the last time it was downloaded,
  under its checksum. A source whose published file did not change is loaded from its snapshot instead of downloaded
  (changing points rebuilds the lists in seconds); a lookup reads each source's snapshot to show its vote. Ranges of a
  snapshot the dataset in force no longer uses are deleted after a successful run. They replace the former `@ipinfo`
  coverage chunks.
- **IP2Location**: `DB1LITECSVIPV6` (IPv4 as IPv4-mapped IPv6, one file for both versions; BIN/MMDB need a reader, CIDR
  is one file per version). It answers `200` with a short text (`NO PERMISSION`, download limit) instead of a ZIP: the
  reader quotes it. No published checksum and one download a month asked: the snapshot is reused within its month and
  refreshed from the 3rd of the next one; the checksum is the MD5 of the archive. The token is checked by asking for
  the download link (redirect not followed).
- **IPLocate**: public GitHub repository, Git LFS. The LFS pointer (`raw.githubusercontent.com`) gives SHA-256 and
  size; the archive comes from `media.githubusercontent.com`. No account.
- **ZIP**: read as it arrives (local headers, stored or deflated members, CRC-32 and size checked); no dependency.
- **API**: `PUT /geoip/sources/{name}` (enabled, token, weight), `DELETE` and `POST …/test` for the add-ons; the old
  `/sources/rir` and `/sources/ipinfo` paths are the same routes. Status: `providers` (points, IPv4 addresses placed and
  kept), countries' `v4Disputed` (replaces `v4FromIpinfo`); lookup: `votes`. `X-HiPe-GeoIP-Sources` lists the sources
  actually used.

## Refreshing one file

Added at the user's request, with the providers' limits in mind.

- **One snapshot per file** (each registry, each add-on) instead of one per source: a sync downloads only the files
  whose published checksum changed, and a refresh can target one registry. The registries still vote as one source
  (their five files together). Snapshots of the former layout (`rir`) are deleted at the next run.
- **Refresh** (`POST /geoip/files/{file}/refresh`): that file is checked with its provider (IP2Location downloaded
  whatever the month), the others are read from their snapshots without any request, then the lists are rebuilt. It
  goes through the GeoIP job (`runNow` now passes an input to the job) so it never overlaps a full run.
- **Limits** (`GEOIP_REFRESH_RULES`, shared with the UI): a pause per file (10 min registries and IPLocate, 30 min
  IPinfo, 24 h IP2Location) and a quota of downloads in a sliding window for the providers that limit them (IPinfo 8
  in 24 h, keeping 2 of its 10 a day for the job; IP2Location 3 in 30 days). Downloads (job and manual) are recorded per
  file (`geoip_file_usage`, last 31 days). Checked before the job starts (a refused refresh is not a failed run), then
  claimed atomically inside it (one refresh when two replicas get a click at once). The quotas do not stop the job's
  own downloads, which already happen only when a file changed (IP2Location: monthly).

## Decisions on the former open points

- Settings: `jobs.geoipSchedule` (empty by default) and `geoip.groups` (name → expression, checked as a whole:
  names, references, cycles).
- No DB-IP fallback: the IPinfo add-on covers the need for a more precise source.
- Before the first sync: `503` problem+json `geoip.not_ready`, so that a firewall keeps its previous list (an empty
  allowlist would block everyone).
- Unknown country code: `400` `geoip.unknown_country`; invalid expression: `400` `geoip.invalid_expression`; unknown
  group: `400` in an expression, `404` at `/groups/{name}`. A valid code without any block gives an empty list.
