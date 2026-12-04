import type { ThreatFeedSyncSummary } from '@hipe/shared/types/threatFeed.types.ts';
import { aggregateBlocks } from '@hipe/shared/utils/cidrAggregation.ts';
import { bigIntToIpString, type ParsedCidr, parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { isFullyInRfc1918 } from '@hipe/shared/utils/rfc1918.ts';
import { extractCandidates } from '@hipe/shared/utils/threatFeedParser.ts';
import { connectorActor } from '../auth/actor.ts';
import { logger } from '../config/logger.ts';
import { threatFeedEntries, threatFeedLastSuccess, threatFeedRuns } from '../config/metrics.ts';
import { AppError } from '../errors.ts';
import { IpEntryModel } from '../models/ip.model.ts';
import { type ThreatFeedSourceDocument, ThreatFeedSourceModel } from '../models/threatFeedSource.model.ts';
import { guardedRequest } from './crowdsec/netGuard.ts';
import { getAllowedHostEntries } from './crowdsec/networkSettings.service.ts';
import { extendIpEntriesExpiry, type IpEntryDraft, insertIpEntries } from './ip.service.ts';
import { activeEntryFilter, buildRangeIndex, loadRangeIndex, type RangeIndex } from './rangeIndex.ts';
import { getSetting } from './settings.service.ts';

const USER_AGENT = 'HiPe-ThreatFeedSync/1.0 (+https://github.com/DNKreis/HiPe)';
const FETCH_TIMEOUT_MS = 30_000;
const MAX_FEED_BYTES = 64 * 1024 * 1024;
const MAX_REDIRECTS = 3;

export interface ThreatFeedSourceRunResult extends ThreatFeedSyncSummary {
  name: string;
}

export interface ThreatFeedRunResult {
  sources: ThreatFeedSourceRunResult[];
  totalCreated: number;
}

// A URL as errors show it: without its query, which may hold a secret (token=…, signed download links).
const shown = (url: URL) => `${url.origin}${url.pathname}`;

interface FetchOptions {
  maxBytes?: number;
  accept?: string;
  timeoutMs?: number;
  onData?: (chunk: Buffer) => void;
}

// Feed URLs are configured by administrators but still fetched through the outbound guard (private, link-local and
// cloud metadata addresses refused unless allowed, size and time bounded). Redirects are followed by hand, each hop
// being checked again.
async function fetchGuarded(
  rawUrl: string,
  { maxBytes = MAX_FEED_BYTES, accept = 'text/plain, */*', timeoutMs = FETCH_TIMEOUT_MS, onData }: FetchOptions
): Promise<string> {
  const allowedHosts = await getAllowedHostEntries();
  let url = new URL(rawUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error(`Unsupported URL scheme: ${shown(url)}`);
    const res = await guardedRequest(new URL(url.origin), `${url.pathname}${url.search}`, {
      allowedHosts,
      timeoutMs,
      maxBytes,
      headers: { 'User-Agent': USER_AGENT, Accept: accept },
      onData,
    });
    if (res.status >= 300 && res.status < 400 && res.location) {
      url = new URL(res.location, url);
      continue;
    }
    if (res.status < 200 || res.status >= 300) throw new Error(`HTTP ${res.status} while fetching ${shown(url)}`);
    return res.body;
  }
  throw new Error(`Too many redirects while fetching ${shown(new URL(rawUrl))}`);
}

export function fetchFeedText(rawUrl: string, options: Omit<FetchOptions, 'onData'> = {}): Promise<string> {
  return fetchGuarded(rawUrl, options);
}

// One request, redirects not followed: the status, the redirect target and a short body (checking a download link
// without downloading the file).
export async function probeFeed(
  rawUrl: string,
  { maxBytes = 64 * 1024, timeoutMs = FETCH_TIMEOUT_MS }: { maxBytes?: number; timeoutMs?: number } = {}
): Promise<{ status: number; location?: string; body: string }> {
  const url = new URL(rawUrl);
  if (url.protocol !== 'https:') throw new Error(`Unsupported URL scheme: ${shown(url)}`);
  const res = await guardedRequest(new URL(url.origin), `${url.pathname}${url.search}`, {
    allowedHosts: await getAllowedHostEntries(),
    timeoutMs,
    maxBytes,
    headers: { 'User-Agent': USER_AGENT, Accept: '*/*' },
  });
  return { status: res.status, location: res.location, body: res.body };
}

// Same, the body going to onData as it arrives (large files).
export async function streamFeed(
  rawUrl: string,
  onData: (chunk: Buffer) => void,
  options: Omit<FetchOptions, 'onData'> = {}
): Promise<void> {
  await fetchGuarded(rawUrl, { ...options, onData });
}

// Entries of this source that are no longer listed as such but still entirely listed: a parent block made by the
// supernet job out of several of its entries. Without a refresh it would expire and leave the range uncovered until
// the entries are imported again.
async function mergedParentsStillListed(
  source: ThreatFeedSourceDocument,
  parsedByCidr: Map<string, ParsedCidr>
): Promise<string[]> {
  const own = await IpEntryModel.find({ source: 'external_feed', addedBy: `threat-feed:${source.name}` })
    .select('cidr ipStart ipEnd version')
    .lean();
  const parents = own.filter((e) => !parsedByCidr.has(e.cidr));
  if (parents.length === 0) return [];

  // Listed ranges: the blocks of the feed and the larger blocks they form together (same merge as the supernet job).
  const listed = [...parsedByCidr.values()].map((p) => ({ ipStart: p.ipStart, ipEnd: p.ipEnd, version: p.version }));
  for (const version of [4, 6] as const) {
    const blocks = [...parsedByCidr.values()]
      .filter((p) => p.version === version)
      .map((p) => ({
        id: p.cidr,
        ipStart: BigInt(p.ipStart),
        ipEnd: BigInt(p.ipEnd),
        prefixLength: p.prefixLength,
        expiresAt: null,
        categories: [],
      }));
    for (const merge of aggregateBlocks(blocks, version === 4 ? 32 : 128)) {
      const parsed = parseToCidr(`${bigIntToIpString(merge.ipStart, version)}/${merge.prefixLength}`);
      listed.push({ ipStart: parsed.ipStart, ipEnd: parsed.ipEnd, version });
    }
  }
  const index = buildRangeIndex(listed);
  return parents.filter((e) => index.covers(e)).map((e) => e.cidr);
}

// One source: download, parse, then create the new entries in bulk (one history write) and push back the expiry of
// the entries still listed. `covered` indexes the active entries (built once per run).
async function syncOneSource(source: ThreatFeedSourceDocument, covered: RangeIndex): Promise<ThreatFeedSyncSummary> {
  const text = await fetchFeedText(source.url);
  const rawCandidates = extractCandidates(text, source.format, source.commentPrefix);

  // Validation, deduplication on the normalised CIDR, RFC 1918 exclusion (IPv4 only).
  const parsedByCidr = new Map<string, ParsedCidr>();
  let skippedInvalid = 0;
  let skippedRfc1918 = 0;
  for (const candidate of rawCandidates) {
    let parsed: ParsedCidr;
    try {
      parsed = parseToCidr(candidate);
    } catch {
      skippedInvalid += 1;
      continue;
    }
    if (parsed.version === 4 && isFullyInRfc1918(BigInt(parsed.ipStart), BigInt(parsed.ipEnd))) {
      skippedRfc1918 += 1;
      continue;
    }
    parsedByCidr.set(parsed.cidr, parsed);
  }

  const cidrs = [...parsedByCidr.keys()];
  const existing = await IpEntryModel.find({ cidr: { $in: cidrs } }).select('cidr source');
  const existingSource = new Map(existing.map((e) => [e.cidr, e.source]));

  // Addresses already covered by an active entry (any list) are not imported:
  //  - whitelist / greylist: a more specific entry would win (longest prefix match) and override that decision;
  //  - blacklist: redundant.
  const toCreate: IpEntryDraft[] = [];
  const toRefresh: string[] = [];
  let skippedExisting = 0;
  let skippedCovered = 0;
  const expiresAt = new Date(Date.now() + getSetting('jobs.threatFeedsTtlHours') * 3_600_000);

  for (const [cidr, parsed] of parsedByCidr) {
    const knownSource = existingSource.get(cidr);
    if (knownSource === 'external_feed') toRefresh.push(cidr);
    else if (knownSource !== undefined) skippedExisting += 1;
    else if (covered.covers(parsed)) skippedCovered += 1;
    else {
      toCreate.push({
        cidr: parsed,
        list: source.list,
        source: 'external_feed',
        categories: [source.category],
        notes: `Imported from threat feed "${source.name}"`,
        expiresAt,
      });
    }
  }

  // A CIDR created meanwhile (by another source or a concurrent run) is a duplicate: skipped, not an error.
  const { inserted, duplicates } = await insertIpEntries(toCreate, connectorActor(`threat-feed:${source.name}`));
  toRefresh.push(...(await mergedParentsStillListed(source, parsedByCidr)));
  await extendIpEntriesExpiry(toRefresh, expiresAt);

  return {
    fetched: rawCandidates.length,
    created: inserted.length,
    refreshed: toRefresh.length,
    skippedExisting: skippedExisting + duplicates,
    skippedInvalid,
    skippedRfc1918,
    skippedCovered,
  };
}

async function syncAndPersist(
  source: ThreatFeedSourceDocument,
  covered: RangeIndex
): Promise<ThreatFeedSourceRunResult> {
  let summary: ThreatFeedSyncSummary;
  try {
    summary = await syncOneSource(source, covered);
  } catch (err) {
    summary = {
      fetched: 0,
      created: 0,
      refreshed: 0,
      skippedExisting: 0,
      skippedInvalid: 0,
      skippedRfc1918: 0,
      skippedCovered: 0,
      error: (err as Error).message,
    };
  }

  // Log and metrics per source: scheduled and manual runs alike.
  const skipped =
    summary.skippedExisting + summary.skippedInvalid + summary.skippedRfc1918 + (summary.skippedCovered ?? 0);
  threatFeedRuns.inc({ source: source.name, outcome: summary.error ? 'error' : 'ok' });
  threatFeedEntries.inc({ source: source.name, kind: 'created' }, summary.created);
  threatFeedEntries.inc({ source: source.name, kind: 'refreshed' }, summary.refreshed);
  threatFeedEntries.inc({ source: source.name, kind: 'skipped' }, skipped);
  if (summary.error) {
    logger.error(
      { event: 'threat_feed_sync_failed', source: source.name, err: summary.error },
      `Synchronisation of source "${source.name}" failed`
    );
  } else {
    threatFeedLastSuccess.set({ source: source.name }, Date.now() / 1000);
    logger.info(
      {
        event: 'threat_feed_sync',
        source: source.name,
        fetched: summary.fetched,
        created: summary.created,
        refreshed: summary.refreshed,
        skipped,
      },
      `Source "${source.name}" synchronised`
    );
  }

  source.lastSyncAt = new Date();
  source.lastSyncSummary = summary;
  await source.save();
  return { name: source.name, ...summary };
}

function loadActiveCoverage(): Promise<RangeIndex> {
  return loadRangeIndex(activeEntryFilter());
}

export async function runThreatFeedSync(): Promise<ThreatFeedRunResult> {
  const sources = await ThreatFeedSourceModel.find({ active: true });
  const covered = await loadActiveCoverage();
  const results: ThreatFeedSourceRunResult[] = [];
  for (const source of sources) results.push(await syncAndPersist(source, covered));
  return { sources: results, totalCreated: results.reduce((sum, r) => sum + r.created, 0) };
}

export async function runThreatFeedSyncOne(id: string): Promise<ThreatFeedSourceRunResult> {
  const source = await ThreatFeedSourceModel.findById(id);
  if (!source) throw new AppError(404, 'threat_feed.not_found', `Threat feed source not found: ${id}`);
  return syncAndPersist(source, await loadActiveCoverage());
}
