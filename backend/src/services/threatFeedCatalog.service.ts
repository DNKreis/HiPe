import bundledCatalogFile from '@hipe/shared/catalog/threat-feeds.json' with { type: 'json' };
import {
  type AppliedThreatFeedCatalog,
  THREAT_FEED_CATALOG_VERSION,
  type ThreatFeedCatalog,
  type ThreatFeedCatalogEntry,
  type ThreatFeedCatalogItem,
  type ThreatFeedCatalogOrigin,
  threatFeedCatalogEntrySchema,
  threatFeedCatalogFileSchema,
  threatFeedCatalogLooseFileSchema,
} from '@hipe/shared/schemas/admin.schemas.ts';
import packageJson from '../../package.json' with { type: 'json' };
import type { Actor } from '../auth/actor.ts';
import { getConfig } from '../config/env.ts';
import { logger } from '../config/logger.ts';
import redis from '../config/redis.ts';
import { AppError } from '../errors.ts';
import { ThreatFeedSourceModel, type ThreatFeedSourceRecord } from '../models/threatFeedSource.model.ts';
import { recordAudit } from './audit.service.ts';
import { getSetting } from './settings.service.ts';
import { fetchFeedText } from './threatFeedSync.service.ts';

// The catalog lists sources an administrator adds in one click; nothing is added without them (or without
// HIPE_INIT_THREAT_FEEDS=default on the first run). In order of precedence: the operator's file
// (HIPE_THREAT_FEEDS_FILE), the catalog URL setting, the catalog bundled with HiPe.
//
// A newer catalog never changes the sources already added: the ones whose settings differ are only flagged
// ("update"), and the administrator applies the change. A downloaded catalog may also list sources made for a newer
// HiPe (unknown format, category or list, minHipeVersion above this version): they are shown as unsupported, the
// others stay usable. See shared/schemas/admin.schemas.ts for the versioning rules.

const BUNDLED = threatFeedCatalogFileSchema.parse(bundledCatalogFile);
const HIPE_VERSION = packageJson.version;

const CACHE_KEY = 'hipe:threat-feed-catalog';
const CACHE_TTL_SECONDS = 3600;
const ERROR_CACHE_TTL_SECONDS = 300; // a failing URL is retried after 5 minutes, not on every page view
const MAX_CATALOG_BYTES = 1024 * 1024;

type RawSource = { name: string } & Record<string, unknown>;

interface RawCatalog {
  revision: string | null;
  sources: RawSource[];
}

interface CachedRemote {
  url: string;
  fetchedAt: string;
  catalog?: RawCatalog;
  error?: string;
}

interface CatalogSource {
  name: string;
  raw: RawSource;
  entry: ThreatFeedCatalogEntry | null; // null: not usable by this HiPe version
  unsupportedReason: string | null;
}

interface ResolvedCatalog {
  origin: ThreatFeedCatalogOrigin;
  revision: string | null;
  url: string | null;
  remoteError: string | null;
  fetchedAt: string | null;
  sources: CatalogSource[];
}

function versionAbove(version: string, reference: string): boolean {
  const a = version.split('.').map(Number);
  const b = reference.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0);
  }
  return false;
}

// Reads one source of a catalog: usable as it is, or the reason why this HiPe version cannot use it.
function readSource(raw: RawSource): CatalogSource {
  const parsed = threatFeedCatalogEntrySchema.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const field = String(issue?.path[0] ?? '');
    const value = raw[field];
    const reason =
      issue?.code === 'invalid_value' && typeof value === 'string'
        ? `${field} "${value}" is not supported by HiPe ${HIPE_VERSION}`
        : `${issue?.path.join('.') || 'source'}: ${issue?.message}`;
    return { name: raw.name, raw, entry: null, unsupportedReason: reason };
  }
  const { minHipeVersion } = parsed.data;
  if (minHipeVersion && versionAbove(minHipeVersion, HIPE_VERSION)) {
    return { name: raw.name, raw, entry: null, unsupportedReason: `needs HiPe ${minHipeVersion} or later` };
  }
  return { name: raw.name, raw, entry: parsed.data, unsupportedReason: null };
}

function parseRemote(text: string): RawCatalog {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error('the catalog is not valid JSON');
  }
  const parsed = threatFeedCatalogLooseFileSchema.safeParse(json);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new Error(`invalid catalog (${issue?.path.join('.') || 'catalog'}: ${issue?.message})`);
  }
  if (parsed.data.version !== THREAT_FEED_CATALOG_VERSION) {
    throw new Error(
      `catalog version ${parsed.data.version} is not supported (HiPe ${HIPE_VERSION} reads version ` +
        `${THREAT_FEED_CATALOG_VERSION})`
    );
  }
  return { revision: parsed.data.revision ?? null, sources: parsed.data.sources };
}

async function fetchRemote(url: string): Promise<CachedRemote> {
  const fetchedAt = new Date().toISOString();
  try {
    const text = await fetchFeedText(url, { maxBytes: MAX_CATALOG_BYTES, accept: 'application/json' });
    return { url, fetchedAt, catalog: parseRemote(text) };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    logger.warn({ event: 'threat_feed_catalog_fetch_failed', url, error }, 'Could not read the threat feed catalog');
    return { url, fetchedAt, error };
  }
}

const strict = (file: { revision?: string; sources: ThreatFeedCatalogEntry[] }) => ({
  revision: file.revision ?? null,
  sources: file.sources.map((entry) => readSource(entry as RawSource)),
});

async function resolveCatalog({ refresh = false } = {}): Promise<ResolvedCatalog> {
  const fromFile = getConfig().threatFeedCatalog;
  if (fromFile) return { origin: 'file', url: null, remoteError: null, fetchedAt: null, ...strict(fromFile) };

  const url = getSetting('network.threatFeedCatalogUrl');
  if (!url) return { origin: 'builtin', url: null, remoteError: null, fetchedAt: null, ...strict(BUNDLED) };

  let remote: CachedRemote | null = null;
  if (!refresh) {
    const cached = await redis.get(CACHE_KEY);
    if (cached) remote = JSON.parse(cached) as CachedRemote;
    if (remote?.url !== url) remote = null; // the setting changed since
  }
  if (!remote) {
    remote = await fetchRemote(url);
    const ttl = remote.catalog ? CACHE_TTL_SECONDS : ERROR_CACHE_TTL_SECONDS;
    await redis.set(CACHE_KEY, JSON.stringify(remote), 'EX', ttl);
  }
  // Read again on every call: the cache holds the file, what this version supports may change with an upgrade.
  return remote.catalog
    ? {
        origin: 'remote',
        url,
        remoteError: null,
        fetchedAt: remote.fetchedAt,
        revision: remote.catalog.revision,
        sources: remote.catalog.sources.map(readSource),
      }
    : {
        origin: 'builtin',
        url,
        remoteError: remote.error ?? 'unknown error',
        fetchedAt: null,
        ...strict(BUNDLED),
      };
}

// The settings a catalog entry decides, as stored on a source.
function catalogFields(entry: ThreatFeedCatalogEntry) {
  return {
    url: entry.url,
    format: entry.format,
    commentPrefix: entry.commentPrefix ?? '#',
    category: entry.category,
    list: entry.list ?? 'blacklist',
  };
}

type CatalogFields = ReturnType<typeof catalogFields>;
const CATALOG_FIELDS = ['url', 'format', 'commentPrefix', 'category', 'list'] as const;

function differs(source: Pick<ThreatFeedSourceRecord, keyof CatalogFields>, entry: ThreatFeedCatalogEntry): boolean {
  const wanted = catalogFields(entry);
  return CATALOG_FIELDS.some((field) => source[field] !== wanted[field]);
}

// What an entry shows: the fields of the catalog that are text (an unsupported entry may hold anything).
function display(raw: RawSource): Omit<ThreatFeedCatalogItem, 'status' | 'unsupportedReason'> {
  const text = (key: string) => (typeof raw[key] === 'string' ? (raw[key] as string) : undefined);
  return {
    name: raw.name,
    description: text('description'),
    url: text('url'),
    format: text('format'),
    commentPrefix: text('commentPrefix'),
    category: text('category'),
    list: text('list'),
    minHipeVersion: text('minHipeVersion'),
  };
}

export async function getThreatFeedCatalog(options: { refresh?: boolean } = {}): Promise<ThreatFeedCatalog> {
  const catalog = await resolveCatalog(options);
  const existing = new Map(
    (await ThreatFeedSourceModel.find({ name: { $in: catalog.sources.map((s) => s.name) } }).lean()).map((s) => [
      s.name,
      s,
    ])
  );
  return {
    origin: catalog.origin,
    revision: catalog.revision,
    url: catalog.url,
    remoteError: catalog.remoteError,
    fetchedAt: catalog.fetchedAt,
    entries: catalog.sources.map(({ raw, entry, unsupportedReason }) => {
      const source = existing.get(raw.name);
      const status = !entry ? 'unsupported' : !source ? 'available' : differs(source, entry) ? 'update' : 'installed';
      return { ...display(raw), status, unsupportedReason };
    }),
  };
}

// Adds the catalog sources missing from the database and brings the existing ones in line with the catalog (their
// activation is kept). names: null applies every source this HiPe version supports.
export async function applyThreatFeedCatalog(names: string[] | null, actor: Actor): Promise<AppliedThreatFeedCatalog> {
  const { sources } = await resolveCatalog();
  const byName = new Map(sources.map((s) => [s.name, s]));
  const unknown = (names ?? []).filter((name) => !byName.has(name));
  if (unknown.length > 0) {
    throw new AppError(400, 'threat_feed.not_in_catalog', `Not in the threat feed catalog: ${unknown.join(', ')}`);
  }
  const chosen = names ? [...new Set(names)].map((name) => byName.get(name) as CatalogSource) : sources;
  const unsupported = names ? chosen.filter((s) => !s.entry) : [];
  if (unsupported.length > 0) {
    throw new AppError(
      400,
      'threat_feed.unsupported',
      `Not usable by this HiPe version: ${unsupported.map((s) => `${s.name} (${s.unsupportedReason})`).join(', ')}`
    );
  }
  const wanted = chosen.flatMap((s) => (s.entry ? [s.entry] : []));
  const existing = new Map(
    (await ThreatFeedSourceModel.find({ name: { $in: wanted.map((s) => s.name) } })).map((s) => [s.name, s])
  );

  const result: AppliedThreatFeedCatalog = { created: [], updated: [], unchanged: [] };
  for (const entry of wanted) {
    const source = existing.get(entry.name);
    if (!source) {
      // Upsert: a source of the same name added meanwhile (another replica, a double click) is left as it is.
      const outcome = await ThreatFeedSourceModel.updateOne(
        { name: entry.name },
        { $setOnInsert: { name: entry.name, ...catalogFields(entry), active: true } },
        { upsert: true }
      );
      if (outcome.upsertedCount > 0) result.created.push(entry.name);
      else result.unchanged.push(entry.name);
    } else if (differs(source, entry)) {
      source.set(catalogFields(entry));
      await source.save();
      result.updated.push(entry.name);
    } else {
      result.unchanged.push(entry.name);
    }
  }

  for (const [action, list] of [
    ['threat_feed.catalog_add', result.created],
    ['threat_feed.catalog_update', result.updated],
  ] as const) {
    if (list.length === 0) continue;
    await recordAudit({ action, targetType: 'threat_feed', targetName: list.join(', ') }, actor);
  }
  return result;
}

// First run: the whole catalog, unless an administrator already chose (a source exists).
export async function addInitialThreatFeeds(actor: Actor): Promise<void> {
  if (await ThreatFeedSourceModel.exists({})) return;
  const { created } = await applyThreatFeedCatalog(null, actor);
  logger.info(
    { event: 'threat_feed_catalog_added', count: created.length },
    `${created.length} threat feed source(s) added from the catalog`
  );
}
