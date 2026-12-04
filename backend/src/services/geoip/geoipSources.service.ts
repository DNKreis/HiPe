import { GEOIP_REFRESH_RULES, geoipFileSource } from '@hipe/shared/schemas/geoip.schemas.ts';
import type { Actor } from '../../auth/actor.ts';
import { AppError } from '../../errors.ts';
import {
  GEOIP_FILE_NAMES,
  GEOIP_SOURCE_NAMES,
  type GeoipFileName,
  GeoipFileUsageModel,
  type GeoipFileUsageRecord,
  GeoipSnapshotModel,
  GeoipSourceConfigModel,
  type GeoipSourceName,
} from '../../models/geoip.model.ts';
import { recordAudit } from '../audit.service.ts';
import {
  decryptForContext,
  encryptForContext,
  isVaultAvailable,
  vaultUnavailableError,
} from '../secrets/vault.service.ts';
import { checkIp2locationToken, IP2LOCATION_ATTRIBUTION } from './ip2location.service.ts';
import { checkIpinfoToken, IPINFO_ATTRIBUTION } from './ipinfo.service.ts';
import { IPLOCATE_ATTRIBUTION } from './iplocate.service.ts';

// The sources of the GeoIP lists, as administrators set them. The registries are on unless turned off; the others
// are add-ons, off until enabled (IPinfo and IP2Location with the token of an account, kept in the secret vault).
//
// When sources disagree on an address, each one gives its points to the country it says and the most points win
// (geoip.service.ts). The defaults rank the sources by how they place addresses: where they are used and refreshed
// daily (IPinfo, IPLocate), where they are used but refreshed monthly with a coarser precision (IP2Location LITE),
// where they are registered (the registries). Two sources that agree outweigh any single one (IP2Location and the
// registries, 3 + 2, beat IPLocate, 4), except IPinfo against the two weakest (5 against 5: a tie). A tie goes to the
// source listed first in GEOIP_SOURCE_NAMES. Measured on the real files (IPLocate, IP2Location, registries), the
// sources disagree on about 7 % of IPv4 addresses.

export { GEOIP_SOURCE_NAMES, type GeoipSourceName };

export const DEFAULT_WEIGHTS: Record<GeoipSourceName, number> = { ipinfo: 5, iplocate: 4, ip2location: 3, rir: 2 };

const TOKEN_CHECKS = {
  ipinfo: checkIpinfoToken,
  ip2location: checkIp2locationToken,
} as const;
type TokenSource = keyof typeof TOKEN_CHECKS;
const hasToken = (name: GeoipSourceName): name is TokenSource => name in TOKEN_CHECKS;
const tokenContext = (name: TokenSource) => `geoip-addon:${name}:token`;

const LABELS: Record<GeoipSourceName, string> = {
  rir: 'the registries',
  ipinfo: 'IPinfo',
  ip2location: 'IP2Location',
  iplocate: 'IPLocate',
};

// Licence notices: CC BY-SA 4.0 for the three add-ons; the registries ask for none.
export const ATTRIBUTIONS: Partial<Record<GeoipSourceName, string>> = {
  ipinfo: IPINFO_ATTRIBUTION,
  iplocate: IPLOCATE_ATTRIBUTION,
  ip2location: IP2LOCATION_ATTRIBUTION,
};

export interface GeoipSourceView {
  enabled: boolean;
  weight: number;
  hasToken: boolean;
  fetchedAt: string | null; // last download of the source's file
  updatedBy: string | null;
  updatedAt: string | null;
}

const defaultEnabled = (name: GeoipSourceName) => name === 'rir';

// When a manual refresh of a file is allowed again: after its pause, and once its quota of downloads has room.
export function nextRefreshAt(
  file: GeoipFileName,
  usage: Pick<GeoipFileUsageRecord, 'downloads' | 'refreshedAt'> | null | undefined,
  now = new Date()
): { at: Date | null; recentDownloads: number } {
  const rule = GEOIP_REFRESH_RULES[file];
  let at = 0;
  if (usage?.refreshedAt) at = usage.refreshedAt.getTime() + rule.cooldownMinutes * 60_000;
  const windowMs = (rule.quota?.hours ?? 24) * 3600_000;
  const recent = (usage?.downloads ?? [])
    .map((d) => d.getTime())
    .filter((t) => t > now.getTime() - windowMs)
    .sort((a, b) => a - b);
  if (rule.quota && recent.length >= rule.quota.downloads) {
    // Room again when enough of the recent downloads leave the window.
    at = Math.max(at, (recent[recent.length - rule.quota.downloads] as number) + windowMs);
  }
  return { at: at > now.getTime() ? new Date(at) : null, recentDownloads: recent.length };
}

export interface GeoipFileView {
  fetchedAt: string | null;
  refreshedAt: string | null;
  recentDownloads: number;
  nextRefreshAt: string | null;
}

export async function getGeoipSources(): Promise<
  Record<GeoipSourceName, GeoipSourceView> & { files: Record<GeoipFileName, GeoipFileView> }
> {
  const [configs, snapshots, usages] = await Promise.all([
    GeoipSourceConfigModel.find().select('+token').lean(),
    GeoipSnapshotModel.find().select('fetchedAt').lean(),
    GeoipFileUsageModel.find().lean(),
  ]);
  const now = new Date();
  const files = {} as Record<GeoipFileName, GeoipFileView>;
  for (const file of GEOIP_FILE_NAMES) {
    const usage = usages.find((u) => u._id === file);
    const next = nextRefreshAt(file, usage, now);
    files[file] = {
      fetchedAt: snapshots.find((s) => s._id === file)?.fetchedAt.toISOString() ?? null,
      refreshedAt: usage?.refreshedAt?.toISOString() ?? null,
      recentDownloads: next.recentDownloads,
      nextRefreshAt: next.at?.toISOString() ?? null,
    };
  }
  const out = { files } as Record<GeoipSourceName, GeoipSourceView> & { files: Record<GeoipFileName, GeoipFileView> };
  for (const name of GEOIP_SOURCE_NAMES) {
    const doc = configs.find((c) => c._id === name);
    // The registries: their most recent download.
    const fetched = GEOIP_FILE_NAMES.filter((f) => geoipFileSource(f) === name)
      .map((f) => files[f].fetchedAt)
      .filter((d): d is string => d !== null)
      .sort();
    out[name] = {
      enabled: doc?.enabled ?? defaultEnabled(name),
      weight: doc?.weight ?? DEFAULT_WEIGHTS[name],
      hasToken: Boolean(doc?.token),
      fetchedAt: fetched.at(-1) ?? null,
      updatedBy: doc?.updatedBy ?? null,
      updatedAt: doc?.updatedAt?.toISOString() ?? null,
    };
  }
  return out;
}

export async function hasStoredSourceToken(): Promise<boolean> {
  return (await GeoipSourceConfigModel.countDocuments({ token: { $ne: null } })) > 0;
}

export interface EnabledSource {
  name: GeoipSourceName;
  weight: number;
  token: string | null;
}

// The sources a synchronisation uses, in priority order (ties), with their tokens.
export async function enabledGeoipSources(): Promise<EnabledSource[]> {
  const configs = await GeoipSourceConfigModel.find().select('+token').lean();
  const out: EnabledSource[] = [];
  for (const name of GEOIP_SOURCE_NAMES) {
    const doc = configs.find((c) => c._id === name);
    if (!(doc?.enabled ?? defaultEnabled(name))) continue;
    if (hasToken(name) && !doc?.token) continue;
    out.push({
      name,
      weight: doc?.weight ?? DEFAULT_WEIGHTS[name],
      token: hasToken(name) && doc?.token ? decryptForContext(doc.token, tokenContext(name)) : null,
    });
  }
  return out;
}

export async function sourceToken(name: GeoipSourceName): Promise<string | null> {
  if (!hasToken(name)) return null;
  const doc = await GeoipSourceConfigModel.findById(name).select('+token').lean();
  return doc?.enabled && doc.token ? decryptForContext(doc.token, tokenContext(name)) : null;
}

export async function checkSourceToken(name: GeoipSourceName): Promise<{ ok: boolean; error: string | null }> {
  if (!hasToken(name)) return { ok: false, error: `${LABELS[name]} has no token` };
  const token = await sourceToken(name);
  return token ? TOKEN_CHECKS[name](token) : { ok: false, error: `${LABELS[name]} is not enabled` };
}

// Enables, disables, sets the points, or changes the token (checked with the provider before it is stored).
export async function updateGeoipSource(
  name: GeoipSourceName,
  input: { enabled?: boolean; token?: string; weight?: number },
  actor: Actor
): Promise<void> {
  const current = await GeoipSourceConfigModel.findById(name).select('+token');
  const set: Record<string, unknown> = { updatedBy: actor.name, updatedAt: new Date() };
  if (input.token !== undefined) {
    if (!hasToken(name)) throw new AppError(400, 'geoip.no_token', `${LABELS[name]} takes no token`);
    if (!isVaultAvailable()) throw vaultUnavailableError();
    const check = await TOKEN_CHECKS[name](input.token);
    if (!check.ok) throw new AppError(400, `geoip.${name}_token_refused`, check.error ?? 'Token refused');
    set.token = encryptForContext(input.token, tokenContext(name));
  }
  if (input.enabled !== undefined) set.enabled = input.enabled;
  if (input.weight !== undefined) set.weight = input.weight;
  if (current === null && set.enabled === undefined) set.enabled = defaultEnabled(name);
  if (hasToken(name) && (set.enabled ?? current?.enabled) === true && !(set.token ?? current?.token)) {
    throw new AppError(
      400,
      `geoip.${name}_token_missing`,
      `Give the token of your ${LABELS[name]} account to enable ${LABELS[name]}`
    );
  }
  await GeoipSourceConfigModel.updateOne({ _id: name }, { $set: set }, { upsert: true });
  // Another account: what the previous one downloaded is not reused.
  if (set.token !== undefined) await GeoipSnapshotModel.deleteOne({ _id: name as GeoipFileName });
  await recordAudit(
    {
      action: `geoip.${name}.update`,
      targetType: 'geoip_source',
      targetName: name,
      fields: Object.keys(input),
    },
    actor
  );
}

// Removes an add-on and its token. The lists keep its data until the next synchronisation.
export async function removeGeoipSource(name: GeoipSourceName, actor: Actor): Promise<void> {
  if (name === 'rir') throw new AppError(400, 'geoip.builtin_source', 'The registries can be turned off, not removed');
  await GeoipSourceConfigModel.deleteOne({ _id: name });
  await GeoipSnapshotModel.deleteOne({ _id: name });
  await recordAudit({ action: `geoip.${name}.remove`, targetType: 'geoip_source', targetName: name }, actor);
}
