import type {
  AllowlistActionResult,
  AllowlistAddInput,
  AllowlistCreateInput,
  AllowlistRemoveInput,
  CrowdSecActionErrorCode,
  CrowdSecAllowlistItem,
  CrowdSecAllowlistsPage,
} from '@hipe/shared/types/crowdsec.types.ts';
import { type ParsedCidr, parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import type { Actor } from '../../auth/actor.ts';
import { crowdsecActions } from '../../config/crowdsecMetrics.ts';
import { AppError } from '../../errors.ts';
import { type CrowdSecInstanceDocument, CrowdSecInstanceModel } from '../../models/crowdSecInstance.model.ts';
import { IpEntryModel } from '../../models/ip.model.ts';
import { recordAudit } from '../audit.service.ts';
import { geoOfText } from '../geoip/geoipIndex.ts';
import { deleteIpEntry } from '../ip.service.ts';
import { activeEntryFilter, loadRangeIndex } from '../rangeIndex.ts';
import { isVaultAvailable, vaultUnavailableError } from '../secrets/vault.service.ts';
import { MIN_RANGE_PREFIX_V4, MIN_RANGE_PREFIX_V6 } from './decisionSync.service.ts';
import { readInstanceSecrets } from './instance.service.ts';
import { fetchAllowlists, type LapiAllowlist, type LapiConnection, LapiError, loginMachine } from './lapiClient.ts';
import { parseLapiUrl } from './netGuard.ts';
import { getAllowedHostEntries } from './networkSettings.service.ts';
import {
  RelayError,
  relayAddToAllowlist,
  relayConnection,
  relayCreateAllowlist,
  relayRemoveFromAllowlist,
} from './relayClient.ts';

// CrowdSec allowlists (centralised, CrowdSec >= 1.6.8): read through the LAPI with the machine account, written
// through the relay (the LAPI has no write route, see docs/crowdsec-lapi-poc.md).

const MAX_ITEMS_PER_INSTANCE = 5000;
// Go's zero time: what the LAPI returns for an entry that never expires.
const NO_EXPIRY_BEFORE = Date.UTC(1971, 0, 1);

function connectionFor(doc: CrowdSecInstanceDocument, allowedHosts: LapiConnection['allowedHosts']): LapiConnection {
  const { url } = parseLapiUrl(doc.lapiUrl, { allowInsecureHttp: doc.allowInsecureHttp });
  return { baseUrl: url, tlsVerify: doc.tlsVerify, caPem: doc.caCertPem, allowedHosts };
}

function errorCode(err: unknown): CrowdSecActionErrorCode {
  if (err instanceof LapiError || err instanceof RelayError) return err.code;
  return 'network_error';
}

function expiryOf(raw: string | undefined): string | null {
  if (!raw) return null;
  const ms = Date.parse(raw);
  return Number.isNaN(ms) || ms < NO_EXPIRY_BEFORE ? null : new Date(ms).toISOString();
}

async function readLists(doc: CrowdSecInstanceDocument, conn: LapiConnection): Promise<LapiAllowlist[]> {
  const secrets = readInstanceSecrets(doc);
  if (!secrets.machine) throw new LapiError('auth_failed', 'no machine account');
  const { token } = await loginMachine(conn, secrets.machine);
  return fetchAllowlists(conn, token);
}

// --- Read ------------------------------------------------------------------------------------------------------

export async function listAllowlists(q: { instanceIds?: string[] }): Promise<CrowdSecAllowlistsPage> {
  const filter: Record<string, unknown> = { active: true };
  if (q.instanceIds?.length) filter._id = { $in: q.instanceIds };
  const instances = await CrowdSecInstanceModel.find(filter).select('+credentials').sort({ name: 1 });
  if (instances.length > 0 && !isVaultAvailable()) throw vaultUnavailableError();
  const allowedHosts = await getAllowedHostEntries();
  const now = Date.now();

  const data: CrowdSecAllowlistItem[] = [];
  const perInstance: CrowdSecAllowlistsPage['instances'] = [];

  for (const doc of instances) {
    const secrets = readInstanceSecrets(doc);
    const info: CrowdSecAllowlistsPage['instances'][number] = {
      instanceId: String(doc._id),
      instanceName: doc.name,
      ok: true,
      writable: Boolean(doc.relayUrl && secrets.relayToken),
      managedList: doc.allowlistName,
      lists: [],
    };
    if (!secrets.machine) {
      info.ok = false;
      info.error = 'no_machine_credentials';
      perInstance.push(info);
      continue;
    }
    try {
      const lists = await readLists(doc, connectionFor(doc, allowedHosts));
      let kept = 0;
      for (const list of lists) {
        let count = 0;
        for (const item of list.items) {
          const expiresAt = expiryOf(item.expiration);
          if (expiresAt && Date.parse(expiresAt) <= now) continue; // expired, not purged yet
          count += 1;
          if (kept >= MAX_ITEMS_PER_INSTANCE) continue;
          kept += 1;
          data.push({
            instanceId: info.instanceId,
            instanceName: doc.name,
            allowlist: list.name,
            consoleManaged: list.console_managed === true,
            value: item.value,
            description: item.description || null,
            createdAt: item.created_at ?? null,
            expiresAt,
            hipeWhitelist: null,
            inHipeBlacklist: false,
          });
        }
        info.lists.push({
          name: list.name,
          description: list.description || null,
          consoleManaged: list.console_managed === true,
          count,
        });
      }
    } catch (err) {
      info.ok = false;
      info.error = errorCode(err);
    }
    perInstance.push(info);
  }

  await enrich(data, now);
  data.sort(
    (a, b) =>
      a.instanceName.localeCompare(b.instanceName) ||
      a.allowlist.localeCompare(b.allowlist) ||
      a.value.localeCompare(b.value, 'en', { numeric: true })
  );
  return { data, instances: perInstance };
}

// HiPe state of each entry: in the whitelist (exactly, or under a larger entry), in the blacklist.
async function enrich(items: CrowdSecAllowlistItem[], now: number): Promise<void> {
  if (items.length === 0) return;
  const parsed = new Map<CrowdSecAllowlistItem, ParsedCidr>();
  for (const item of items) {
    try {
      parsed.set(item, parseToCidr(item.value));
    } catch {
      /* unparsable value: no enrichment */
    }
  }
  const cidrs = [...new Set([...parsed.values()].map((p) => p.cidr))];
  const active = activeEntryFilter(new Date(now));
  const exact = await IpEntryModel.find({ cidr: { $in: cidrs }, list: { $in: ['whitelist', 'blacklist'] }, ...active })
    .select('cidr list')
    .lean();
  const exactWhite = new Set(exact.filter((e) => e.list === 'whitelist').map((e) => e.cidr));
  const exactBlack = new Set(exact.filter((e) => e.list === 'blacklist').map((e) => e.cidr));
  const whitelist = await loadRangeIndex({ list: 'whitelist', ...active });

  for (const item of items) {
    const p = parsed.get(item);
    if (p) {
      item.hipeWhitelist = exactWhite.has(p.cidr) ? 'exact' : whitelist.covers(p) ? 'covered' : null;
      item.inHipeBlacklist = exactBlack.has(p.cidr);
    }
    item.geo = geoOfText(item.value);
  }
}

// --- Write -----------------------------------------------------------------------------------------------------

async function loadWritable(instanceId: string) {
  if (!isVaultAvailable()) throw vaultUnavailableError();
  const doc = await CrowdSecInstanceModel.findById(instanceId).select('+credentials');
  if (!doc) throw new AppError(404, 'crowdsec.instance_not_found', `CrowdSec instance not found: ${instanceId}`);
  if (!doc.active) throw new AppError(409, 'crowdsec.instance_inactive', 'Activate the instance first');
  const secrets = readInstanceSecrets(doc);
  if (!doc.relayUrl || !secrets.relayToken) {
    throw new AppError(409, 'crowdsec.no_relay', 'No allowlist relay is configured for this instance', {
      reason: 'no_relay',
    });
  }
  const allowedHosts = await getAllowedHostEntries();
  return { doc, secrets, allowedHosts, relay: relayConnection(doc, allowedHosts), relayToken: secrets.relayToken };
}

// A relay or LAPI failure becomes a problem response carrying the connector code (translated by the UI).
function relayFailure(err: unknown, action: string): never {
  if (err instanceof AppError) throw err;
  const code = errorCode(err);
  crowdsecActions.inc({ action, outcome: 'partial' });
  const status = code === 'allowlist_not_found' ? 404 : code === 'allowlist_exists' ? 409 : 502;
  throw new AppError(status, 'crowdsec.allowlist_failed', `Allowlist change failed (${code})`, { reason: code });
}

// A console-managed list is overwritten by the console: changing it from HiPe would not last. Checked when the
// machine account can read the lists; otherwise the relay is trusted.
async function assertNotConsoleManaged(
  doc: CrowdSecInstanceDocument,
  allowedHosts: LapiConnection['allowedHosts'],
  name: string
): Promise<void> {
  if (!readInstanceSecrets(doc).machine) return;
  let lists: LapiAllowlist[];
  try {
    lists = await readLists(doc, connectionFor(doc, allowedHosts));
  } catch {
    return; // reading is only a guard: the write itself decides
  }
  if (lists.find((l) => l.name === name)?.console_managed) {
    throw new AppError(
      409,
      'crowdsec.allowlist_console_managed',
      `Allowlist "${name}" is managed from the CrowdSec console: change it there`
    );
  }
}

export async function addAllowlistEntry(input: AllowlistAddInput, actor: Actor): Promise<AllowlistActionResult> {
  let parsed: ParsedCidr;
  try {
    parsed = parseToCidr(input.value);
  } catch (err) {
    throw new AppError(400, 'crowdsec.invalid_target', (err as Error).message);
  }
  const minPrefix = parsed.version === 4 ? MIN_RANGE_PREFIX_V4 : MIN_RANGE_PREFIX_V6;
  if (parsed.prefixLength < minPrefix) {
    throw new AppError(400, 'crowdsec.range_too_broad', `Range too broad: the minimum prefix is /${minPrefix}`);
  }
  const single = parsed.prefixLength === (parsed.version === 4 ? 32 : 128);
  const value = single ? parsed.cidr.split('/')[0] : parsed.cidr;
  const comment = (input.comment ?? '')
    // biome-ignore lint/suspicious/noControlCharactersInRegex: strips control characters from user input on purpose
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, 200);

  const { doc, allowedHosts, relay, relayToken } = await loadWritable(input.instanceId);
  const allowlist = input.allowlist ?? doc.allowlistName;
  await assertNotConsoleManaged(doc, allowedHosts, allowlist);
  try {
    await relayAddToAllowlist(relay, relayToken, allowlist, {
      values: [value],
      ...(input.durationSeconds ? { expirationSeconds: input.durationSeconds } : {}),
      ...(comment ? { comment } : {}),
    });
  } catch (err) {
    relayFailure(err, 'allowlist_add');
  }

  crowdsecActions.inc({ action: 'allowlist_add', outcome: 'complete' });
  await recordAudit(
    {
      action: 'crowdsec.allowlist.add',
      targetType: 'ip',
      targetId: parsed.cidr,
      targetName: `${parsed.cidr} → ${doc.name}/${allowlist}`,
      fields: ['allowlist', ...(input.durationSeconds ? ['durationSeconds'] : []), ...(comment ? ['comment'] : [])],
    },
    actor
  );
  return { instanceId: String(doc._id), instanceName: doc.name, allowlist, value };
}

export async function removeAllowlistEntry(input: AllowlistRemoveInput, actor: Actor): Promise<AllowlistActionResult> {
  // The value is passed as stored in CrowdSec (cscli matches the spelling); it only has to be an IP or a CIDR.
  const value = input.value.trim();
  let parsed: ParsedCidr;
  try {
    parsed = parseToCidr(value);
  } catch (err) {
    throw new AppError(400, 'crowdsec.invalid_target', (err as Error).message);
  }

  const { doc, allowedHosts, relay, relayToken } = await loadWritable(input.instanceId);
  await assertNotConsoleManaged(doc, allowedHosts, input.allowlist);
  try {
    await relayRemoveFromAllowlist(relay, relayToken, input.allowlist, [value]);
  } catch (err) {
    relayFailure(err, 'allowlist_remove');
  }

  const result: AllowlistActionResult = {
    instanceId: String(doc._id),
    instanceName: doc.name,
    allowlist: input.allowlist,
    value,
  };
  // Optional: the address is not legitimate, so it leaves the HiPe whitelist too (exact entry only: a larger entry
  // is another decision, left to the administrator).
  if (input.removeHipeWhitelist) {
    const entry = await IpEntryModel.findOne({ cidr: parsed.cidr, list: 'whitelist' }).select('_id').lean();
    if (entry) await deleteIpEntry(String(entry._id), actor);
    result.hipeWhitelistEntryRemoved = Boolean(entry);
  }

  crowdsecActions.inc({ action: 'allowlist_remove', outcome: 'complete' });
  await recordAudit(
    {
      action: 'crowdsec.allowlist.remove',
      targetType: 'ip',
      targetId: parsed.cidr,
      targetName: `${parsed.cidr} ← ${doc.name}/${input.allowlist}`,
      fields: ['allowlist', ...(input.removeHipeWhitelist ? ['removeHipeWhitelist'] : [])],
    },
    actor
  );
  return result;
}

export async function createAllowlist(input: AllowlistCreateInput, actor: Actor): Promise<{ name: string }> {
  const { doc, relay, relayToken } = await loadWritable(input.instanceId);
  const name = input.name ?? doc.allowlistName;
  try {
    await relayCreateAllowlist(relay, relayToken, name, 'Managed from HiPe');
  } catch (err) {
    relayFailure(err, 'allowlist_create');
  }
  crowdsecActions.inc({ action: 'allowlist_create', outcome: 'complete' });
  await recordAudit(
    {
      action: 'crowdsec.allowlist.create',
      targetType: 'crowdsec_instance',
      targetId: String(doc._id),
      targetName: `${doc.name}/${name}`,
    },
    actor
  );
  return { name };
}
