import type {
  BanInput,
  BanResult,
  CrowdSecActionErrorCode,
  UnblockInput,
  UnblockInstanceResult,
  UnblockResult,
} from '@hipe/shared/types/crowdsec.types.ts';
import { type ParsedCidr, parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { isFullyInRfc1918 } from '@hipe/shared/utils/rfc1918.ts';
import type { Actor } from '../../auth/actor.ts';
import { crowdsecActions } from '../../config/crowdsecMetrics.ts';
import { AppError } from '../../errors.ts';
import { type CrowdSecInstanceDocument, CrowdSecInstanceModel } from '../../models/crowdSecInstance.model.ts';
import { IpEntryModel } from '../../models/ip.model.ts';
import { recordAudit } from '../audit.service.ts';
import { createIpEntry, deleteIpEntry, updateIpEntry } from '../ip.service.ts';
import { isVaultAvailable, vaultUnavailableError } from '../secrets/vault.service.ts';
import { isCoveredByActiveWhitelist, MIN_RANGE_PREFIX_V4, MIN_RANGE_PREFIX_V6 } from './decisionSync.service.ts';
import { readInstanceSecrets } from './instance.service.ts';
import {
  createManualBan,
  deleteDecisionById,
  fetchDecisionsForTarget,
  type LapiConnection,
  type LapiDecision,
  LapiError,
  loginMachine,
} from './lapiClient.ts';
import { type AllowedHostEntry, parseLapiUrl } from './netGuard.ts';
import { getAllowedHostEntries } from './networkSettings.service.ts';

// Control actions from the console: unblock a target and ban it by hand, on HiPe and on the active CrowdSec
// instances. A failing instance does not stop the others: the result details each one.

const MIN_BAN_SECONDS = 60;
const MAX_BAN_SECONDS = 30 * 24 * 3600;
const MIN_WHITELIST_SECONDS = 60;
const MAX_WHITELIST_SECONDS = 30 * 24 * 3600;

function parseTarget(raw: string): { parsed: ParsedCidr; single: boolean; value: string } {
  let parsed: ParsedCidr;
  try {
    parsed = parseToCidr(raw);
  } catch (err) {
    throw new AppError(400, 'crowdsec.invalid_target', (err as Error).message);
  }
  const single = parsed.prefixLength === (parsed.version === 4 ? 32 : 128);
  return { parsed, single, value: single ? parsed.cidr.split('/')[0] : parsed.cidr };
}

async function resolveTargets(instanceIds?: string[]): Promise<CrowdSecInstanceDocument[]> {
  if (!isVaultAvailable()) {
    throw vaultUnavailableError();
  }
  const filter: Record<string, unknown> = { active: true };
  if (instanceIds && instanceIds.length > 0) filter._id = { $in: instanceIds };

  const docs = await CrowdSecInstanceModel.find(filter).select('+credentials').sort({ name: 1 });
  if (instanceIds && instanceIds.length > 0) {
    const found = new Set(docs.map((d) => String(d._id)));
    const missing = instanceIds.filter((id) => !found.has(id));
    if (missing.length > 0) {
      throw new AppError(400, 'crowdsec.instance_inactive', `Instance inactive or not found: ${missing.join(', ')}`);
    }
  }
  if (docs.length === 0) {
    throw new AppError(409, 'crowdsec.no_active_instance', 'No active CrowdSec instance');
  }
  return docs;
}

function connectionFor(doc: CrowdSecInstanceDocument, allowedHosts: AllowedHostEntry[]): LapiConnection {
  const { url } = parseLapiUrl(doc.lapiUrl, { allowInsecureHttp: doc.allowInsecureHttp });
  return { baseUrl: url, tlsVerify: doc.tlsVerify, caPem: doc.caCertPem, allowedHosts };
}

function errorCode(err: unknown): CrowdSecActionErrorCode {
  return err instanceof LapiError ? err.code : 'network_error';
}

function sameTarget(d: LapiDecision, target: ParsedCidr, single: boolean): 'exact' | 'covering' | 'other' {
  const scope = String(d.scope).toLowerCase();
  let cidr: string | null = null;
  try {
    cidr = parseToCidr(String(d.value)).cidr;
  } catch {
    return 'other';
  }
  if (cidr === target.cidr && scope === (single ? 'ip' : 'range')) return 'exact';
  if (scope === 'range') return 'covering';
  return 'other';
}

// --- Unblock -------------------------------------------------------------------------------------------------

export async function unblockTarget(input: UnblockInput, actor: Actor): Promise<UnblockResult> {
  const { parsed, single, value } = parseTarget(input.target);
  const ttl = input.whitelistTtlSeconds;
  if (ttl !== undefined && (ttl < MIN_WHITELIST_SECONDS || ttl > MAX_WHITELIST_SECONDS)) {
    throw new AppError(
      400,
      'crowdsec.invalid_duration',
      `whitelistTtlSeconds must be between ${MIN_WHITELIST_SECONDS} and ${MAX_WHITELIST_SECONDS}`
    );
  }

  const targets = await resolveTargets(input.instanceIds);
  const allowedHosts = await getAllowedHostEntries();

  // Checks first: nothing changes when the whitelist option cannot succeed.
  const existing = await IpEntryModel.findOne({ cidr: parsed.cidr });
  if (ttl !== undefined && existing && existing.list === 'greylist') {
    throw new AppError(
      409,
      'crowdsec.target_in_other_list',
      `${parsed.cidr} is in the greylist: move it before whitelisting it`
    );
  }

  const result: UnblockResult = {
    target: parsed.cidr,
    complete: true,
    hipe: { blacklistEntryRemoved: false, coveredByLargerEntry: null, whitelisted: false, whitelistExpiresAt: null },
    instances: [],
  };

  // 1) HiPe: remove the exact blacklist entry (managed or manual: it is an explicit decision of the admin).
  if (existing && existing.list === 'blacklist') {
    await deleteIpEntry(String(existing._id), actor);
    result.hipe.blacklistEntryRemoved = true;
  }

  // 2) HiPe: optional temporary whitelist (e.g. to prevent an immediate re-ban).
  if (ttl !== undefined) {
    if (existing && existing.list === 'whitelist') {
      result.hipe.whitelisted = true;
      result.hipe.whitelistExpiresAt = existing.expiresAt ? existing.expiresAt.toISOString() : null;
    } else {
      const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();
      await createIpEntry(
        {
          value: parsed.cidr,
          list: 'whitelist',
          source: 'manual',
          categories: [],
          notes: 'Temporary whitelist created by a CrowdSec unblock',
          expiresAt,
        },
        actor
      );
      result.hipe.whitelisted = true;
      result.hipe.whitelistExpiresAt = expiresAt;
    }
  }

  // A larger entry may still block the target: it is reported, left untouched.
  const broader = await IpEntryModel.findOne({
    list: 'blacklist',
    active: true,
    version: parsed.version,
    ipStart: { $lte: parsed.ipStart },
    ipEnd: { $gte: parsed.ipEnd },
  }).sort({ prefixLength: -1 });
  result.hipe.coveredByLargerEntry = broader ? broader.cidr : null;

  // 3) Instances CrowdSec.
  for (const doc of targets) {
    const r: UnblockInstanceResult = {
      instanceId: String(doc._id),
      instanceName: doc.name,
      ok: true,
      decisionsDeleted: 0,
      coveringRangeDecisions: 0,
    };
    try {
      const secrets = readInstanceSecrets(doc);
      if (!secrets.bouncerKey) {
        r.ok = false;
        r.error = 'no_bouncer_key';
      } else {
        const conn = connectionFor(doc, allowedHosts);
        const decisions = await fetchDecisionsForTarget(
          conn,
          secrets.bouncerKey,
          single ? { ip: value } : { range: value }
        );
        const exact = decisions.filter((d) => sameTarget(d, parsed, single) === 'exact');
        const covering = decisions.filter((d) => sameTarget(d, parsed, single) === 'covering');
        r.coveringRangeDecisions = covering.length;
        const toDelete = input.includeRanges ? [...exact, ...covering] : exact;

        if (toDelete.length > 0) {
          if (!secrets.machine) {
            r.ok = false;
            r.error = 'no_machine_credentials';
          } else {
            const { token } = await loginMachine(conn, secrets.machine);
            for (const d of toDelete) {
              await deleteDecisionById(conn, token, d.id);
              r.decisionsDeleted += 1;
            }
          }
        }
      }
    } catch (err) {
      r.ok = false;
      r.error = errorCode(err);
    }
    if (!r.ok) result.complete = false;
    result.instances.push(r);
  }

  crowdsecActions.inc({ action: 'unblock', outcome: result.complete ? 'complete' : 'partial' });
  await recordAudit(
    {
      action: 'crowdsec.action.unblock',
      targetType: 'ip',
      targetId: parsed.cidr,
      targetName: parsed.cidr,
      fields: [
        ...(input.includeRanges ? ['includeRanges'] : []),
        ...(ttl !== undefined ? ['whitelistTtlSeconds'] : []),
        ...(input.instanceIds?.length ? ['instanceIds'] : []),
      ],
    },
    actor
  );
  return result;
}

// --- Ban ------------------------------------------------------------------------------------------------------

export async function banTarget(input: BanInput, actor: Actor): Promise<BanResult> {
  const { parsed, single, value } = parseTarget(input.target);

  if (
    !Number.isFinite(input.durationSeconds) ||
    input.durationSeconds < MIN_BAN_SECONDS ||
    input.durationSeconds > MAX_BAN_SECONDS
  ) {
    throw new AppError(
      400,
      'crowdsec.invalid_duration',
      `durationSeconds must be between ${MIN_BAN_SECONDS} and ${MAX_BAN_SECONDS}`
    );
  }
  const minPrefix = parsed.version === 4 ? MIN_RANGE_PREFIX_V4 : MIN_RANGE_PREFIX_V6;
  if (parsed.prefixLength < minPrefix) {
    throw new AppError(400, 'crowdsec.range_too_broad', `Range too broad: the minimum prefix is /${minPrefix}`);
  }
  if (parsed.version === 4 && isFullyInRfc1918(BigInt(parsed.ipStart), BigInt(parsed.ipEnd))) {
    throw new AppError(400, 'crowdsec.private_range', 'Private (RFC 1918) addresses are never banned');
  }
  if (await isCoveredByActiveWhitelist(parsed, Date.now())) {
    throw new AppError(
      409,
      'crowdsec.target_whitelisted',
      `${parsed.cidr} is covered by the whitelist: remove it from the whitelist before banning it`
    );
  }

  const targets = await resolveTargets(input.instanceIds);
  const allowedHosts = await getAllowedHostEntries();

  const reason = (input.reason ?? '')
    // biome-ignore lint/suspicious/noControlCharactersInRegex: strips control characters from user input on purpose
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, 200);
  const expiresAt = new Date(Date.now() + input.durationSeconds * 1000);

  // 1) HiPe first: the upstream block (firewall feed) applies right away, whatever happens on the CrowdSec side.
  const result: BanResult = {
    target: parsed.cidr,
    expiresAt: expiresAt.toISOString(),
    complete: true,
    hipe: { created: false, extended: false },
    instances: [],
  };
  const existing = await IpEntryModel.findOne({ cidr: parsed.cidr });
  if (!existing) {
    await createIpEntry(
      {
        value: parsed.cidr,
        list: 'blacklist',
        source: 'manual',
        categories: [input.category ?? 'other'],
        notes: reason ? `Manual ban: ${reason}` : 'Manual ban',
        expiresAt: expiresAt.toISOString(),
      },
      actor
    );
    result.hipe.created = true;
  } else if (existing.list === 'blacklist') {
    // Already blocked: never shortened, extended when needed (an entry without expiry stays permanent).
    const current = existing.expiresAt ? existing.expiresAt.getTime() : null;
    if (current !== null && current < expiresAt.getTime()) {
      await updateIpEntry(String(existing._id), { expiresAt: expiresAt.toISOString() }, actor);
      result.hipe.extended = true;
    }
  } else {
    throw new AppError(
      409,
      'crowdsec.target_in_other_list',
      `${parsed.cidr} already exists in the ${existing.list}: move it before banning it`
    );
  }

  // 2) CrowdSec instances: a ban of origin "hipe" (not imported back by the worker).
  const message = reason ? `Manual ban from HiPe: ${reason}` : 'Manual ban from HiPe';
  for (const doc of targets) {
    const r: BanResult['instances'][number] = { instanceId: String(doc._id), instanceName: doc.name, ok: true };
    try {
      const secrets = readInstanceSecrets(doc);
      if (!secrets.machine) {
        r.ok = false;
        r.error = 'no_machine_credentials';
      } else {
        const conn = connectionFor(doc, allowedHosts);
        const { token } = await loginMachine(conn, secrets.machine);
        await createManualBan(conn, token, {
          value,
          scope: single ? 'Ip' : 'Range',
          durationSeconds: input.durationSeconds,
          scenario: 'hipe/manual-ban',
          message,
        });
      }
    } catch (err) {
      r.ok = false;
      r.error = errorCode(err);
    }
    if (!r.ok) result.complete = false;
    result.instances.push(r);
  }

  crowdsecActions.inc({ action: 'ban', outcome: result.complete ? 'complete' : 'partial' });
  await recordAudit(
    {
      action: 'crowdsec.action.ban',
      targetType: 'ip',
      targetId: parsed.cidr,
      targetName: parsed.cidr,
      fields: ['durationSeconds', ...(reason ? ['reason'] : []), ...(input.instanceIds?.length ? ['instanceIds'] : [])],
    },
    actor
  );
  return result;
}
