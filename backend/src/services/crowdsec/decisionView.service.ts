import type { CrowdSecActiveDecision, CrowdSecDecisionsPage } from '@hipe/shared/types/crowdsec.types.ts';
import { parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { CrowdSecInstanceModel } from '../../models/crowdSecInstance.model.ts';
import { IpEntryModel } from '../../models/ip.model.ts';
import { geoOfText } from '../geoip/geoipIndex.ts';
import { activeEntryFilter, loadRangeIndex } from '../rangeIndex.ts';
import { isVaultAvailable, vaultUnavailableError } from '../secrets/vault.service.ts';
import { parseGoDurationMs } from './goDuration.ts';
import { readInstanceSecrets } from './instance.service.ts';
import { fetchActiveDecisions, LapiError } from './lapiClient.ts';
import { parseLapiUrl } from './netGuard.ts';
import { getAllowedHostEntries } from './networkSettings.service.ts';

// Read-only view of the active decisions of the instances, for the console.

const PER_SCOPE_LIMIT = 5000;

export interface DecisionQuery {
  instanceIds?: string[];
  search?: string;
  type?: string;
  origins?: string[] | '*'; // default: origins imported by the instance + "hipe"
  page?: number;
  limit?: number;
}

function filterBySearch(decisions: CrowdSecActiveDecision[], search?: string): CrowdSecActiveDecision[] {
  const needle = search?.trim().toLowerCase();
  if (!needle) return decisions;

  let range: ReturnType<typeof parseToCidr> | null = null;
  try {
    range = parseToCidr(needle);
  } catch {
    /* not an IP / CIDR: text search */
  }
  if (!range) {
    return decisions.filter((d) => d.value.toLowerCase().includes(needle) || d.scenario.toLowerCase().includes(needle));
  }

  const wanted = range;
  return decisions.filter((d) => {
    try {
      const value = parseToCidr(d.value);
      return value.version === wanted.version && value.ipStart <= wanted.ipEnd && value.ipEnd >= wanted.ipStart;
    } catch {
      return false; // e.g. a country or AS scope
    }
  });
}

export async function listActiveDecisions(q: DecisionQuery): Promise<CrowdSecDecisionsPage> {
  const page = Math.max(1, q.page ?? 1);
  const limit = Math.min(200, Math.max(1, q.limit ?? 50));

  const filter: Record<string, unknown> = { active: true };
  if (q.instanceIds?.length) filter._id = { $in: q.instanceIds };
  const instances = await CrowdSecInstanceModel.find(filter).select('+credentials').sort({ name: 1 });

  if (instances.length > 0 && !isVaultAvailable()) {
    throw vaultUnavailableError();
  }
  const allowedHosts = await getAllowedHostEntries();

  const all: CrowdSecActiveDecision[] = [];
  const perInstance: CrowdSecDecisionsPage['instances'] = [];
  const now = Date.now();

  for (const doc of instances) {
    const info: CrowdSecDecisionsPage['instances'][number] = {
      instanceId: String(doc._id),
      instanceName: doc.name,
      ok: true,
      count: 0,
      truncated: false,
    };
    try {
      const secrets = readInstanceSecrets(doc);
      if (!secrets.bouncerKey) {
        info.ok = false;
        info.error = 'no_bouncer_key';
      } else {
        const { url } = parseLapiUrl(doc.lapiUrl, { allowInsecureHttp: doc.allowInsecureHttp });
        const { decisions, truncated } = await fetchActiveDecisions(
          { baseUrl: url, tlsVerify: doc.tlsVerify, caPem: doc.caCertPem, allowedHosts },
          secrets.bouncerKey,
          { limit: PER_SCOPE_LIMIT }
        );
        info.truncated = truncated;
        const wanted = q.origins === '*' ? null : new Set(q.origins ?? [...doc.importOrigins, 'hipe']);
        for (const d of decisions) {
          if (wanted && !wanted.has(d.origin)) continue;
          if (q.type && String(d.type).toLowerCase() !== q.type.toLowerCase()) continue;
          const ms = parseGoDurationMs(String(d.duration));
          all.push({
            instanceId: info.instanceId,
            instanceName: doc.name,
            id: d.id,
            value: d.value,
            scope: d.scope,
            type: d.type,
            origin: d.origin,
            scenario: d.scenario,
            expiresAt: ms === null ? null : new Date(now + ms).toISOString(),
            remainingSeconds: ms === null ? null : Math.max(0, Math.round(ms / 1000)),
            inHipeBlacklist: false,
            coveredByWhitelist: false,
          });
          info.count += 1;
        }
      }
    } catch (err) {
      info.ok = false;
      info.error = err instanceof LapiError ? err.code : 'network_error';
    }
    perInstance.push(info);
  }

  // Search: a valid IP / CIDR finds the decisions whose range overlaps it (as the IP list does); anything else is a
  // text search (value or scenario).
  const filtered = filterBySearch(all, q.search);

  // Sort: by instance, then newest first (id descending)
  filtered.sort((a, b) => a.instanceName.localeCompare(b.instanceName) || b.id - a.id);

  const total = filtered.length;
  const pageItems = filtered.slice((page - 1) * limit, page * limit);

  // HiPe enrichment on the page only: blacklisted + covered by the whitelist
  if (pageItems.length > 0) {
    const cidrs = new Map<string, string>();
    for (const d of pageItems) {
      try {
        cidrs.set(`${d.instanceId}:${d.id}`, parseToCidr(d.value).cidr);
      } catch {
        /* unparsable value: no enrichment */
      }
    }
    const unique = [...new Set(cidrs.values())];
    const present = new Set(
      (
        await IpEntryModel.find({ cidr: { $in: unique }, list: 'blacklist', active: true })
          .select('cidr')
          .lean()
      ).map((e) => e.cidr)
    );
    const whitelist = await loadRangeIndex({ list: 'whitelist', ...activeEntryFilter(new Date(now)) });

    for (const d of pageItems) {
      const cidr = cidrs.get(`${d.instanceId}:${d.id}`);
      if (!cidr) continue;
      d.inHipeBlacklist = present.has(cidr);
      d.coveredByWhitelist = whitelist.covers(parseToCidr(cidr));
    }
  }

  for (const d of pageItems) d.geo = geoOfText(d.value);

  return {
    data: pageItems,
    pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
    instances: perInstance,
  };
}
