import { IP_LISTS, type IpList } from '@hipe/shared/constants.ts';
import type { Overview } from '@hipe/shared/schemas/overview.schemas.ts';
import redis from '../config/redis.ts';
import { scheduler } from '../jobs/index.ts';
import { CredentialModel } from '../models/credential.model.ts';
import { CrowdSecInstanceModel } from '../models/crowdSecInstance.model.ts';
import { IpEntryModel } from '../models/ip.model.ts';
import { ThreatFeedSourceModel } from '../models/threatFeedSource.model.ts';
import { type AddressCounter, addressCounter } from './addressCount.ts';
import { getCacheVersion } from './cache.service.ts';
import { topForwardAuthDenials } from './forwardAuthDenial.service.ts';
import { forwardAuthLast24Hours } from './forwardAuthStats.service.ts';
import { readJobOutcomes } from './jobOutcome.service.ts';
import { activeEntryFilter } from './rangeIndex.ts';

const DAY_MS = 86_400_000;
const CREDENTIAL_WARNING_MS = 7 * DAY_MS;
const ADDRESS_COUNT_KEY = 'hipe:overview:addresses';
const ADDRESS_COUNT_TTL_SECONDS = 60;

async function listCounts(now: Date): Promise<Overview['lists']> {
  const [groups, addresses] = await Promise.all([
    IpEntryModel.aggregate<{ _id: { list: IpList; version: 4 | 6 }; count: number }>([
      { $match: activeEntryFilter(now) },
      { $group: { _id: { list: '$list', version: '$version' }, count: { $sum: 1 } } },
    ]),
    addressCounts(now),
  ]);
  const lists = Object.fromEntries(
    IP_LISTS.map((list) => [list, { total: 0, v4: 0, v6: 0, addresses: addresses[list] }])
  ) as Overview['lists'];
  for (const { _id, count } of groups) {
    lists[_id.list][_id.version === 4 ? 'v4' : 'v6'] += count;
    lists[_id.list].total += count;
  }
  return lists;
}

type AddressCounts = Record<IpList, Overview['lists'][IpList]['addresses']>;

// Distinct addresses per list and version: every active entry is read once, in address order (index on version,
// ipStart), and overlapping ranges are merged. Cached per version of the entries (any write starts afresh), for a
// minute at most since expiries change the result without a write.
async function addressCounts(now: Date): Promise<AddressCounts> {
  const key = `${ADDRESS_COUNT_KEY}:${await getCacheVersion()}`;
  const cached = await redis.get(key);
  if (cached) return JSON.parse(cached) as AddressCounts;

  const counters = new Map(IP_LISTS.map((list) => [list, { 4: addressCounter(), 6: addressCounter() }]));
  const cursor = IpEntryModel.find(activeEntryFilter(now))
    .select({ _id: 0, list: 1, version: 1, ipStart: 1, ipEnd: 1 })
    .sort({ version: 1, ipStart: 1 })
    .lean()
    .cursor();
  for await (const entry of cursor) counters.get(entry.list)?.[entry.version].add(entry.ipStart, entry.ipEnd);

  const counts = Object.fromEntries(
    IP_LISTS.map((list) => {
      const c = counters.get(list) as { 4: AddressCounter; 6: AddressCounter };
      return [list, { v4: Number(c[4].total()), v6: c[6].total().toString() }];
    })
  ) as AddressCounts;
  await redis.set(key, JSON.stringify(counts), 'EX', ADDRESS_COUNT_TTL_SECONDS);
  return counts;
}

async function operations(now: Date): Promise<NonNullable<Overview['operations']>> {
  const jobs = scheduler.jobs();
  const [outcomes, instances, feeds, credentials, topDenials] = await Promise.all([
    readJobOutcomes(jobs.map((j) => j.name)),
    CrowdSecInstanceModel.find().select('name active lapiReachable lastError lastSyncAt').sort({ name: 1 }).lean(),
    ThreatFeedSourceModel.find({ active: true, 'lastSyncSummary.error': { $exists: true, $nin: [null, ''] } })
      .select('name lastSyncSummary')
      .lean(),
    CredentialModel.find({
      revokedAt: null,
      expiresAt: { $gt: now, $lte: new Date(now.getTime() + CREDENTIAL_WARNING_MS) },
    })
      .select('name expiresAt')
      .lean(),
    topForwardAuthDenials(5, now),
  ]);

  const attention: NonNullable<Overview['operations']>['attention'] = [
    ...jobs
      .filter((j) => outcomes[j.name] && !outcomes[j.name]?.ok)
      .map((j) => ({ kind: 'job_failed' as const, name: j.name, error: outcomes[j.name]?.error ?? '' })),
    ...instances
      .filter((i) => i.active && i.lastError)
      .map((i) => ({ kind: 'crowdsec_error' as const, name: i.name, error: i.lastError as string })),
    ...feeds.map((f) => ({ kind: 'feed_failing' as const, name: f.name, error: f.lastSyncSummary?.error ?? '' })),
    ...credentials.map((c) => ({
      kind: 'credential_expiring' as const,
      name: c.name,
      expiresAt: (c.expiresAt as Date).toISOString(),
    })),
  ];

  return {
    jobs: jobs.map((j) => ({ ...j, last: outcomes[j.name] ?? null })),
    connectors: instances.map((i) => ({
      id: String(i._id),
      name: i.name,
      active: i.active,
      reachable: i.lapiReachable ?? null,
      lastError: i.lastError ?? null,
      lastSyncAt: i.lastSyncAt?.toISOString() ?? null,
    })),
    topDenials,
    attention,
  };
}

export async function getOverview(withOperations: boolean): Promise<Overview> {
  const now = new Date();
  const [lists, expiringWithin24h, hours, ops] = await Promise.all([
    listCounts(now),
    IpEntryModel.countDocuments({ active: true, expiresAt: { $gt: now, $lte: new Date(now.getTime() + DAY_MS) } }),
    forwardAuthLast24Hours(now),
    withOperations ? operations(now) : Promise.resolve(null),
  ]);
  return {
    lists,
    expiringWithin24h,
    forwardAuth: {
      hours,
      allowed: hours.reduce((sum, h) => sum + h.allowed, 0),
      denied: hours.reduce((sum, h) => sum + h.denied, 0),
    },
    operations: ops,
  };
}
