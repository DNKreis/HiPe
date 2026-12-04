import { IpEntryModel } from '../models/ip.model.ts';

// In-memory index answering "is this range fully covered by one of these ranges?" in O(log n). Bounds are the
// zero-padded decimal strings of the model, so string comparison is numeric comparison. Used when many candidates
// are checked at once (feed imports, CrowdSec cycles, decision views) instead of one database query each.

export interface Range {
  ipStart: string;
  ipEnd: string;
  version: number;
}

export interface RangeIndex {
  covers(candidate: Range): boolean;
  size: number;
}

export function buildRangeIndex(ranges: Range[]): RangeIndex {
  const byVersion = new Map<number, { starts: string[]; maxEnds: string[] }>();
  for (const version of [4, 6]) {
    const sorted = ranges
      .filter((r) => r.version === version)
      .sort((x, y) => (x.ipStart < y.ipStart ? -1 : x.ipStart > y.ipStart ? 1 : 0));
    const starts: string[] = [];
    const maxEnds: string[] = []; // running maximum of ipEnd
    let currentMax = '';
    for (const r of sorted) {
      if (r.ipEnd > currentMax) currentMax = r.ipEnd;
      starts.push(r.ipStart);
      maxEnds.push(currentMax);
    }
    byVersion.set(version, { starts, maxEnds });
  }

  return {
    size: ranges.length,
    covers(candidate) {
      const index = byVersion.get(candidate.version);
      if (!index || index.starts.length === 0) return false;
      // Last range starting at or before the candidate.
      let lo = 0;
      let hi = index.starts.length - 1;
      let found = -1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (index.starts[mid] <= candidate.ipStart) {
          found = mid;
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }
      return found >= 0 && index.maxEnds[found] >= candidate.ipEnd;
    },
  };
}

// Active entries that are not expired (the TTL monitor removes expired entries with up to a minute of delay).
export function activeEntryFilter(now: Date = new Date()) {
  return { active: true, $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] };
}

export async function loadRangeIndex(filter: Record<string, unknown>): Promise<RangeIndex> {
  const ranges = await IpEntryModel.find(filter).select('ipStart ipEnd version').lean();
  return buildRangeIndex(ranges);
}
