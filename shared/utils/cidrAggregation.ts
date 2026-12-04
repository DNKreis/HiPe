import type { IpCategory } from '../types/ip.types.ts';

// A CIDR block to merge, expressed as numeric bounds (BigInt) to allow
// comparisons and alignments without going back through the padded strings.
export interface AggregatableBlock {
  id: string;
  ipStart: bigint;
  ipEnd: bigint;
  prefixLength: number;
  expiresAt: string | null;
  categories: IpCategory[];
}

// Result of an actual merge (at least 2 original blocks absorbed).
export interface MergeResult {
  sourceIds: string[];
  ipStart: bigint;
  prefixLength: number;
  expiresAt: string | null;
  categories: IpCategory[];
}

interface Node extends MergeResult {
  ipEnd: bigint;
}

// null (no expiry) always wins over a date: an entry without expiry
// covers a superset of what the same entry with an expiry date would cover.
function combineExpiresAt(a: string | null, b: string | null): string | null {
  if (a === null || b === null) return null;
  return new Date(a).getTime() >= new Date(b).getTime() ? a : b;
}

function combineCategories(a: IpCategory[], b: IpCategory[]): IpCategory[] {
  return Array.from(new Set([...a, ...b]));
}

// Merges exact "sibling" block pairs (same prefix, adjacent, aligned on the size of the
// parent block) in successive passes until a fixed point is reached.
// Never merges two blocks when their union does not fill *exactly* one valid CIDR block:
// no IP that was not covered before can be covered after a merge.
export function aggregateBlocks(blocks: AggregatableBlock[], addressBits: number): MergeResult[] {
  let current: Node[] = blocks.map((b) => ({
    sourceIds: [b.id],
    ipStart: b.ipStart,
    ipEnd: b.ipEnd,
    prefixLength: b.prefixLength,
    expiresAt: b.expiresAt,
    categories: b.categories,
  }));

  let mergedSomething = true;
  while (mergedSomething) {
    mergedSomething = false;
    const byKey = new Map<string, Node>();
    for (const node of current) {
      byKey.set(`${node.prefixLength}:${node.ipStart}`, node);
    }

    const consumed = new Set<Node>();
    const next: Node[] = [];

    for (const node of current) {
      if (consumed.has(node) || node.prefixLength === 0) continue;

      const blockSize = 1n << BigInt(addressBits - node.prefixLength);
      const parentSize = blockSize * 2n;
      const isLeftSibling = node.ipStart % parentSize === 0n;
      if (!isLeftSibling) continue;

      const sibling = byKey.get(`${node.prefixLength}:${node.ipStart + blockSize}`);
      if (!sibling || consumed.has(sibling)) continue;

      consumed.add(node);
      consumed.add(sibling);
      next.push({
        sourceIds: [...node.sourceIds, ...sibling.sourceIds],
        ipStart: node.ipStart,
        ipEnd: sibling.ipEnd,
        prefixLength: node.prefixLength - 1,
        expiresAt: combineExpiresAt(node.expiresAt, sibling.expiresAt),
        categories: combineCategories(node.categories, sibling.categories),
      });
      mergedSomething = true;
    }

    for (const node of current) {
      if (!consumed.has(node)) next.push(node);
    }
    current = next;
  }

  return current.filter((node) => node.sourceIds.length > 1);
}
