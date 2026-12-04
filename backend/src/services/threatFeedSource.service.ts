import type { CreateThreatFeedSourceInput, UpdateThreatFeedSourceInput } from '@hipe/shared/types/threatFeed.types.ts';
import type { Actor } from '../auth/actor.ts';
import { AppError, isDuplicateKey } from '../errors.ts';
import { type ThreatFeedSourceDocument, ThreatFeedSourceModel } from '../models/threatFeedSource.model.ts';
import { recordAudit } from './audit.service.ts';

export async function createThreatFeedSource(
  input: CreateThreatFeedSourceInput,
  actor: Actor
): Promise<ThreatFeedSourceDocument> {
  try {
    const source = await ThreatFeedSourceModel.create({
      name: input.name,
      url: input.url,
      format: input.format,
      commentPrefix: input.commentPrefix ?? '#',
      category: input.category,
      list: input.list ?? 'blacklist',
      active: input.active ?? true,
    });
    await recordAudit(
      { action: 'threat_feed.create', targetType: 'threat_feed', targetId: String(source._id), targetName: input.name },
      actor
    );
    return source;
  } catch (err) {
    if (isDuplicateKey(err)) {
      throw new AppError(409, 'threat_feed.duplicate_name', `A source named "${input.name}" already exists`);
    }
    throw err;
  }
}

export async function listThreatFeedSources(): Promise<ThreatFeedSourceDocument[]> {
  return ThreatFeedSourceModel.find().sort({ name: 1 });
}

export async function updateThreatFeedSource(
  id: string,
  input: UpdateThreatFeedSourceInput,
  actor: Actor
): Promise<ThreatFeedSourceDocument> {
  const updated = await ThreatFeedSourceModel.findByIdAndUpdate(
    id,
    { $set: input },
    { returnDocument: 'after', runValidators: true }
  );
  if (!updated) {
    throw new AppError(404, 'threat_feed.not_found', `Threat feed source not found: ${id}`);
  }
  await recordAudit(
    {
      action: 'threat_feed.update',
      targetType: 'threat_feed',
      targetId: id,
      targetName: updated.name,
      fields: Object.keys(input),
    },
    actor
  );
  return updated;
}

// Enables / disables several sources at once. Only affects the coming syncs: IP entries already
// imported stay in the database (they expire through their TTL once nothing refreshes them).
export async function setThreatFeedSourcesActive(
  ids: string[],
  active: boolean,
  actor: Actor
): Promise<{ matched: number; modified: number }> {
  const result = await ThreatFeedSourceModel.updateMany({ _id: { $in: ids } }, { $set: { active } });
  await recordAudit(
    {
      action: active ? 'threat_feed.enable' : 'threat_feed.disable',
      targetType: 'threat_feed',
      targetId: ids.join(','),
    },
    actor
  );
  return { matched: result.matchedCount, modified: result.modifiedCount };
}

export async function deleteThreatFeedSource(id: string, actor: Actor): Promise<void> {
  const deleted = await ThreatFeedSourceModel.findByIdAndDelete(id);
  if (!deleted) {
    throw new AppError(404, 'threat_feed.not_found', `Threat feed source not found: ${id}`);
  }
  await recordAudit(
    { action: 'threat_feed.delete', targetType: 'threat_feed', targetId: id, targetName: deleted.name },
    actor
  );
}
