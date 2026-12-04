import type { Actor } from '../auth/actor.ts';
import { logger } from '../config/logger.ts';
import { AuditEventModel } from '../models/auditEvent.model.ts';

export interface AuditInput {
  action: string; // dotted, e.g. "api_key.create", "crowdsec.instance.update"
  targetType: string;
  targetId?: string;
  targetName?: string;
  fields?: string[]; // names of the fields touched, never their values
}

// Journal of administrative actions. A failed audit write must not fail the action already performed: it is
// logged instead. Every audit record is also emitted as a log line.
export async function recordAudit(input: AuditInput, actor: Actor): Promise<void> {
  const record = {
    action: input.action,
    targetType: input.targetType,
    targetId: input.targetId ?? '',
    targetName: input.targetName ?? '',
    actor: actor.name,
    actorKind: actor.kind,
    fields: input.fields ?? [],
  };
  try {
    await AuditEventModel.create(record);
  } catch (err) {
    logger.error({ event: 'audit_write_failed', action: input.action, err }, 'Could not write the audit record');
  }
  logger.info({ event: 'audit', ...record }, `Administrative action: ${input.action}`);
}

// --- Reading (journal page) ---------------------------------------------------------------------------------------

export interface AuditFilters {
  action?: string; // prefix: "user." matches user.create, user.update…
  actor?: string;
  from?: string;
  to?: string;
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export async function listAuditEvents(filters: AuditFilters, page: number, limit: number) {
  const query: Record<string, unknown> = {};
  if (filters.action) query.action = { $regex: `^${escapeRegex(filters.action)}` };
  if (filters.actor) query.actor = filters.actor;
  if (filters.from || filters.to) {
    query.createdAt = {
      ...(filters.from ? { $gte: new Date(filters.from) } : {}),
      ...(filters.to ? { $lt: new Date(filters.to) } : {}),
    };
  }
  const [docs, total] = await Promise.all([
    AuditEventModel.find(query)
      .sort({ createdAt: -1, _id: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .lean(),
    AuditEventModel.countDocuments(query),
  ]);
  return {
    data: docs.map((d) => ({
      _id: String(d._id),
      action: d.action,
      targetType: d.targetType,
      targetId: d.targetId,
      targetName: d.targetName,
      actor: d.actor,
      actorKind: d.actorKind,
      fields: d.fields,
      createdAt: d.createdAt.toISOString(),
    })),
    pagination: { page, limit, total, totalPages: Math.ceil(total / limit) },
  };
}
