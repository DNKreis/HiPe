import { ACTOR_KINDS } from '@hipe/shared/constants.ts';
import { model, Schema } from 'mongoose';

// Audit journal of administrative actions. Never holds a secret value: only the NAMES of the fields changed.
export interface AuditEventDocument {
  action: string; // ex. "crowdsec.instance.create"
  targetType: string;
  targetId: string;
  targetName: string;
  actor: string;
  actorKind: string | null; // null on records written before actor kinds existed
  fields: string[];
  createdAt: Date;
}

const auditEventSchema = new Schema<AuditEventDocument>(
  {
    action: { type: String, required: true },
    targetType: { type: String, required: true },
    targetId: { type: String, default: '' },
    targetName: { type: String, default: '' },
    actor: { type: String, default: 'system' },
    actorKind: { type: String, enum: [...ACTOR_KINDS], default: null },
    fields: { type: [String], default: [] },
  },
  { timestamps: { createdAt: true, updatedAt: false } }
);

auditEventSchema.index({ createdAt: -1 });
auditEventSchema.index({ action: 1, createdAt: -1 });
auditEventSchema.index({ actor: 1, createdAt: -1 });
auditEventSchema.index({ targetType: 1, targetId: 1, createdAt: -1 });

export const AuditEventModel = model<AuditEventDocument>('AuditEvent', auditEventSchema);
