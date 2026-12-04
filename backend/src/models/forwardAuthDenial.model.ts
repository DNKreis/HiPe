import { IP_LISTS, type IpList } from '@hipe/shared/constants.ts';
import { DENIAL_REASONS, type DenialReason } from '@hipe/shared/schemas/forwardAuthDenial.schemas.ts';
import { model, Schema } from 'mongoose';

// One address refused by forward-auth, with its attempts aggregated (the journal of refused access). Written in
// batches by services/forwardAuthDenial.service.ts; removed by the retention job once not refused for a while.

export interface DenialAttemptRecord {
  at: Date;
  reason: DenialReason;
  method: string;
  host: string;
  uri: string;
  userAgent: string;
}

export interface ForwardAuthDenialRecord {
  ip: string;
  ipValue: string; // zero-padded decimal, as the bounds of IP entries: CIDR searches compare it
  version: 4 | 6;
  attempts: number;
  reasons: Record<DenialReason, number>;
  lastReason: DenialReason;
  matchedCidr: string | null;
  matchedList: IpList | null;
  hosts: string[];
  recent: DenialAttemptRecord[];
  firstSeenAt: Date;
  lastSeenAt: Date;
}

const attemptSchema = new Schema<DenialAttemptRecord>(
  {
    at: { type: Date, required: true },
    reason: { type: String, enum: [...DENIAL_REASONS], required: true },
    method: { type: String, default: '' },
    host: { type: String, default: '' },
    uri: { type: String, default: '' },
    userAgent: { type: String, default: '' },
  },
  { _id: false }
);

const forwardAuthDenialSchema = new Schema<ForwardAuthDenialRecord>(
  {
    ip: { type: String, required: true },
    ipValue: { type: String, required: true },
    version: { type: Number, enum: [4, 6], required: true },
    attempts: { type: Number, default: 0 },
    reasons: Object.fromEntries(DENIAL_REASONS.map((r) => [r, { type: Number, default: 0 }])),
    lastReason: { type: String, enum: [...DENIAL_REASONS], required: true },
    matchedCidr: { type: String, default: null },
    matchedList: { type: String, enum: [...IP_LISTS, null], default: null },
    hosts: { type: [String], default: [] },
    recent: { type: [attemptSchema], default: [] },
    firstSeenAt: { type: Date, required: true },
    lastSeenAt: { type: Date, required: true },
  },
  { versionKey: false }
);

forwardAuthDenialSchema.index({ ip: 1 }, { unique: true });
forwardAuthDenialSchema.index({ lastSeenAt: -1 });
forwardAuthDenialSchema.index({ attempts: -1, lastSeenAt: -1 });
forwardAuthDenialSchema.index({ version: 1, ipValue: 1 });

export const ForwardAuthDenialModel = model<ForwardAuthDenialRecord>('ForwardAuthDenial', forwardAuthDenialSchema);
