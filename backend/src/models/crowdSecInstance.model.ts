import { IP_CATEGORIES } from '@hipe/shared/constants.ts';
import type { CrowdSecInstance } from '@hipe/shared/types/crowdsec.types.ts';
import { type HydratedDocument, model, Schema } from 'mongoose';

// Encrypted values ("v1.<base64url>" format); never stored in clear.
export interface CrowdSecCredentials {
  machineId?: string | null;
  machinePassword?: string | null;
  bouncerKey?: string | null;
  relayToken?: string | null;
}

// Stored shape (dates as Date, encrypted credentials); the API returns CrowdSecInstance (toPublicInstance).
export interface CrowdSecInstanceRecord
  extends Omit<
    CrowdSecInstance,
    | '_id'
    | 'hasMachineCredentials'
    | 'hasBouncerKey'
    | 'hasRelayToken'
    | 'lastCheckedAt'
    | 'lastSyncAt'
    | 'createdAt'
    | 'updatedAt'
  > {
  credentials?: CrowdSecCredentials;
  lastCheckedAt: Date | null;
  lastSyncAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export type CrowdSecInstanceDocument = HydratedDocument<CrowdSecInstanceRecord>;

const crowdSecInstanceSchema = new Schema<CrowdSecInstanceRecord>(
  {
    name: { type: String, required: true, unique: true, trim: true, maxlength: 64 },
    lapiUrl: { type: String, required: true },
    allowInsecureHttp: { type: Boolean, default: false },
    tlsVerify: { type: Boolean, default: true },
    caCertPem: { type: String, default: null },

    // Inactive by default: test the connection, then activate.
    active: { type: Boolean, default: false },
    syncWhitelist: { type: Boolean, default: true },
    importDecisions: { type: Boolean, default: true },
    allowlistName: { type: String, default: 'hipe-whitelist', maxlength: 64 },
    // Allowlist relay (crowdsec-relay/): without it, allowlists are read-only.
    relayUrl: { type: String, default: null },
    relayAllowInsecureHttp: { type: Boolean, default: false },

    minDecisionSeconds: { type: Number, default: 0, min: 0 },
    recidiveThreshold: { type: Number, default: 0, min: 0 },
    maxEntriesPerCycle: { type: Number, default: 500, min: 1, max: 10000 },
    pollIntervalSeconds: { type: Number, default: 60, min: 10, max: 3600 },
    importOrigins: { type: [String], default: () => ['crowdsec', 'cscli'] },
    categoryMapping: {
      type: [
        new Schema(
          {
            scenario: { type: String, required: true, maxlength: 128 },
            category: { type: String, enum: [...IP_CATEGORIES], required: true },
          },
          { _id: false }
        ),
      ],
      default: [],
    },

    // select:false: a plain find() never loads the secrets, not even encrypted.
    credentials: {
      type: new Schema(
        {
          machineId: { type: String, default: null },
          machinePassword: { type: String, default: null },
          bouncerKey: { type: String, default: null },
          relayToken: { type: String, default: null },
        },
        { _id: false }
      ),
      select: false,
      default: undefined,
    },

    lapiReachable: { type: Boolean, default: null },
    lastCheckedAt: { type: Date, default: null },
    lastSyncAt: { type: Date, default: null },
    lastError: { type: String, default: null },
    lastSyncSummary: { type: Schema.Types.Mixed, default: null },
  },
  { timestamps: true }
);

export const CrowdSecInstanceModel = model<CrowdSecInstanceRecord>('CrowdSecInstance', crowdSecInstanceSchema);
