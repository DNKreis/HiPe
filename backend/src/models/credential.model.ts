import { CREDENTIAL_SCOPES, type CredentialScope } from '@hipe/shared/constants.ts';
import { type HydratedDocument, model, Schema } from 'mongoose';

// An API credential: a random token, stored as its SHA-256 hash, with the scopes it grants. A slow hash is useless
// here: the token carries 256 random bits, so the hash cannot be reversed by guessing.
export interface CredentialRecord {
  name: string;
  scopes: CredentialScope[];
  tokenPrefix: string;
  tokenHash: string;
  createdAt: Date;
  createdBy: string;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  revokedBy: string | null;
}

export type CredentialDocument = HydratedDocument<CredentialRecord>;

const credentialSchema = new Schema<CredentialRecord>(
  {
    name: { type: String, required: true },
    scopes: { type: [String], enum: [...CREDENTIAL_SCOPES], required: true },
    tokenPrefix: { type: String, required: true },
    tokenHash: { type: String, required: true, unique: true },
    createdBy: { type: String, required: true },
    expiresAt: { type: Date, default: null },
    lastUsedAt: { type: Date, default: null },
    revokedAt: { type: Date, default: null },
    revokedBy: { type: String, default: null },
  },
  { timestamps: { createdAt: true, updatedAt: false }, versionKey: false }
);

export const CredentialModel = model<CredentialRecord>('Credential', credentialSchema);
