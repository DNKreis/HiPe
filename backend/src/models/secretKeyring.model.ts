import { model, Schema } from 'mongoose';
import type { WrappedKeyring } from '../services/secrets/vaultCrypto.ts';

// Single document (fixed _id): the DEK, encrypted by the KEK derived from the passphrase. No value in clear.
export interface SecretKeyringDocument {
  _id: string;
  keyring: WrappedKeyring;
  rotatedAt?: Date | null;
}

const secretKeyringSchema = new Schema<SecretKeyringDocument>(
  {
    _id: { type: String },
    keyring: { type: Schema.Types.Mixed, required: true },
    rotatedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

export const KEYRING_DOC_ID = 'main';

export const SecretKeyringModel = model<SecretKeyringDocument>('SecretKeyring', secretKeyringSchema);
