import { CredentialModel } from '../models/credential.model.ts';
import type { Migration } from './index.ts';

// The UI used to read the API with a shared "frontend-default-read" credential, handed to the frontend container
// through a file. People now sign in: the credential has no use left and is revoked.
export const revokeFrontendReadKey: Migration = {
  id: '003-revoke-frontend-read-key',
  async up() {
    const { modifiedCount } = await CredentialModel.updateMany(
      { name: 'frontend-default-read', revokedAt: null },
      { revokedAt: new Date(), revokedBy: 'migration' }
    );
    return `${modifiedCount} frontend read credential revoked`;
  },
};
