import { getConfig } from '../../config/env.ts';
import { logger } from '../../config/logger.ts';
import { AppError, isDuplicateKey } from '../../errors.ts';
import { KEYRING_DOC_ID, SecretKeyringModel } from '../../models/secretKeyring.model.ts';
import {
  createKeyring,
  decryptSecret,
  encryptSecret,
  normalizePassphrase,
  rewrapKeyring,
  unwrapDek,
  VaultError,
  type WrappedKeyring,
} from './vaultCrypto.ts';

// Vault of the application secrets (CrowdSec credentials, etc.). The only input from the environment is the
// master passphrase (HIPE_SECRET_PASSPHRASE or HIPE_SECRET_PASSPHRASE_FILE, see config/env.ts); the DEK lives in
// memory only.

let dek: Buffer | null = null;

export function vaultUnavailableError(): AppError {
  return new AppError(
    503,
    'vault.unavailable',
    'The secret vault is locked: set HIPE_SECRET_PASSPHRASE (or HIPE_SECRET_PASSPHRASE_FILE) and restart HiPe'
  );
}

function configuredPassphrase(): string | null {
  const { secretPassphrase } = getConfig();
  return secretPassphrase ? normalizePassphrase(secretPassphrase) : null;
}

export function isVaultAvailable(): boolean {
  return dek !== null;
}

// To call at startup, after the Mongo connection.
//  - passphrase set: creates the keyring when missing, otherwise unlocks it (failure = startup refused);
//  - no passphrase: the vault stays locked. With `requireVault` (secrets exist), startup is refused.
export async function initSecretVault(opts: { requireVault: boolean }): Promise<void> {
  const passphrase = configuredPassphrase();

  if (!passphrase) {
    if (opts.requireVault) {
      throw new Error(
        'CrowdSec instances hold encrypted credentials but no passphrase is provided ' +
          '(HIPE_SECRET_PASSPHRASE or HIPE_SECRET_PASSPHRASE_FILE)'
      );
    }
    logger.info({ reason: 'no_passphrase', event: 'vault_disabled' }, 'Secret vault disabled: no passphrase provided');
    return;
  }

  let doc = await SecretKeyringModel.findById(KEYRING_DOC_ID).lean();
  if (!doc) {
    const created = await createKeyring(passphrase);
    try {
      await SecretKeyringModel.create({ _id: KEYRING_DOC_ID, keyring: created.keyring });
      dek = created.dek;
      logger.info({ event: 'vault_created' }, 'Secret vault created');
      return;
    } catch (err) {
      if (!isDuplicateKey(err)) throw err;
      // Another replica created the keyring in the meantime: read it again and unlock it.
      doc = await SecretKeyringModel.findById(KEYRING_DOC_ID).lean();
      if (!doc) throw err;
    }
  }

  try {
    dek = await unwrapDek(passphrase, doc.keyring as WrappedKeyring);
    logger.info({ event: 'vault_unlocked' }, 'Secret vault unlocked');
  } catch (err) {
    if (err instanceof VaultError) throw new Error(`Secret vault: ${err.message}`);
    throw err;
  }
}

function requireDek(): Buffer {
  if (!dek) {
    throw vaultUnavailableError();
  }
  return dek;
}

export function encryptForContext(plaintext: string, context: string): string {
  return encryptSecret(requireDek(), plaintext, context);
}

export function decryptForContext(payload: string, context: string): string {
  return decryptSecret(requireDek(), payload, context);
}

// Changes the keyring passphrase. The DEK in memory does not change; the operator must update the
// environment variable before the next restart.
export async function rotatePassphrase(currentPassphrase: string, newPassphrase: string): Promise<void> {
  const doc = await SecretKeyringModel.findById(KEYRING_DOC_ID);
  if (!doc) {
    throw new AppError(409, 'vault.no_keyring', 'No keyring: nothing to rotate');
  }
  try {
    const rewrapped = await rewrapKeyring(currentPassphrase, newPassphrase, doc.keyring as WrappedKeyring);
    doc.keyring = rewrapped;
    doc.rotatedAt = new Date();
    doc.markModified('keyring');
    await doc.save();
  } catch (err) {
    if (err instanceof VaultError) {
      throw new AppError(err.code === 'passphrase_invalid' ? 403 : 400, `vault.${err.code}`, err.message);
    }
    throw err;
  }
}

// For the tests only.
export function _resetVaultForTests(): void {
  dek = null;
}
