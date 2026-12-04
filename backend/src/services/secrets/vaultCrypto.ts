import crypto from 'node:crypto';
import { promisify } from 'node:util';

// Envelope encryption primitives, with no database nor environment access (testable on their own).
//
//   passphrase --scrypt(salt)--> KEK --AES-256-GCM--> encrypted DEK (stored in the database)
//   DEK --AES-256-GCM(random nonce, AAD)--> application secrets
//
// The passphrase is never stored. Changing the passphrase = rewrapping the DEK, the secrets do not move.

const scrypt = promisify(crypto.scrypt) as (
  password: crypto.BinaryLike,
  salt: crypto.BinaryLike,
  keylen: number,
  options: crypto.ScryptOptions
) => Promise<Buffer>;

export const MIN_PASSPHRASE_LENGTH = 16;

const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const SALT_BYTES = 16;
const DEK_AAD = Buffer.from('hipe:dek:v1');
const PAYLOAD_VERSION = 'v1';

export interface ScryptParams {
  N: number;
  r: number;
  p: number;
}

// 2^17 / r=8: ~128 MiB of memory, around half a second. The parameters are stored with the keyring,
// so they can be hardened later without breaking existing data.
export const DEFAULT_SCRYPT_PARAMS: ScryptParams = { N: 1 << 17, r: 8, p: 1 };

export interface WrappedKeyring {
  v: 1;
  kdf: 'scrypt';
  params: ScryptParams;
  salt: string; // base64
  wrappedDek: string; // base64 : nonce | ciphertext | tag
}

export type VaultErrorCode = 'passphrase_too_short' | 'passphrase_invalid' | 'payload_invalid' | 'keyring_invalid';

export class VaultError extends Error {
  code: VaultErrorCode;

  constructor(code: VaultErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = 'VaultError';
  }
}

// A trailing newline (secret mounted from a file) is not part of the passphrase.
export function normalizePassphrase(raw: string): string {
  return raw.replace(/\r?\n$/, '').normalize('NFKC');
}

export function assertPassphraseStrength(passphrase: string): void {
  if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new VaultError(
      'passphrase_too_short',
      `The passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long`
    );
  }
}

// Bounds the parameters read from the database: an altered document must not force an oversized derivation.
function assertSaneParams(params: ScryptParams): void {
  const { N, r, p } = params;
  const validN = Number.isInteger(N) && N >= 1 << 14 && N <= 1 << 20 && (N & (N - 1)) === 0;
  if (!validN || !Number.isInteger(r) || r < 1 || r > 16 || !Number.isInteger(p) || p < 1 || p > 4) {
    throw new VaultError('keyring_invalid', 'Invalid scrypt parameters in the keyring');
  }
}

async function deriveKek(passphrase: string, salt: Buffer, params: ScryptParams): Promise<Buffer> {
  assertSaneParams(params);
  return scrypt(normalizePassphrase(passphrase), salt, KEY_BYTES, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: 256 * params.N * params.r, // margin above the 128*N*r needed
  });
}

function aesGcmEncrypt(key: Buffer, plaintext: Buffer, aad: Buffer): Buffer {
  const nonce = crypto.randomBytes(NONCE_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([nonce, ciphertext, cipher.getAuthTag()]);
}

function aesGcmDecrypt(key: Buffer, blob: Buffer, aad: Buffer): Buffer {
  if (blob.length < NONCE_BYTES + 16) {
    throw new VaultError('payload_invalid', 'Encrypted payload too short');
  }
  const nonce = blob.subarray(0, NONCE_BYTES);
  const tag = blob.subarray(blob.length - 16);
  const ciphertext = blob.subarray(NONCE_BYTES, blob.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new VaultError('payload_invalid', 'Decryption failed (wrong key, context or data)');
  }
}

// Creates a new keyring: random DEK, wrapped by the KEK derived from the passphrase.
export async function createKeyring(
  passphrase: string,
  params: ScryptParams = DEFAULT_SCRYPT_PARAMS
): Promise<{ keyring: WrappedKeyring; dek: Buffer }> {
  assertPassphraseStrength(normalizePassphrase(passphrase));
  const dek = crypto.randomBytes(KEY_BYTES);
  const salt = crypto.randomBytes(SALT_BYTES);
  const kek = await deriveKek(passphrase, salt, params);
  const keyring: WrappedKeyring = {
    v: 1,
    kdf: 'scrypt',
    params,
    salt: salt.toString('base64'),
    wrappedDek: aesGcmEncrypt(kek, dek, DEK_AAD).toString('base64'),
  };
  return { keyring, dek };
}

export async function unwrapDek(passphrase: string, keyring: WrappedKeyring): Promise<Buffer> {
  if (keyring.v !== 1 || keyring.kdf !== 'scrypt') {
    throw new VaultError('keyring_invalid', 'Unsupported keyring version or KDF');
  }
  const kek = await deriveKek(passphrase, Buffer.from(keyring.salt, 'base64'), keyring.params);
  try {
    return aesGcmDecrypt(kek, Buffer.from(keyring.wrappedDek, 'base64'), DEK_AAD);
  } catch {
    throw new VaultError('passphrase_invalid', 'Incorrect passphrase');
  }
}

// Changes the passphrase: new salt, new KEK, same DEK. Secrets already encrypted stay valid.
export async function rewrapKeyring(
  currentPassphrase: string,
  newPassphrase: string,
  keyring: WrappedKeyring,
  params: ScryptParams = DEFAULT_SCRYPT_PARAMS
): Promise<WrappedKeyring> {
  assertPassphraseStrength(normalizePassphrase(newPassphrase));
  const dek = await unwrapDek(currentPassphrase, keyring);
  const salt = crypto.randomBytes(SALT_BYTES);
  const kek = await deriveKek(newPassphrase, salt, params);
  return {
    v: 1,
    kdf: 'scrypt',
    params,
    salt: salt.toString('base64'),
    wrappedDek: aesGcmEncrypt(kek, dek, DEK_AAD).toString('base64'),
  };
}

// Storage format: "v1.<base64url(nonce|ciphertext|tag)>". The context (AAD) is not stored:
// it is rebuilt on read, so a value copied to another field or another instance fails.
export function encryptSecret(dek: Buffer, plaintext: string, context: string): string {
  const blob = aesGcmEncrypt(dek, Buffer.from(plaintext, 'utf8'), Buffer.from(context, 'utf8'));
  return `${PAYLOAD_VERSION}.${blob.toString('base64url')}`;
}

export function decryptSecret(dek: Buffer, payload: string, context: string): string {
  const [version, body, ...rest] = payload.split('.');
  if (version !== PAYLOAD_VERSION || !body || rest.length > 0) {
    throw new VaultError('payload_invalid', 'Unrecognised encrypted secret format');
  }
  return aesGcmDecrypt(dek, Buffer.from(body, 'base64url'), Buffer.from(context, 'utf8')).toString('utf8');
}
