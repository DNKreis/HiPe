import assert from 'node:assert/strict';
import { test } from 'vitest';
import {
  createKeyring,
  decryptSecret,
  encryptSecret,
  normalizePassphrase,
  rewrapKeyring,
  type ScryptParams,
  unwrapDek,
  VaultError,
} from './vaultCrypto.ts';

// Smallest allowed parameters: keeps the tests fast without bypassing the safety bounds.
const FAST: ScryptParams = { N: 1 << 14, r: 8, p: 1 };
const PASS = 'correct horse battery staple';

test('createKeyring then unwrapDek gives back the same DEK', async () => {
  const { keyring, dek } = await createKeyring(PASS, FAST);
  const unwrapped = await unwrapDek(PASS, keyring);
  assert.ok(unwrapped.equals(dek));
  assert.equal(dek.length, 32);
});

test('a wrong passphrase is rejected with passphrase_invalid', async () => {
  const { keyring } = await createKeyring(PASS, FAST);
  await assert.rejects(unwrapDek('another passphrase value', keyring), (err: unknown) => {
    assert.ok(err instanceof VaultError);
    assert.equal(err.code, 'passphrase_invalid');
    return true;
  });
});

test('a passphrase that is too short is refused at creation', async () => {
  await assert.rejects(createKeyring('short', FAST), (err: unknown) => {
    assert.ok(err instanceof VaultError);
    assert.equal(err.code, 'passphrase_too_short');
    return true;
  });
});

test('the trailing newline of a secret mounted from a file is ignored', async () => {
  assert.equal(normalizePassphrase(`${PASS}\n`), PASS);
  assert.equal(normalizePassphrase(`${PASS}\r\n`), PASS);
  const { keyring } = await createKeyring(PASS, FAST);
  await unwrapDek(`${PASS}\n`, keyring); // must not throw
});

test('two keyrings with the same passphrase have different salt and DEK', async () => {
  const a = await createKeyring(PASS, FAST);
  const b = await createKeyring(PASS, FAST);
  assert.notEqual(a.keyring.salt, b.keyring.salt);
  assert.ok(!a.dek.equals(b.dek));
});

test('rewrapKeyring changes the passphrase without touching the existing secrets', async () => {
  const { keyring, dek } = await createKeyring(PASS, FAST);
  const payload = encryptSecret(dek, 'bouncer-key-123', 'crowdsec-instance:abc:bouncerKey');

  const newPass = 'a brand new passphrase!';
  const rewrapped = await rewrapKeyring(PASS, newPass, keyring, FAST);

  await assert.rejects(unwrapDek(PASS, rewrapped)); // the old one no longer works
  const dek2 = await unwrapDek(newPass, rewrapped);
  assert.ok(dek2.equals(dek));
  assert.equal(decryptSecret(dek2, payload, 'crowdsec-instance:abc:bouncerKey'), 'bouncer-key-123');
});

test('rewrapKeyring requires the old passphrase and a long enough new one', async () => {
  const { keyring } = await createKeyring(PASS, FAST);
  await assert.rejects(rewrapKeyring('wrong passphrase value', 'a brand new passphrase!', keyring, FAST));
  await assert.rejects(rewrapKeyring(PASS, 'short', keyring, FAST));
});

test('encryptSecret/decryptSecret: round trip with non-ASCII characters', async () => {
  const { dek } = await createKeyring(PASS, FAST);
  const ctx = 'crowdsec-instance:1:machinePassword';
  const payload = encryptSecret(dek, 'p@ss wörd — 日本', ctx);
  assert.ok(payload.startsWith('v1.'));
  assert.ok(!payload.includes('p@ss'));
  assert.equal(decryptSecret(dek, payload, ctx), 'p@ss wörd — 日本');
});

test('encryption is not deterministic (random nonce)', async () => {
  const { dek } = await createKeyring(PASS, FAST);
  const a = encryptSecret(dek, 'same', 'ctx');
  const b = encryptSecret(dek, 'same', 'ctx');
  assert.notEqual(a, b);
});

test('the AAD context binds the secret to its field and its instance', async () => {
  const { dek } = await createKeyring(PASS, FAST);
  const payload = encryptSecret(dek, 'secret', 'crowdsec-instance:A:bouncerKey');
  assert.throws(() => decryptSecret(dek, payload, 'crowdsec-instance:B:bouncerKey'), VaultError);
  assert.throws(() => decryptSecret(dek, payload, 'crowdsec-instance:A:machinePassword'), VaultError);
});

test('an altered or malformed payload is rejected', async () => {
  const { dek } = await createKeyring(PASS, FAST);
  const payload = encryptSecret(dek, 'secret', 'ctx');

  const body = Buffer.from(payload.slice(3), 'base64url');
  body[body.length - 1] ^= 0x01; // one bit of the tag
  assert.throws(() => decryptSecret(dek, `v1.${body.toString('base64url')}`, 'ctx'), VaultError);

  assert.throws(() => decryptSecret(dek, 'v2.abcd', 'ctx'), VaultError);
  assert.throws(() => decryptSecret(dek, 'garbage', 'ctx'), VaultError);
  assert.throws(() => decryptSecret(dek, 'v1.', 'ctx'), VaultError);
  assert.throws(() => decryptSecret(dek, 'v1.AAAA', 'ctx'), VaultError);
});

test('another DEK does not decrypt', async () => {
  const a = await createKeyring(PASS, FAST);
  const b = await createKeyring(PASS, FAST);
  const payload = encryptSecret(a.dek, 'secret', 'ctx');
  assert.throws(() => decryptSecret(b.dek, payload, 'ctx'), VaultError);
});

test('scrypt parameters out of bounds (altered keyring) are refused', async () => {
  const { keyring } = await createKeyring(PASS, FAST);
  const tampered = { ...keyring, params: { N: 1 << 30, r: 8, p: 1 } };
  await assert.rejects(unwrapDek(PASS, tampered), (err: unknown) => {
    assert.ok(err instanceof VaultError);
    assert.equal(err.code, 'keyring_invalid');
    return true;
  });
  const weak = { ...keyring, params: { N: 2, r: 1, p: 1 } };
  await assert.rejects(unwrapDek(PASS, weak));
});
