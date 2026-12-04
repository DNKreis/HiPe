import { describe, expect, test } from 'vitest';
import { hashPassword, verifyAgainstNothing, verifyPassword } from './password.ts';

describe('password hashing (argon2id)', () => {
  test('produces a salted PHC string with the OWASP parameters', async () => {
    const first = await hashPassword('correct horse battery');
    const second = await hashPassword('correct horse battery');
    expect(first).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
    expect(second).not.toBe(first);
  });

  test('verifies the right password only', async () => {
    const stored = await hashPassword('correct horse battery');
    expect(await verifyPassword('correct horse battery', stored)).toBe(true);
    expect(await verifyPassword('correct horse battery ', stored)).toBe(false);
    expect(await verifyPassword('', stored)).toBe(false);
  });

  test('reads the parameters from the stored hash, and rejects anything else', async () => {
    const stored = await hashPassword('pw-0123456789');
    const [, , , , salt] = stored.split('$');
    const weaker = stored.replace('m=19456,t=2', 'm=8192,t=3');
    expect(await verifyPassword('pw-0123456789', weaker)).toBe(false); // other parameters, other hash
    expect(await verifyPassword('pw-0123456789', `$argon2i$v=19$m=19456,t=2,p=1$${salt}$abc`)).toBe(false);
    expect(await verifyPassword('pw-0123456789', 'plain-text')).toBe(false);
  });

  test('the decoy verification always fails', async () => {
    expect(await verifyAgainstNothing('anything')).toBe(false);
  });
});
