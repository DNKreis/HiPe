import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { secretEquals } from '../utils/secureCompare.ts';

// Password hashing with argon2id (Node's built-in implementation: no native module to build). Parameters follow
// the OWASP recommendation (19 MiB, 2 passes, 1 lane). Hashes are stored as PHC strings, which carry their
// parameters: raising them later does not break existing hashes.

const argon2 = promisify(crypto.argon2);

const PARAMS = { memory: 19_456, passes: 2, parallelism: 1, tagLength: 32 };
const SALT_LENGTH = 16;

const b64 = (buffer: Buffer) => buffer.toString('base64').replace(/=+$/, '');

async function derive(password: string, nonce: Buffer, params: typeof PARAMS): Promise<Buffer> {
  return argon2('argon2id', { message: password, nonce, ...params });
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const hash = await derive(password, salt, PARAMS);
  return `$argon2id$v=19$m=${PARAMS.memory},t=${PARAMS.passes},p=${PARAMS.parallelism}$${b64(salt)}$${b64(hash)}`;
}

const PHC = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const match = PHC.exec(stored);
  if (!match) return false;
  const [, memory, passes, parallelism, salt, hash] = match;
  const expected = Buffer.from(hash, 'base64');
  const actual = await derive(password, Buffer.from(salt, 'base64'), {
    memory: Number(memory),
    passes: Number(passes),
    parallelism: Number(parallelism),
    tagLength: expected.length,
  });
  return secretEquals(actual.toString('base64'), expected.toString('base64'));
}

// Spends the same time as a real verification, so that a response time does not reveal whether a user exists.
let dummyHash: Promise<string> | null = null;
export async function verifyAgainstNothing(password: string): Promise<false> {
  dummyHash ??= hashPassword(crypto.randomBytes(16).toString('hex'));
  await verifyPassword(password, await dummyHash);
  return false;
}
