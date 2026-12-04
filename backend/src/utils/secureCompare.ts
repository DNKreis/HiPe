import crypto from 'node:crypto';

// Constant-time comparison of two secrets. Both values are hashed first: timingSafeEqual needs equal lengths, and
// comparing digests leaks nothing about the length of the expected value.
export function secretEquals(provided: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}
