import assert from 'node:assert/strict';
import { test } from 'vitest';
import { parseGoDurationMs } from './goDuration.ts';

test('durations returned by the LAPI', () => {
  assert.equal(parseGoDurationMs('1h59m59s'), (1 * 3600 + 59 * 60 + 59) * 1000);
  assert.equal(parseGoDurationMs('3h0m0s'), 3 * 3600 * 1000);
  assert.equal(parseGoDurationMs('59m58s'), (59 * 60 + 58) * 1000);
  assert.equal(parseGoDurationMs('48h0m0s'), 48 * 3600 * 1000);
  assert.equal(parseGoDurationMs('0s'), 0);
  assert.equal(parseGoDurationMs('0'), 0);
});

test('fractions and small units', () => {
  assert.equal(parseGoDurationMs('1.5s'), 1500);
  assert.equal(parseGoDurationMs('250ms'), 250);
  assert.equal(parseGoDurationMs('1m30.5s'), 90_500);
});

test('negative durations (expired)', () => {
  assert.equal(parseGoDurationMs('-5m'), -300_000);
});

test('invalid inputs', () => {
  for (const v of ['', ' ', 'abc', '1', '1x', 'h', '1h-2m', '1h 2m', '--1s']) {
    assert.equal(parseGoDurationMs(v), null, JSON.stringify(v));
  }
});
