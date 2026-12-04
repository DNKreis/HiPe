import assert from 'node:assert/strict';
import { test } from 'vitest';
import type { CrowdSecInstanceDocument } from '../../models/crowdSecInstance.model.ts';
import { toPublicInstance } from './instance.service.ts';

// toPublicInstance is the only way out of an instance to the API: no secret may leave it,
// not even encrypted, even when unexpected fields are present on the document.
test('toPublicInstance exposes no credential, only whether they are set', () => {
  // A plain object stands for the Mongoose document.
  const doc = {
    _id: '65f000000000000000000001',
    name: 'prod',
    lapiUrl: 'https://lapi.example.com:8080',
    allowInsecureHttp: false,
    tlsVerify: true,
    caCertPem: null,
    active: true,
    syncWhitelist: true,
    importDecisions: true,
    allowlistName: 'hipe-whitelist',
    relayUrl: 'https://relay.example.com:8090',
    relayAllowInsecureHttp: false,
    minDecisionSeconds: 0,
    recidiveThreshold: 0,
    maxEntriesPerCycle: 500,
    pollIntervalSeconds: 60,
    categoryMapping: [{ scenario: 'crowdsecurity/ssh-bf', category: 'brute_force', _id: 'x' }],
    credentials: {
      machineId: 'v1.ENCRYPTED-MACHINE-ID',
      machinePassword: 'v1.ENCRYPTED-PASSWORD',
      bouncerKey: 'v1.ENCRYPTED-BOUNCER',
      relayToken: 'v1.ENCRYPTED-RELAY',
    },
    hashedSomethingElse: 'should-not-leak',
    lapiReachable: true,
    lastCheckedAt: new Date('2026-10-12T10:00:00Z'),
    lastSyncAt: null,
    lastError: null,
  } as unknown as CrowdSecInstanceDocument;

  const pub = toPublicInstance(doc);
  const json = JSON.stringify(pub);

  assert.equal(pub.hasMachineCredentials, true);
  assert.equal(pub.hasBouncerKey, true);
  assert.equal(pub.hasRelayToken, true);
  assert.equal(pub.relayUrl, 'https://relay.example.com:8090');
  assert.ok(!json.includes('ENCRYPTED'));
  assert.ok(!json.includes('should-not-leak'));
  assert.ok(!('credentials' in pub));
  assert.deepEqual(pub.categoryMapping, [{ scenario: 'crowdsecurity/ssh-bf', category: 'brute_force' }]);
  assert.equal(pub.lastCheckedAt, '2026-10-12T10:00:00.000Z');
});

test('toPublicInstance: without credentials, the flags are false', () => {
  const pub = toPublicInstance({
    _id: 'a',
    name: 'x',
    lapiUrl: 'https://x',
    categoryMapping: [],
    credentials: { machineId: 'v1.only-id', machinePassword: null, bouncerKey: null },
  } as unknown as CrowdSecInstanceDocument);
  assert.equal(pub.hasMachineCredentials, false); // id alone = incomplete
  assert.equal(pub.hasBouncerKey, false);
  assert.equal(pub.hasRelayToken, false);
  assert.equal(pub.relayUrl, null);
});
