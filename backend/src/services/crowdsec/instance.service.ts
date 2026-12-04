import crypto from 'node:crypto';
import net from 'node:net';
import { IP_CATEGORIES, isOneOf } from '@hipe/shared/constants.ts';
import type {
  CreateCrowdSecInstanceInput,
  CrowdSecAuthStatus,
  CrowdSecInstance,
  CrowdSecSyncSummary,
  CrowdSecTestResult,
  ScenarioCategoryMapping,
  UpdateCrowdSecInstanceInput,
} from '@hipe/shared/types/crowdsec.types.ts';
import { Types } from 'mongoose';
import type { Actor } from '../../auth/actor.ts';
import { AppError, isDuplicateKey } from '../../errors.ts';
import { type CrowdSecInstanceDocument, CrowdSecInstanceModel } from '../../models/crowdSecInstance.model.ts';
import { recordAudit } from '../audit.service.ts';
import {
  decryptForContext,
  encryptForContext,
  isVaultAvailable,
  vaultUnavailableError,
} from '../secrets/vault.service.ts';
import { type LapiProbeResult, probeLapi } from './lapiClient.ts';
import { type AllowedHostEntry, assertAddressAllowed, NetGuardError, parseLapiUrl } from './netGuard.ts';
import { getAllowedHostEntries } from './networkSettings.service.ts';
import { fetchRelayInfo, RelayError, relayConnection } from './relayClient.ts';

const MAX_CA_PEM_BYTES = 32 * 1024;
const MAX_CATEGORY_MAPPINGS = 200;

type CredentialField = 'machineId' | 'machinePassword' | 'bouncerKey' | 'relayToken';

// Authenticated encryption context: binds each secret to its instance AND to its field.
function credentialContext(instanceId: string, field: CredentialField): string {
  return `crowdsec-instance:${instanceId}:${field}`;
}

// Decrypts the credentials of an instance (document loaded with +credentials). For the connector only.
export function readInstanceSecrets(doc: CrowdSecInstanceDocument): {
  machine: { id: string; password: string } | null;
  bouncerKey: string | null;
  relayToken: string | null;
} {
  const c = doc.credentials;
  const ctx = (f: CredentialField) => credentialContext(String(doc._id), f);
  return {
    machine:
      c?.machineId && c.machinePassword
        ? {
            id: decryptForContext(c.machineId, ctx('machineId')),
            password: decryptForContext(c.machinePassword, ctx('machinePassword')),
          }
        : null,
    bouncerKey: c?.bouncerKey ? decryptForContext(c.bouncerKey, ctx('bouncerKey')) : null,
    relayToken: c?.relayToken ? decryptForContext(c.relayToken, ctx('relayToken')) : null,
  };
}

// --- Public view -------------------------------------------------------------------------------

// The only way out of an instance to the API: builds a new object field by field, so that a field added to
// the model later (let alone a secret) cannot leak by omission.
export function toPublicInstance(doc: CrowdSecInstanceDocument): CrowdSecInstance {
  const creds = doc.credentials;
  return {
    _id: String(doc._id),
    name: doc.name,
    lapiUrl: doc.lapiUrl,
    allowInsecureHttp: doc.allowInsecureHttp,
    tlsVerify: doc.tlsVerify,
    caCertPem: doc.caCertPem ?? null,
    active: doc.active,
    syncWhitelist: doc.syncWhitelist,
    importDecisions: doc.importDecisions,
    allowlistName: doc.allowlistName,
    relayUrl: doc.relayUrl ?? null,
    relayAllowInsecureHttp: doc.relayAllowInsecureHttp ?? false,
    minDecisionSeconds: doc.minDecisionSeconds,
    recidiveThreshold: doc.recidiveThreshold,
    maxEntriesPerCycle: doc.maxEntriesPerCycle,
    pollIntervalSeconds: doc.pollIntervalSeconds,
    importOrigins: [...(doc.importOrigins ?? [])],
    categoryMapping: (doc.categoryMapping ?? []).map((m) => ({ scenario: m.scenario, category: m.category })),
    hasMachineCredentials: Boolean(creds?.machineId && creds?.machinePassword),
    hasBouncerKey: Boolean(creds?.bouncerKey),
    hasRelayToken: Boolean(creds?.relayToken),
    lapiReachable: doc.lapiReachable ?? null,
    lastCheckedAt: doc.lastCheckedAt ? new Date(doc.lastCheckedAt).toISOString() : null,
    lastSyncAt: doc.lastSyncAt ? new Date(doc.lastSyncAt).toISOString() : null,
    lastError: doc.lastError ?? null,
    lastSyncSummary: (doc.lastSyncSummary as CrowdSecSyncSummary | null | undefined) ?? null,
    createdAt: doc.createdAt?.toISOString(),
    updatedAt: doc.updatedAt?.toISOString(),
  };
}

// --- Validation --------------------------------------------------------------------------------

async function assertLapiUrl(lapiUrl: string, allowInsecureHttp: boolean): Promise<string> {
  try {
    const { url } = parseLapiUrl(lapiUrl, { allowInsecureHttp });
    // A literal IP can be checked when saved; a name only when connecting (DNS rebinding).
    const host = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
    if (net.isIP(host)) {
      assertAddressAllowed(host, host, await getAllowedHostEntries());
    }
    return `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
  } catch (err) {
    if (err instanceof NetGuardError) throw new AppError(400, `crowdsec.${err.code}`, err.message);
    throw err;
  }
}

// Empty or null: no relay (read-only allowlists).
async function normaliseRelayUrl(raw: string | null | undefined, allowInsecureHttp: boolean): Promise<string | null> {
  const value = raw?.trim();
  return value ? assertLapiUrl(value, allowInsecureHttp) : null;
}

function assertCaPem(pem: string): void {
  if (Buffer.byteLength(pem) > MAX_CA_PEM_BYTES) {
    throw new AppError(400, 'crowdsec.ca_certificate_too_large', 'The CA certificate is too large');
  }
  try {
    new crypto.X509Certificate(pem);
  } catch {
    throw new AppError(400, 'crowdsec.invalid_ca_certificate', 'Invalid CA certificate (PEM-encoded X.509 expected)');
  }
}

function assertCategoryMapping(mapping: ScenarioCategoryMapping[]): void {
  if (mapping.length > MAX_CATEGORY_MAPPINGS) {
    throw new AppError(
      400,
      'crowdsec.invalid_category_mapping',
      `At most ${MAX_CATEGORY_MAPPINGS} scenario-to-category mappings`
    );
  }
  const seen = new Set<string>();
  for (const m of mapping) {
    if (typeof m.scenario !== 'string' || !m.scenario.trim() || m.scenario.length > 128) {
      throw new AppError(400, 'crowdsec.invalid_category_mapping', 'Invalid scenario name in categoryMapping');
    }
    if (!isOneOf(IP_CATEGORIES, m.category)) {
      throw new AppError(400, 'crowdsec.invalid_category_mapping', `Invalid category for scenario "${m.scenario}"`);
    }
    if (seen.has(m.scenario)) {
      throw new AppError(
        400,
        'crowdsec.invalid_category_mapping',
        `Duplicate scenario in categoryMapping: ${m.scenario}`
      );
    }
    seen.add(m.scenario);
  }
}

function assertImportOrigins(origins: string[]): void {
  if (origins.length < 1 || origins.length > 10) {
    throw new AppError(400, 'crowdsec.invalid_import_origins', 'importOrigins must list 1 to 10 origins');
  }
  for (const o of origins) {
    if (typeof o !== 'string' || !/^[A-Za-z0-9._-]{1,32}$/.test(o)) {
      throw new AppError(400, 'crowdsec.invalid_import_origins', `Invalid origin: ${String(o).slice(0, 40)}`);
    }
  }
}

function requireVaultFor(input: {
  machineId?: string;
  machinePassword?: string;
  bouncerKey?: string;
  relayToken?: string;
}): void {
  const writesSecret = Boolean(input.machineId || input.machinePassword || input.bouncerKey || input.relayToken);
  if (writesSecret && !isVaultAvailable()) {
    throw vaultUnavailableError();
  }
}

// --- CRUD --------------------------------------------------------------------------------------

export async function listInstances(): Promise<CrowdSecInstance[]> {
  const docs = await CrowdSecInstanceModel.find().select('+credentials').sort({ name: 1 });
  return docs.map(toPublicInstance);
}

async function loadWithCredentials(id: string): Promise<CrowdSecInstanceDocument> {
  const doc = await CrowdSecInstanceModel.findById(id).select('+credentials');
  if (!doc) throw new AppError(404, 'crowdsec.instance_not_found', `CrowdSec instance not found: ${id}`);
  return doc;
}

export async function getInstance(id: string): Promise<CrowdSecInstance> {
  return toPublicInstance(await loadWithCredentials(id));
}

export async function createInstance(input: CreateCrowdSecInstanceInput, actor: Actor): Promise<CrowdSecInstance> {
  requireVaultFor(input);
  if ((input.machineId && !input.machinePassword) || (!input.machineId && input.machinePassword)) {
    throw new AppError(
      400,
      'crowdsec.incomplete_machine_credentials',
      'machineId and machinePassword must be provided together'
    );
  }

  const allowInsecureHttp = input.allowInsecureHttp ?? false;
  const lapiUrl = await assertLapiUrl(input.lapiUrl, allowInsecureHttp);
  if (input.caCertPem) assertCaPem(input.caCertPem);
  if (input.categoryMapping) assertCategoryMapping(input.categoryMapping);
  if (input.importOrigins) assertImportOrigins(input.importOrigins);
  const relayAllowInsecureHttp = input.relayAllowInsecureHttp ?? false;
  const relayUrl = await normaliseRelayUrl(input.relayUrl, relayAllowInsecureHttp);

  const id = new Types.ObjectId(); // known before the write: it is the encryption context
  const hasAnyCredential = Boolean(input.machineId || input.bouncerKey || input.relayToken);
  const syncWhitelist = input.syncWhitelist ?? true;
  const importDecisions = input.importDecisions ?? true;
  if (input.active) {
    assertActivatable({ hasBouncerKey: Boolean(input.bouncerKey), syncWhitelist, importDecisions });
  }

  const credentials = {
    machineId: input.machineId ? encryptForContext(input.machineId, credentialContext(String(id), 'machineId')) : null,
    machinePassword: input.machinePassword
      ? encryptForContext(input.machinePassword, credentialContext(String(id), 'machinePassword'))
      : null,
    bouncerKey: input.bouncerKey
      ? encryptForContext(input.bouncerKey, credentialContext(String(id), 'bouncerKey'))
      : null,
    relayToken: input.relayToken
      ? encryptForContext(input.relayToken, credentialContext(String(id), 'relayToken'))
      : null,
  };

  try {
    const doc = await CrowdSecInstanceModel.create({
      _id: id,
      name: input.name,
      lapiUrl,
      allowInsecureHttp,
      tlsVerify: input.tlsVerify ?? true,
      caCertPem: input.caCertPem ?? null,
      active: input.active ?? false,
      syncWhitelist,
      importDecisions,
      allowlistName: input.allowlistName,
      relayUrl,
      relayAllowInsecureHttp,
      minDecisionSeconds: input.minDecisionSeconds,
      recidiveThreshold: input.recidiveThreshold,
      maxEntriesPerCycle: input.maxEntriesPerCycle,
      pollIntervalSeconds: input.pollIntervalSeconds,
      importOrigins: input.importOrigins,
      categoryMapping: input.categoryMapping,
      credentials: hasAnyCredential ? credentials : undefined,
    });
    await recordAudit(
      {
        action: 'crowdsec.instance.create',
        targetType: 'crowdsec_instance',
        targetId: String(id),
        targetName: input.name,
        fields: Object.keys(input),
      },
      actor
    );
    return toPublicInstance(await loadWithCredentials(String(doc._id)));
  } catch (err) {
    if (isDuplicateKey(err)) {
      throw new AppError(409, 'crowdsec.instance_duplicate_name', `An instance named "${input.name}" already exists`);
    }
    throw err;
  }
}

function assertActivatable(s: { hasBouncerKey: boolean; syncWhitelist: boolean; importDecisions: boolean }): void {
  // The decision stream (source of both synchronisations) authenticates with the bouncer key.
  if (!s.hasBouncerKey) {
    throw new AppError(400, 'crowdsec.not_activatable', 'An instance cannot be activated without a bouncer key');
  }
  if (!s.syncWhitelist && !s.importDecisions) {
    throw new AppError(400, 'crowdsec.not_activatable', 'An instance cannot be activated with every flow disabled');
  }
}

export async function updateInstance(
  id: string,
  input: UpdateCrowdSecInstanceInput,
  actor: Actor
): Promise<CrowdSecInstance> {
  const doc = await loadWithCredentials(id);
  requireVaultFor(input);
  const touched: string[] = [];

  if (input.allowInsecureHttp !== undefined || input.lapiUrl !== undefined) {
    const allowInsecureHttp = input.allowInsecureHttp ?? doc.allowInsecureHttp;
    doc.lapiUrl = await assertLapiUrl(input.lapiUrl ?? doc.lapiUrl, allowInsecureHttp);
    doc.allowInsecureHttp = allowInsecureHttp;
    touched.push(
      ...(input.lapiUrl !== undefined ? ['lapiUrl'] : []),
      ...(input.allowInsecureHttp !== undefined ? ['allowInsecureHttp'] : [])
    );
  }
  if (input.relayUrl !== undefined || input.relayAllowInsecureHttp !== undefined) {
    const relayAllowInsecureHttp = input.relayAllowInsecureHttp ?? doc.relayAllowInsecureHttp ?? false;
    doc.relayUrl = await normaliseRelayUrl(
      input.relayUrl !== undefined ? input.relayUrl : doc.relayUrl,
      relayAllowInsecureHttp
    );
    doc.relayAllowInsecureHttp = relayAllowInsecureHttp;
    touched.push(
      ...(input.relayUrl !== undefined ? ['relayUrl'] : []),
      ...(input.relayAllowInsecureHttp !== undefined ? ['relayAllowInsecureHttp'] : [])
    );
  }
  if (input.name !== undefined) {
    doc.name = input.name;
    touched.push('name');
  }
  if (input.tlsVerify !== undefined) {
    doc.tlsVerify = input.tlsVerify;
    touched.push('tlsVerify');
  }
  if (input.caCertPem !== undefined) {
    if (input.caCertPem) assertCaPem(input.caCertPem);
    doc.caCertPem = input.caCertPem || null;
    touched.push('caCertPem');
  }
  if (input.importOrigins !== undefined) assertImportOrigins(input.importOrigins);
  if (input.categoryMapping !== undefined) {
    assertCategoryMapping(input.categoryMapping);
    doc.categoryMapping = input.categoryMapping;
    touched.push('categoryMapping');
  }
  for (const key of [
    'syncWhitelist',
    'importDecisions',
    'allowlistName',
    'minDecisionSeconds',
    'recidiveThreshold',
    'maxEntriesPerCycle',
    'pollIntervalSeconds',
    'importOrigins',
  ] as const) {
    if (input[key] !== undefined) {
      doc.set(key, input[key]);
      touched.push(key);
    }
  }

  // Secrets are write-only. A missing field clears nothing; clearing goes through clearCredentials.
  const creds = {
    machineId: doc.credentials?.machineId ?? null,
    machinePassword: doc.credentials?.machinePassword ?? null,
    bouncerKey: doc.credentials?.bouncerKey ?? null,
    relayToken: doc.credentials?.relayToken ?? null,
  };
  for (const field of ['machineId', 'machinePassword', 'bouncerKey', 'relayToken'] as const) {
    const value = input[field];
    if (value) {
      creds[field] = encryptForContext(value, credentialContext(String(doc._id), field));
      touched.push(field);
    }
  }
  for (const group of input.clearCredentials ?? []) {
    if (group === 'machine') {
      creds.machineId = null;
      creds.machinePassword = null;
    } else if (group === 'bouncer') {
      creds.bouncerKey = null;
    } else if (group === 'relay') {
      creds.relayToken = null;
    }
    touched.push(`clear:${group}`);
  }
  if (Boolean(creds.machineId) !== Boolean(creds.machinePassword)) {
    throw new AppError(
      400,
      'crowdsec.incomplete_machine_credentials',
      'machineId and machinePassword must be provided together'
    );
  }
  doc.credentials = creds;

  if (input.active !== undefined) {
    doc.active = input.active;
    touched.push('active');
  }
  // An active instance must stay activatable: changing a flow or removing credentials cannot leave it in an
  // inconsistent state.
  if (doc.active) {
    assertActivatable({
      hasBouncerKey: Boolean(creds.bouncerKey),
      syncWhitelist: doc.syncWhitelist,
      importDecisions: doc.importDecisions,
    });
  }

  try {
    await doc.save();
  } catch (err) {
    if (isDuplicateKey(err)) {
      throw new AppError(409, 'crowdsec.instance_duplicate_name', `An instance named "${doc.name}" already exists`);
    }
    throw err;
  }
  await recordAudit(
    {
      action: 'crowdsec.instance.update',
      targetType: 'crowdsec_instance',
      targetId: String(doc._id),
      targetName: doc.name,
      fields: touched,
    },
    actor
  );
  return toPublicInstance(await loadWithCredentials(id));
}

// Deletes the configuration. Blacklist entries the instance created keep their expiry and go away when it passes;
// no worker manages them any more.
export async function deleteInstance(id: string, actor: Actor): Promise<void> {
  const doc = await CrowdSecInstanceModel.findByIdAndDelete(id);
  if (!doc) throw new AppError(404, 'crowdsec.instance_not_found', `CrowdSec instance not found: ${id}`);
  await recordAudit(
    {
      action: 'crowdsec.instance.delete',
      targetType: 'crowdsec_instance',
      targetId: String(id),
      targetName: doc.name,
    },
    actor
  );
}

// --- Connection test ---------------------------------------------------------------------------

export async function testInstance(id: string, actor: Actor): Promise<CrowdSecTestResult> {
  const doc = await loadWithCredentials(id);
  const checkedAt = new Date();

  let machine: { id: string; password: string } | null = null;
  let bouncerKey: string | null = null;
  let relayToken: string | null = null;
  const c = doc.credentials;
  const ctx = (f: CredentialField) => credentialContext(String(doc._id), f);

  if ((c?.machineId || c?.bouncerKey || c?.relayToken) && !isVaultAvailable()) {
    const res: CrowdSecTestResult = {
      reachable: false,
      machineAuth: 'error',
      bouncerAuth: 'error',
      relayAuth: 'error',
      error: 'vault_unavailable',
      checkedAt: checkedAt.toISOString(),
    };
    await persistTestResult(doc, res, checkedAt);
    return res;
  }
  if (c?.machineId && c.machinePassword) {
    machine = {
      id: decryptForContext(c.machineId, ctx('machineId')),
      password: decryptForContext(c.machinePassword, ctx('machinePassword')),
    };
  }
  if (c?.bouncerKey) bouncerKey = decryptForContext(c.bouncerKey, ctx('bouncerKey'));
  if (c?.relayToken) relayToken = decryptForContext(c.relayToken, ctx('relayToken'));
  const allowedHosts = await getAllowedHostEntries();

  let probe: LapiProbeResult;
  try {
    const { url } = parseLapiUrl(doc.lapiUrl, { allowInsecureHttp: doc.allowInsecureHttp });
    probe = await probeLapi({
      baseUrl: url,
      tlsVerify: doc.tlsVerify,
      caPem: doc.caCertPem,
      allowedHosts,
      machine,
      bouncerKey,
    });
  } catch (err) {
    probe = {
      reachable: false,
      machineAuth: 'error' as const,
      bouncerAuth: 'error' as const,
      error: err instanceof NetGuardError ? err.code : ('network_error' as const),
    };
  }

  // The relay is tested on its own: a failing relay leaves the LAPI flows untouched, so it does not set `error`.
  const relay = await probeInstanceRelay(doc, relayToken, allowedHosts);
  const result: CrowdSecTestResult = {
    ...probe,
    relayAuth: relay.status,
    relayVersion: relay.version,
    checkedAt: checkedAt.toISOString(),
  };
  await persistTestResult(doc, result, checkedAt);
  await recordAudit(
    {
      action: 'crowdsec.instance.test',
      targetType: 'crowdsec_instance',
      targetId: String(doc._id),
      targetName: doc.name,
    },
    actor
  );
  return result;
}

async function probeInstanceRelay(
  doc: CrowdSecInstanceDocument,
  token: string | null,
  allowedHosts: AllowedHostEntry[]
): Promise<{ status: CrowdSecAuthStatus; version: string | null }> {
  if (!doc.relayUrl || !token) return { status: 'not_configured', version: null };
  try {
    const info = await fetchRelayInfo(relayConnection(doc, allowedHosts), token);
    return { status: 'ok', version: info.cscli };
  } catch (err) {
    return { status: err instanceof RelayError && err.code === 'auth_failed' ? 'failed' : 'error', version: null };
  }
}

async function persistTestResult(
  doc: CrowdSecInstanceDocument,
  result: CrowdSecTestResult,
  checkedAt: Date
): Promise<void> {
  await CrowdSecInstanceModel.updateOne(
    { _id: doc._id },
    { $set: { lapiReachable: result.reachable, lastCheckedAt: checkedAt, lastError: result.error ?? null } },
    { timestamps: false }
  );
}
