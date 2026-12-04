import crypto from 'node:crypto';
import type { CredentialScope } from '@hipe/shared/constants.ts';
import type { Credential } from '@hipe/shared/schemas/admin.schemas.ts';
import type { Actor } from '../auth/actor.ts';
import { logger } from '../config/logger.ts';
import { AppError } from '../errors.ts';
import { type CredentialDocument, CredentialModel, type CredentialRecord } from '../models/credential.model.ts';
import { recordAudit } from './audit.service.ts';

// API credentials: tokens given to scripts, firewalls, Prometheus… Each one carries scopes (shared/constants.ts).
// The token is shown once, at creation; only its hash is stored.

// "hipe_" makes a leaked token easy to recognise (secret scanners, logs); 32 random bytes follow.
const TOKEN_PREFIX = 'hipe_';
const SHOWN_PREFIX_LENGTH = TOKEN_PREFIX.length + 8;

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function toCredential(doc: CredentialRecord & { _id: unknown }): Credential {
  return {
    _id: String(doc._id),
    name: doc.name,
    scopes: doc.scopes,
    tokenPrefix: doc.tokenPrefix,
    createdAt: doc.createdAt.toISOString(),
    createdBy: doc.createdBy,
    expiresAt: doc.expiresAt?.toISOString() ?? null,
    lastUsedAt: doc.lastUsedAt?.toISOString() ?? null,
    revokedAt: doc.revokedAt?.toISOString() ?? null,
    revokedBy: doc.revokedBy,
  };
}

export async function createCredential(
  input: { name: string; scopes: CredentialScope[]; expiresAt: string | null },
  actor: Actor
): Promise<{ credential: Credential; token: string }> {
  const token = `${TOKEN_PREFIX}${crypto.randomBytes(32).toString('base64url')}`;
  const doc = await CredentialModel.create({
    name: input.name,
    scopes: input.scopes,
    tokenPrefix: token.slice(0, SHOWN_PREFIX_LENGTH),
    tokenHash: hashToken(token),
    createdBy: actor.name,
    expiresAt: input.expiresAt ? new Date(input.expiresAt) : null,
  });
  await recordAudit(
    {
      action: 'credential.create',
      targetType: 'credential',
      targetId: String(doc._id),
      targetName: doc.name,
      fields: ['scopes', ...(doc.expiresAt ? ['expiresAt'] : [])],
    },
    actor
  );
  return { credential: toCredential(doc.toObject()), token };
}

export async function listCredentials(): Promise<Credential[]> {
  const docs = await CredentialModel.find().sort({ revokedAt: 1, createdAt: -1 }).lean();
  return docs.map(toCredential);
}

// Revocation is immediate and final; the record stays until purged (purgeRevokedCredentials).
export async function revokeCredential(id: string, actor: Actor): Promise<Credential> {
  const doc = await CredentialModel.findOneAndUpdate(
    { _id: id, revokedAt: null },
    { revokedAt: new Date(), revokedBy: actor.name },
    { returnDocument: 'after' }
  ).lean();
  if (!doc) {
    const exists = await CredentialModel.exists({ _id: id });
    throw exists
      ? new AppError(409, 'credential.already_revoked', 'This credential is already revoked')
      : new AppError(404, 'credential.not_found', `Credential not found: ${id}`);
  }
  await recordAudit(
    { action: 'credential.revoke', targetType: 'credential', targetId: id, targetName: doc.name },
    actor
  );
  return toCredential(doc);
}

// Deletes the revoked credentials, to tidy the list. The journal keeps their names: audit records carry them as text.
export async function purgeRevokedCredentials(actor: Actor): Promise<number> {
  const docs = await CredentialModel.find({ revokedAt: { $ne: null } })
    .select('name')
    .lean();
  if (docs.length === 0) return 0;
  const { deletedCount } = await CredentialModel.deleteMany({
    _id: { $in: docs.map((d) => d._id) },
    revokedAt: { $ne: null },
  });
  await recordAudit(
    {
      action: 'credential.purge',
      targetType: 'credential',
      targetName: docs
        .map((d) => d.name)
        .join(', ')
        .slice(0, 500),
    },
    actor
  );
  return deletedCount;
}

// lastUsedAt is shown to people: a minute of precision is enough, and it is not rewritten on every request.
const LAST_USED_REFRESH_MS = 60_000;

// The usable credential matching a token, or null (unknown, revoked or expired). Called on every authenticated
// request: never waits for the lastUsedAt write.
export async function findUsableCredential(token: string): Promise<CredentialDocument | null> {
  if (!token.startsWith(TOKEN_PREFIX) && !/^[0-9a-f]{64}$/.test(token)) return null; // not a token: skip the query
  const now = new Date();
  const doc = await CredentialModel.findOne({
    tokenHash: hashToken(token),
    revokedAt: null,
    $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }],
  });
  if (doc && (!doc.lastUsedAt || now.getTime() - doc.lastUsedAt.getTime() > LAST_USED_REFRESH_MS)) {
    CredentialModel.updateOne({ _id: doc._id }, { lastUsedAt: now }).catch((err) =>
      logger.error({ event: 'credential_last_used_failed', err }, 'Cannot update lastUsedAt')
    );
  }
  return doc;
}

// Number of usable credentials carrying a scope (e.g. shown next to the metrics export).
export async function countUsableCredentials(scope: CredentialScope): Promise<number> {
  return CredentialModel.countDocuments({
    scopes: scope,
    revokedAt: null,
    $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }],
  });
}
