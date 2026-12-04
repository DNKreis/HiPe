import crypto from 'node:crypto';
import type { Role, UserSource } from '@hipe/shared/constants.ts';
import type { User } from '@hipe/shared/schemas/auth.schemas.ts';
import { type Actor, connectorActor, jobActor, userActor } from '../auth/actor.ts';
import { hashPassword, verifyAgainstNothing, verifyPassword } from '../auth/password.ts';
import { getConfig } from '../config/env.ts';
import { logger } from '../config/logger.ts';
import redis from '../config/redis.ts';
import { AppError, isDuplicateKey } from '../errors.ts';
import { type UserDocument, UserModel, type UserRecord } from '../models/user.model.ts';
import { secretEquals } from '../utils/secureCompare.ts';
import { recordAudit } from './audit.service.ts';
import { addInitialThreatFeeds } from './threatFeedCatalog.service.ts';

// Accounts of people: administration, password sign-in, first run.

export function toUser(doc: UserRecord & { _id: unknown }): User {
  return {
    _id: String(doc._id),
    username: doc.username,
    displayName: doc.displayName,
    role: doc.role,
    source: doc.source,
    disabled: doc.disabled,
    createdAt: doc.createdAt.toISOString(),
    createdBy: doc.createdBy,
    lastLoginAt: doc.lastLoginAt?.toISOString() ?? null,
  };
}

export async function listUsers(): Promise<User[]> {
  const docs = await UserModel.find().sort({ username: 1 }).lean();
  return docs.map(toUser);
}

export async function hasAnyUser(): Promise<boolean> {
  return (await UserModel.exists({})) !== null;
}

export async function createUser(
  input: { username: string; displayName: string; role: Role; password: string },
  actor: Actor
): Promise<User> {
  if (await UserModel.exists({ username: input.username })) {
    throw new AppError(409, 'user.duplicate', `The account "${input.username}" already exists`);
  }
  const doc = await UserModel.create({
    username: input.username,
    displayName: input.displayName,
    role: input.role,
    source: 'local',
    passwordHash: await hashPassword(input.password),
    createdBy: actor.name,
  });
  await recordAudit(
    {
      action: 'user.create',
      targetType: 'user',
      targetId: String(doc._id),
      targetName: doc.username,
      fields: ['role'],
    },
    actor
  );
  return toUser(doc.toObject());
}

async function getUserDocument(id: string): Promise<UserDocument> {
  const doc = await UserModel.findById(id);
  if (!doc) throw new AppError(404, 'user.not_found', `Account not found: ${id}`);
  return doc;
}

// At least one enabled administrator must remain, otherwise nobody could manage HiPe any more.
async function assertAnotherAdminRemains(user: UserDocument) {
  if (user.role !== 'admin' || user.disabled) return;
  const others = await UserModel.countDocuments({ _id: { $ne: user._id }, role: 'admin', disabled: false });
  if (others === 0) {
    throw new AppError(409, 'user.last_admin', 'This is the last enabled administrator: keep at least one');
  }
}

export async function updateUser(
  id: string,
  changes: { displayName?: string; role?: Role; disabled?: boolean; password?: string },
  actor: Actor
): Promise<User> {
  const doc = await getUserDocument(id);
  const losesAdmin = (changes.role !== undefined && changes.role !== 'admin') || changes.disabled === true;
  if (losesAdmin) await assertAnotherAdminRemains(doc);
  if (changes.password !== undefined && doc.source !== 'local') {
    throw new AppError(409, 'user.not_local', 'This account signs in through an external provider: it has no password');
  }

  const fields: string[] = [];
  if (changes.displayName !== undefined && changes.displayName !== doc.displayName) {
    doc.displayName = changes.displayName;
    fields.push('displayName');
  }
  if (changes.role !== undefined && changes.role !== doc.role) {
    doc.role = changes.role;
    fields.push('role');
  }
  if (changes.disabled !== undefined && changes.disabled !== doc.disabled) {
    doc.disabled = changes.disabled;
    fields.push('disabled');
    if (changes.disabled) doc.sessionsValidAfter = new Date();
  }
  if (changes.password !== undefined) {
    doc.passwordHash = await hashPassword(changes.password);
    doc.sessionsValidAfter = new Date(); // a reset password signs the user out everywhere
    fields.push('password');
  }
  if (fields.length > 0) {
    await doc.save();
    await recordAudit(
      { action: 'user.update', targetType: 'user', targetId: id, targetName: doc.username, fields },
      actor
    );
  }
  return toUser(doc.toObject());
}

export async function deleteUser(id: string, actor: Actor, callerUserId: string | null): Promise<void> {
  const doc = await getUserDocument(id);
  if (callerUserId === id) throw new AppError(409, 'user.self', 'An account cannot delete itself');
  await assertAnotherAdminRemains(doc);
  await doc.deleteOne();
  await recordAudit({ action: 'user.delete', targetType: 'user', targetId: id, targetName: doc.username }, actor);
}

// Password sign-in. Unknown account, wrong password and disabled account all give the same answer, in the same
// time.
export async function verifyLocalLogin(username: string, password: string): Promise<UserDocument | null> {
  const doc = await UserModel.findOne({ username, source: 'local' });
  if (!doc?.passwordHash) return verifyAgainstNothing(password).then(() => null);
  const valid = await verifyPassword(password, doc.passwordHash);
  return valid && !doc.disabled ? doc : null;
}

export async function recordLogin(doc: UserDocument): Promise<void> {
  await UserModel.updateOne({ _id: doc._id }, { lastLoginAt: new Date() });
}

// --- People authenticated elsewhere (reverse proxy, identity provider) ----------------------------------------
//
// Their account is created at their first visit and kept in line with what the provider says (role from groups,
// display name). An account of the same name with another sign-in method is never taken over: an administrator
// must delete it first.

const LAST_LOGIN_REFRESH_MS = 5 * 60_000;

export async function syncExternalUser(
  identity: { username: string; displayName: string; role: Role | null },
  source: Exclude<UserSource, 'local'>
): Promise<UserDocument> {
  const actor = connectorActor(`auth:${source}`);
  let doc = await UserModel.findOne({ username: identity.username });
  if (doc && doc.source !== source) {
    throw new AppError(
      403,
      'auth.account_conflict',
      `An account named "${identity.username}" already exists with another sign-in method`
    );
  }
  if (doc?.disabled) throw new AppError(403, 'auth.account_disabled', 'This account is disabled');
  if (identity.role === null) {
    throw new AppError(403, 'auth.no_role', 'None of your groups gives access to HiPe');
  }

  if (!doc) {
    try {
      doc = await UserModel.create({
        username: identity.username,
        displayName: identity.displayName,
        role: identity.role,
        source,
        passwordHash: null,
        createdBy: actor.name,
        lastLoginAt: new Date(),
      });
    } catch (err) {
      // Two first requests at once: the other one created it.
      if (!isDuplicateKey(err)) throw err;
      return syncExternalUser(identity, source);
    }
    await recordAudit(
      {
        action: 'user.create',
        targetType: 'user',
        targetId: String(doc._id),
        targetName: doc.username,
        fields: ['role'],
      },
      actor
    );
    return doc;
  }

  const fields: string[] = [];
  if (doc.role !== identity.role) {
    doc.role = identity.role;
    fields.push('role');
  }
  if (identity.displayName && doc.displayName !== identity.displayName) {
    doc.displayName = identity.displayName;
    fields.push('displayName');
  }
  const loginIsStale = !doc.lastLoginAt || Date.now() - doc.lastLoginAt.getTime() > LAST_LOGIN_REFRESH_MS;
  if (loginIsStale) doc.lastLoginAt = new Date();
  if (fields.length > 0 || loginIsStale) await doc.save();
  if (fields.length > 0) {
    await recordAudit(
      { action: 'user.update', targetType: 'user', targetId: String(doc._id), targetName: doc.username, fields },
      actor
    );
  }
  return doc;
}

// The account behind a session, while it may still use it.
export async function findSessionUser(userId: string, authTime: number): Promise<UserDocument | null> {
  const doc = await UserModel.findById(userId);
  if (!doc || doc.disabled || doc.sessionsValidAfter.getTime() > authTime) return null;
  return doc;
}

export async function changeOwnPassword(doc: UserDocument, current: string, next: string): Promise<void> {
  if (doc.source !== 'local' || !doc.passwordHash) {
    throw new AppError(409, 'user.not_local', 'This account signs in through an external provider: it has no password');
  }
  if (!(await verifyPassword(current, doc.passwordHash))) {
    throw new AppError(403, 'auth.wrong_password', 'The current password is wrong');
  }
  doc.passwordHash = await hashPassword(next);
  doc.sessionsValidAfter = new Date();
  await doc.save();
  await recordAudit(
    {
      action: 'user.update',
      targetType: 'user',
      targetId: String(doc._id),
      targetName: doc.username,
      fields: ['password'],
    },
    userActor(doc.username)
  );
}

// --- First run --------------------------------------------------------------------------------------------------
//
// While no account exists, the first administrator is created either from HIPE_INIT_ADMIN_USER / _PASSWORD at
// startup, or through the setup screen, which asks for a one-time code written to the server logs: only someone
// who can read the logs can claim the instance. The code lives in Redis, so every replica accepts the same one.

const SETUP_CODE_KEY = 'hipe:setup-code';
const SETUP_LOCK_KEY = 'hipe:setup-lock';
const SETUP_CODE_TTL_SECONDS = 24 * 3600;

// Writes the setup code to the logs, creating it when missing. logExisting: false only logs a new code.
export async function ensureSetupCode(options: { logExisting: boolean } = { logExisting: true }): Promise<void> {
  const fresh = crypto.randomBytes(9).toString('base64url'); // 12 characters, readable in a log line
  const created = await redis.set(SETUP_CODE_KEY, fresh, 'EX', SETUP_CODE_TTL_SECONDS, 'NX');
  if (!created && !options.logExisting) return;
  const code = created ? fresh : await redis.get(SETUP_CODE_KEY);
  logger.warn(
    { event: 'setup_code', setupCode: code },
    `No account yet: open HiPe and create the first administrator with the setup code ${code}`
  );
}

export async function prepareFirstRun(): Promise<void> {
  if (await hasAnyUser()) return;
  if (getConfig().initThreatFeeds) await addInitialThreatFeeds(jobActor('startup'));
  const initAdmin = getConfig().initAdmin;
  if (initAdmin) {
    await createUser(
      { username: initAdmin.username.toLowerCase(), displayName: '', role: 'admin', password: initAdmin.password },
      jobActor('startup')
    );
    logger.info({ event: 'initial_admin_created', username: initAdmin.username }, 'First administrator created');
    return;
  }
  await ensureSetupCode();
}

export async function completeSetup(input: {
  setupCode: string;
  username: string;
  password: string;
  addThreatFeeds?: boolean;
}): Promise<UserDocument> {
  const locked = await redis.set(SETUP_LOCK_KEY, '1', 'EX', 30, 'NX');
  if (!locked) throw new AppError(409, 'auth.setup_in_progress', 'A setup is already in progress');
  try {
    if (await hasAnyUser()) throw new AppError(409, 'auth.setup_done', 'HiPe is already set up: sign in instead');
    const expected = await redis.get(SETUP_CODE_KEY);
    if (!expected) {
      await ensureSetupCode();
      throw new AppError(403, 'auth.invalid_setup_code', 'The setup code expired: a new one was written to the logs');
    }
    if (!secretEquals(input.setupCode.trim(), expected)) {
      throw new AppError(403, 'auth.invalid_setup_code', 'Wrong setup code (see the server logs)');
    }
    const actor = userActor(input.username);
    await createUser({ username: input.username, displayName: '', role: 'admin', password: input.password }, actor);
    await redis.del(SETUP_CODE_KEY);
    const doc = await UserModel.findOne({ username: input.username });
    if (!doc) throw new AppError(500, 'internal_error', 'The administrator was not saved');
    await recordAudit(
      { action: 'auth.setup', targetType: 'user', targetId: String(doc._id), targetName: doc.username },
      actor
    );
    // The account exists: a catalog that cannot be added must not fail the setup (the Threat feeds page offers it).
    if (input.addThreatFeeds) {
      await addInitialThreatFeeds(actor).catch((err) =>
        logger.error({ event: 'threat_feed_catalog_add_failed', err }, 'Could not add the threat feed catalog')
      );
    }
    return doc;
  } finally {
    await redis.del(SETUP_LOCK_KEY);
  }
}
