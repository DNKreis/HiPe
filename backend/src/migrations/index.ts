import { logger } from '../config/logger.ts';
import { MigrationModel } from '../models/migration.model.ts';
import type { DistributedLock } from '../scheduler/lock.ts';
import { ipv6CanonicalCidr } from './001-ipv6-canonical-cidr.ts';
import { unifiedCredentials } from './002-unified-credentials.ts';
import { revokeFrontendReadKey } from './003-revoke-frontend-read-key.ts';
import { allowedPrivateHostsSetting } from './004-allowed-private-hosts-setting.ts';

// Data migrations, applied once, in order, at startup (before the server accepts traffic). Each one is recorded in
// the "migrations" collection. A lock keeps two replicas starting together from running them twice: the second one
// waits until the first is done, then finds nothing left to do.

export interface Migration {
  id: string; // ordered prefix + name; never change it once released
  up: () => Promise<string>; // returns a short summary for the log
}

export const MIGRATIONS: Migration[] = [
  ipv6CanonicalCidr,
  unifiedCredentials,
  revokeFrontendReadKey,
  allowedPrivateHostsSetting,
];

const LOCK_KEY = 'hipe:migrations';
const LOCK_TTL_MS = 15 * 60_000;
const WAIT_STEP_MS = 1_000;

export async function runMigrations(
  lock: DistributedLock,
  migrations: Migration[] = MIGRATIONS
): Promise<{ applied: string[] }> {
  let token = await lock.acquire(LOCK_KEY, LOCK_TTL_MS);
  for (let waited = 0; token === null; waited += WAIT_STEP_MS) {
    if (waited > LOCK_TTL_MS) throw new Error('Timed out waiting for another instance to finish the migrations');
    await new Promise((resolve) => setTimeout(resolve, WAIT_STEP_MS));
    token = await lock.acquire(LOCK_KEY, LOCK_TTL_MS);
  }

  const applied: string[] = [];
  try {
    const done = new Set((await MigrationModel.find().select('_id').lean()).map((m) => m._id));
    for (const migration of migrations) {
      if (done.has(migration.id)) continue;
      const started = Date.now();
      logger.info({ event: 'migration_started', migration: migration.id }, `Applying migration ${migration.id}`);
      const summary = await migration.up();
      const durationMs = Date.now() - started;
      await MigrationModel.create({ _id: migration.id, appliedAt: new Date(), durationMs, summary });
      logger.info(
        { event: 'migration_applied', migration: migration.id, durationMs, summary },
        `Migration ${migration.id}: ${summary}`
      );
      applied.push(migration.id);
    }
  } finally {
    await lock.release(LOCK_KEY, token);
  }
  return { applied };
}
