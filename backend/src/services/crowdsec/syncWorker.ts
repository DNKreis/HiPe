import type { CrowdSecLastErrorCode, CrowdSecSyncSummary } from '@hipe/shared/types/crowdsec.types.ts';
import { recordSyncFailure, recordSyncSuccess } from '../../config/crowdsecMetrics.ts';
import { logger } from '../../config/logger.ts';
import { type CrowdSecInstanceDocument, CrowdSecInstanceModel } from '../../models/crowdSecInstance.model.ts';
import { createRedisLock, type DistributedLock } from '../../scheduler/lock.ts';
import { isVaultAvailable } from '../secrets/vault.service.ts';
import { getSetting } from '../settings.service.ts';
import { applyDecisionStream, type SyncConfig } from './decisionSync.service.ts';
import { readInstanceSecrets } from './instance.service.ts';
import {
  deleteDecisionById,
  fetchDecisionStream,
  type LapiConnection,
  LapiError,
  loginMachine,
  type MachineToken,
} from './lapiClient.ts';
import { parseLapiUrl } from './netGuard.ts';
import { getAllowedHostEntries } from './networkSettings.service.ts';

// One worker per active instance: polls the decision stream at a regular interval and applies it to HiPe.
// No active instance = no worker = no network call.

const MAX_BACKOFF_MS = 5 * 60_000;
const TOKEN_REFRESH_MARGIN_MS = 60_000;

// --- Un cycle ------------------------------------------------------------------------------------------------

export interface WorkerState {
  needsFull: boolean;
  lastFullAt: number;
  machineToken: MachineToken | null;
}

export function newWorkerState(): WorkerState {
  return { needsFull: true, lastFullAt: 0, machineToken: null };
}

export interface CycleOptions {
  lookupAll?: LapiConnection['lookupAll']; // tests
  now?: () => number;
}

export type CycleOutcome =
  | { status: 'ok'; summary: CrowdSecSyncSummary }
  | { status: 'error'; code: CrowdSecLastErrorCode }
  | { status: 'inactive' };

async function persistFailure(id: string, code: CrowdSecLastErrorCode): Promise<void> {
  await CrowdSecInstanceModel.updateOne(
    { _id: id },
    {
      $set: {
        lastError: code,
        lapiReachable: code === 'auth_failed' || code === 'http_error',
        lastCheckedAt: new Date(),
      },
    },
    { timestamps: false } // updatedAt is the configuration fingerprint of the supervisor
  );
}

// Runs ONE synchronisation cycle for an instance. Never throws: the outcome is stored on the instance.
export async function runInstanceCycle(
  instanceId: string,
  state: WorkerState,
  opts: CycleOptions = {}
): Promise<CycleOutcome> {
  const now = opts.now ?? Date.now;
  const doc: CrowdSecInstanceDocument | null = await CrowdSecInstanceModel.findById(instanceId).select('+credentials');
  if (!doc?.active) return { status: 'inactive' };

  if (!isVaultAvailable()) {
    await persistFailure(String(doc._id), 'vault_unavailable');
    return { status: 'error', code: 'vault_unavailable' };
  }

  let secrets: ReturnType<typeof readInstanceSecrets>;
  try {
    secrets = readInstanceSecrets(doc);
  } catch {
    // Unreadable secret (passphrase changed without rewrapping, altered database…): never any detail in the output.
    await persistFailure(String(doc._id), 'vault_unavailable');
    return { status: 'error', code: 'vault_unavailable' };
  }
  if (!secrets.bouncerKey) {
    await persistFailure(String(doc._id), 'auth_failed');
    return { status: 'error', code: 'auth_failed' };
  }

  const mode: 'full' | 'delta' =
    state.needsFull || now() - state.lastFullAt >= getSetting('jobs.crowdsecFullResyncSeconds') * 1000
      ? 'full'
      : 'delta';

  try {
    const { url } = parseLapiUrl(doc.lapiUrl, { allowInsecureHttp: doc.allowInsecureHttp });
    const conn: LapiConnection = {
      baseUrl: url,
      tlsVerify: doc.tlsVerify,
      caPem: doc.caCertPem,
      allowedHosts: await getAllowedHostEntries(), // read again on every cycle: a withdrawn permission applies at once
      lookupAll: opts.lookupAll,
    };

    const stream = await fetchDecisionStream(conn, secrets.bouncerKey, {
      startup: mode === 'full',
      origins: doc.importOrigins,
    });

    const machine = secrets.machine;
    const config: SyncConfig = {
      instanceId: String(doc._id),
      instanceName: doc.name,
      importDecisions: doc.importDecisions,
      syncWhitelist: doc.syncWhitelist,
      minDecisionSeconds: doc.minDecisionSeconds,
      maxEntriesPerCycle: doc.maxEntriesPerCycle,
      importOrigins: [...doc.importOrigins],
      categoryMapping: (doc.categoryMapping ?? []).map((m) => ({ scenario: m.scenario, category: m.category })),
    };

    const summary = await applyDecisionStream(config, stream, mode, {
      now,
      deleteDecision: machine
        ? async (decisionId) => {
            if (!state.machineToken || state.machineToken.expiresAt - TOKEN_REFRESH_MARGIN_MS <= now()) {
              state.machineToken = await loginMachine(conn, machine);
            }
            await deleteDecisionById(conn, state.machineToken.token, decisionId);
          }
        : undefined,
    });

    if (mode === 'full') {
      state.lastFullAt = now();
      state.needsFull = false;
    }
    await CrowdSecInstanceModel.updateOne(
      { _id: doc._id },
      {
        $set: {
          lastSyncAt: new Date(),
          lastCheckedAt: new Date(),
          lastError: null,
          lapiReachable: true,
          lastSyncSummary: summary,
        },
      },
      { timestamps: false }
    );
    recordSyncSuccess(doc.name, summary);
    logger.info(
      { instance: doc.name, ...summary, event: 'crowdsec_sync_ok' },
      `CrowdSec synchronisation done (${doc.name})`
    );
    return { status: 'ok', summary };
  } catch (err) {
    // An error during a cycle may have lost deltas: the next cycle starts again from a full state.
    state.needsFull = true;
    state.machineToken = null;
    const code: CrowdSecLastErrorCode = err instanceof LapiError ? err.code : 'network_error';
    await persistFailure(String(doc._id), code);
    recordSyncFailure(doc.name, code);
    logger.warn(
      { instance: doc.name, code, event: 'crowdsec_sync_failed' },
      `CrowdSec synchronisation failed (${doc.name})`
    );
    return { status: 'error', code };
  }
}

// --- Worker: one loop per instance -----------------------------------------------------------------------------

export class InstanceWorker {
  private timer: NodeJS.Timeout | null = null;
  private stopped = false;
  private running = false;
  private failures = 0;
  readonly state = newWorkerState();
  readonly instanceId: string;
  private intervalMs: number;
  private lock: DistributedLock;
  private onInactive: (id: string) => void;
  private opts: CycleOptions;

  constructor(
    instanceId: string,
    intervalMs: number,
    lock: DistributedLock,
    onInactive: (id: string) => void,
    opts: CycleOptions = {}
  ) {
    this.instanceId = instanceId;
    this.intervalMs = intervalMs;
    this.lock = lock;
    this.onInactive = onInactive;
    this.opts = opts;
  }

  start(initialDelayMs = 0): void {
    this.schedule(initialDelayMs);
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private schedule(delayMs: number): void {
    if (this.stopped) return;
    this.timer = setTimeout(() => void this.tick(), delayMs);
    this.timer.unref?.();
  }

  private async tick(): Promise<void> {
    if (this.stopped || this.running) return;
    this.running = true;
    let nextDelay = this.intervalMs;
    try {
      const lockKey = `hipe:crowdsec:lock:${this.instanceId}`;
      const token = await this.lock.acquire(lockKey, Math.max(this.intervalMs * 3, 60_000));
      if (token === null) {
        // Another replica handles this instance; try again later.
      } else {
        try {
          const outcome = await runInstanceCycle(this.instanceId, this.state, this.opts);
          if (outcome.status === 'inactive') {
            this.stopped = true;
            this.onInactive(this.instanceId);
            return;
          }
          if (outcome.status === 'error') {
            this.failures += 1;
            nextDelay = Math.min(this.intervalMs * 2 ** Math.min(this.failures, 6), MAX_BACKOFF_MS);
          } else {
            this.failures = 0;
          }
        } finally {
          await this.lock.release(lockKey, token);
        }
      }
    } catch (err) {
      logger.error(
        { instanceId: this.instanceId, error: String(err), event: 'crowdsec_sync_worker_error' },
        'Unexpected CrowdSec worker error'
      );
      this.failures += 1;
      nextDelay = Math.min(this.intervalMs * 2 ** Math.min(this.failures, 6), MAX_BACKOFF_MS);
    } finally {
      this.running = false;
      // ±10 % jitter: keeps several instances from polling the LAPI at the same moment.
      this.schedule(Math.round(nextDelay * (0.9 + Math.random() * 0.2)));
    }
  }
}

// --- Supervisor: starts / stops / restarts the workers on the fly ------------------------------------------------

export interface SupervisorHandle {
  stop(): void;
  reconcile(): Promise<void>;
  workerIds(): string[];
}

export function startCrowdSecSync(
  options: { superviseEveryMs?: number; lock?: DistributedLock; cycle?: CycleOptions } = {}
): SupervisorHandle {
  const lock = options.lock ?? createRedisLock();
  const superviseEveryMs = options.superviseEveryMs ?? 15_000;
  const workers = new Map<string, { worker: InstanceWorker; fingerprint: string }>();
  let stopped = false;
  let timer: NodeJS.Timeout | null = null;

  async function reconcile(): Promise<void> {
    const active = await CrowdSecInstanceModel.find({ active: true })
      .select('_id updatedAt pollIntervalSeconds')
      .lean();
    const wanted = new Map<string, { fingerprint: string; intervalMs: number }>();
    for (const inst of active) {
      wanted.set(String(inst._id), {
        // Any configuration change (updatedAt) restarts the worker, with a full state.
        fingerprint: `${inst.updatedAt?.getTime() ?? 0}:${inst.pollIntervalSeconds}`,
        intervalMs: inst.pollIntervalSeconds * 1000,
      });
    }

    for (const [id, entry] of workers) {
      const w = wanted.get(id);
      if (!w || w.fingerprint !== entry.fingerprint) {
        entry.worker.stop();
        workers.delete(id);
        logger.info({ instanceId: id, event: 'crowdsec_sync_worker_stopped' }, 'CrowdSec worker stopped');
      }
    }
    for (const [id, w] of wanted) {
      if (workers.has(id)) continue;
      const worker = new InstanceWorker(
        id,
        w.intervalMs,
        lock,
        (instanceId) => workers.delete(instanceId),
        options.cycle
      );
      workers.set(id, { worker, fingerprint: w.fingerprint });
      worker.start(0);
      logger.info(
        { instanceId: id, intervalSeconds: w.intervalMs / 1000, event: 'crowdsec_sync_worker_started' },
        'CrowdSec worker started'
      );
    }
  }

  const loop = async () => {
    if (stopped) return;
    try {
      await reconcile();
    } catch (err) {
      logger.error({ error: String(err), event: 'crowdsec_sync_supervisor_error' }, 'CrowdSec supervisor error');
    }
    if (!stopped) {
      timer = setTimeout(() => void loop(), superviseEveryMs);
      timer.unref?.();
    }
  };
  void loop();

  return {
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      for (const { worker } of workers.values()) worker.stop();
      workers.clear();
    },
    reconcile,
    workerIds: () => [...workers.keys()],
  };
}

// Immediate full synchronisation of an instance (manual action). Uses a new state: the result is that of a
// full reconciliation. The instance must be active.
export async function runInstanceSyncNow(instanceId: string, opts: CycleOptions = {}): Promise<CycleOutcome> {
  return runInstanceCycle(instanceId, newWorkerState(), opts);
}
