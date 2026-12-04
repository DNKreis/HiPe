import mongoose from 'mongoose';
import client from 'prom-client';
import { CrowdSecInstanceModel } from '../models/crowdSecInstance.model.ts';
import { isVaultAvailable } from '../services/secrets/vault.service.ts';
import { logger } from './logger.ts';
import { registry } from './metrics.ts';

// CrowdSec connector metrics. The `instance` label is the instance name (cardinality bounded by the
// configuration). No IP, no decision value and no secret ever appears in the labels.

export const crowdsecSyncRuns = new client.Counter({
  name: 'hipe_crowdsec_sync_runs_total',
  help: 'CrowdSec synchronisation cycles per instance, outcome (ok|failed) and mode (full|delta)',
  labelNames: ['instance', 'outcome', 'mode'] as const,
  registers: [registry],
});

export const crowdsecSyncErrors = new client.Counter({
  name: 'hipe_crowdsec_sync_errors_total',
  help: 'CrowdSec synchronisation failures per instance and error code (auth_failed, timeout, blocked_address…)',
  labelNames: ['instance', 'code'] as const,
  registers: [registry],
});

export const crowdsecSyncEntries = new client.Counter({
  name: 'hipe_crowdsec_sync_entries_total',
  help:
    'Decisions handled by the synchronisation (kind: received|created|refreshed|removed|whitelist_deleted|' +
    'whitelist_pending|skipped_filtered|skipped_manual|skipped_covered|skipped_capped)',
  labelNames: ['instance', 'kind'] as const,
  registers: [registry],
});

export const crowdsecLastSuccess = new client.Gauge({
  name: 'hipe_crowdsec_sync_last_success_timestamp_seconds',
  help: 'Timestamp of the last successful CrowdSec synchronisation, per instance',
  labelNames: ['instance'] as const,
  registers: [registry],
});

export const crowdsecActions = new client.Counter({
  name: 'hipe_crowdsec_actions_total',
  help:
    'CrowdSec control actions (action: ban|unblock|allowlist_add|allowlist_remove|allowlist_create; ' +
    'outcome: complete|partial)',
  labelNames: ['action', 'outcome'] as const,
  registers: [registry],
});

// Gauges computed at scrape time, with a short cache so that close scrapes do not multiply the reads.
let stateCache: { at: number; rows: Array<{ name: string; active: boolean; reachable: boolean | null }> } | null = null;
const STATE_CACHE_MS = 10_000;

async function loadInstanceStates() {
  if (!stateCache || Date.now() - stateCache.at > STATE_CACHE_MS) {
    const docs = await CrowdSecInstanceModel.find().select('name active lapiReachable').lean();
    stateCache = {
      at: Date.now(),
      rows: docs.map((d) => ({ name: d.name, active: Boolean(d.active), reachable: d.lapiReachable ?? null })),
    };
  }
  return stateCache.rows;
}

new client.Gauge({
  name: 'hipe_crowdsec_instances',
  help: 'Configured CrowdSec instances, per state (active|inactive)',
  labelNames: ['state'] as const,
  registers: [registry],
  async collect() {
    if (mongoose.connection.readyState !== 1) return;
    try {
      const rows = await loadInstanceStates();
      this.reset();
      this.set({ state: 'active' }, rows.filter((r) => r.active).length);
      this.set({ state: 'inactive' }, rows.filter((r) => !r.active).length);
    } catch (err) {
      logger.warn(
        { event: 'metrics_collect_failed', metric: 'hipe_crowdsec_instances', err },
        'Cannot read the instances'
      );
    }
  },
});

new client.Gauge({
  name: 'hipe_crowdsec_lapi_reachable',
  help: 'LAPI reachable (1) or not (0) at the last check, per active instance',
  labelNames: ['instance'] as const,
  registers: [registry],
  async collect() {
    if (mongoose.connection.readyState !== 1) return;
    try {
      const rows = await loadInstanceStates();
      this.reset();
      for (const r of rows) {
        if (r.active && r.reachable !== null) this.set({ instance: r.name }, r.reachable ? 1 : 0);
      }
    } catch (err) {
      logger.warn(
        { event: 'metrics_collect_failed', metric: 'hipe_crowdsec_lapi_reachable', err },
        'Cannot read the instances'
      );
    }
  },
});

new client.Gauge({
  name: 'hipe_secret_vault_available',
  help: 'Secret vault unlocked (1) or locked (0)',
  registers: [registry],
  collect() {
    this.set(isVaultAvailable() ? 1 : 0);
  },
});

// Adds the outcome of a successful cycle to the counters.
export function recordSyncSuccess(
  instance: string,
  summary: {
    mode: string;
    received: number;
    created: number;
    refreshed: number;
    removed: number;
    skippedFiltered: number;
    skippedManual: number;
    skippedCovered: number;
    skippedCapped: number;
    whitelistedDeleted: number;
    whitelistedPending: number;
  }
): void {
  crowdsecSyncRuns.inc({ instance, outcome: 'ok', mode: summary.mode });
  crowdsecLastSuccess.set({ instance }, Date.now() / 1000);
  const kinds: Record<string, number> = {
    received: summary.received,
    created: summary.created,
    refreshed: summary.refreshed,
    removed: summary.removed,
    whitelist_deleted: summary.whitelistedDeleted,
    whitelist_pending: summary.whitelistedPending,
    skipped_filtered: summary.skippedFiltered,
    skipped_manual: summary.skippedManual,
    skipped_covered: summary.skippedCovered,
    skipped_capped: summary.skippedCapped,
  };
  for (const [kind, value] of Object.entries(kinds)) {
    if (value > 0) crowdsecSyncEntries.inc({ instance, kind }, value);
  }
}

export function recordSyncFailure(instance: string, code: string): void {
  crowdsecSyncRuns.inc({ instance, outcome: 'failed', mode: 'unknown' });
  crowdsecSyncErrors.inc({ instance, code });
}
