import type { NextFunction, Request, Response } from 'express';
import mongoose from 'mongoose';
import client from 'prom-client';
import { IpEntryModel } from '../models/ip.model.ts';
import { logger } from './logger.ts';
import redis from './redis.ts';

// Dedicated registry. It is served by services/metrics/metricsIntegration.service.ts: a port SEPARATE from the
// application port, protected by a credential, switched on and off at runtime from the UI (off by default).
export const registry = new client.Registry();
client.collectDefaultMetrics({ register: registry });

const httpRequests = new client.Counter({
  name: 'hipe_http_requests_total',
  help: 'HTTP requests handled by the backend, per method, route and status',
  labelNames: ['method', 'route', 'status'] as const,
  registers: [registry],
});

const httpDuration = new client.Histogram({
  name: 'hipe_http_request_duration_seconds',
  help: 'HTTP request duration',
  labelNames: ['method', 'route'] as const,
  buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5],
  registers: [registry],
});

export const forwardAuthDecisions = new client.Counter({
  name: 'hipe_forward_auth_decisions_total',
  help: 'Forward-auth decisions (decision: allow|deny; reason: whitelist|unknown|greylist|blacklist|inactive|no_ip)',
  labelNames: ['decision', 'reason'] as const,
  registers: [registry],
});

export const lookupCache = new client.Counter({
  name: 'hipe_lookup_cache_total',
  help: 'IP lookups served by the Redis cache (hit) or by MongoDB (miss)',
  labelNames: ['result'] as const,
  registers: [registry],
});

export const threatFeedRuns = new client.Counter({
  name: 'hipe_threat_feed_sync_runs_total',
  help: 'Threat feed synchronisations per source and outcome',
  labelNames: ['source', 'outcome'] as const,
  registers: [registry],
});

export const threatFeedEntries = new client.Counter({
  name: 'hipe_threat_feed_entries_total',
  help: 'Entries handled by the feed synchronisations (created, refreshed, skipped)',
  labelNames: ['source', 'kind'] as const,
  registers: [registry],
});

export const threatFeedLastSuccess = new client.Gauge({
  name: 'hipe_threat_feed_last_success_timestamp_seconds',
  help: 'Timestamp of the last successful synchronisation, per source',
  labelNames: ['source'] as const,
  registers: [registry],
});

// Every scheduled job (see scheduler/scheduler.ts).
export const jobRuns = new client.Counter({
  name: 'hipe_job_runs_total',
  help: 'Job runs by job, trigger (schedule|manual) and outcome (ok|failed|skipped)',
  labelNames: ['job', 'trigger', 'outcome'] as const,
  registers: [registry],
});

export const jobDuration = new client.Histogram({
  name: 'hipe_job_duration_seconds',
  help: 'Duration of job runs',
  labelNames: ['job'] as const,
  buckets: [0.1, 0.5, 1, 5, 15, 60, 300, 900],
  registers: [registry],
});

export const jobLastSuccess = new client.Gauge({
  name: 'hipe_job_last_success_timestamp_seconds',
  help: 'Time of the last successful run, by job',
  labelNames: ['job'] as const,
  registers: [registry],
});

export const supernetRuns = new client.Counter({
  name: 'hipe_supernet_runs_total',
  help: 'Supernetting job runs (outcome: ok|errors|failed)',
  labelNames: ['outcome'] as const,
  registers: [registry],
});

export const supernetMerges = new client.Counter({
  name: 'hipe_supernet_merges_total',
  help: 'CIDR merges applied by the supernetting',
  registers: [registry],
});

export const supernetEntriesRemoved = new client.Counter({
  name: 'hipe_supernet_entries_removed_total',
  help: 'Entries absorbed (deleted) by the supernetting',
  registers: [registry],
});

export const supernetLastRun = new client.Gauge({
  name: 'hipe_supernet_last_run_timestamp_seconds',
  help: 'Timestamp of the last supernetting run',
  registers: [registry],
});

// Gauges computed on demand (at scrape time). The Mongo count is cached
// for a few seconds so that close scrapes do not multiply the queries.
let entriesCache: { at: number; rows: { list: string; version: number; count: number }[] } | null = null;
const ENTRIES_CACHE_MS = 15_000;

new client.Gauge({
  name: 'hipe_ip_entries',
  help: 'Active entries per list (whitelist/blacklist/greylist) and IP version',
  labelNames: ['list', 'version'] as const,
  registers: [registry],
  async collect() {
    // Without a Mongo connection a query would hang ~10 s (Mongoose buffering) and
    // time the scrape out: the gauge is simply skipped while the database is away.
    if (mongoose.connection.readyState !== 1) return;
    try {
      if (!entriesCache || Date.now() - entriesCache.at > ENTRIES_CACHE_MS) {
        const agg = await IpEntryModel.aggregate([
          { $match: { active: true } },
          { $group: { _id: { list: '$list', version: '$version' }, count: { $sum: 1 } } },
        ]);
        entriesCache = {
          at: Date.now(),
          rows: agg.map((r) => ({ list: String(r._id.list), version: Number(r._id.version), count: r.count })),
        };
      }
      this.reset();
      for (const r of entriesCache.rows) {
        this.set({ list: r.list, version: String(r.version) }, r.count);
      }
    } catch (err) {
      logger.warn({ event: 'metrics_collect_failed', metric: 'hipe_ip_entries', err }, 'Cannot count the entries');
    }
  },
});

new client.Gauge({
  name: 'hipe_dependency_up',
  help: 'Dependencies reachable (1) or not (0): mongo, redis',
  labelNames: ['dependency'] as const,
  registers: [registry],
  collect() {
    this.set({ dependency: 'mongo' }, mongoose.connection.readyState === 1 ? 1 : 0);
    this.set({ dependency: 'redis' }, redis.status === 'ready' ? 1 : 0);
  },
});

// Express middleware: counts and times each request. The `route` label is the
// route pattern (e.g. /api/v1/ips/:id), never the raw URL: bounded cardinality and
// no secret (token of /api/v1/firewall-feed/:token/...) in the metrics.
export function httpMetrics(req: Request, res: Response, next: NextFunction): void {
  const end = httpDuration.startTimer();

  // Express resets req.baseUrl to '' when an error leaves the router (responses produced by errorHandler:
  // 400, 409…), while req.route stays the one of the route reached. Without a fix these responses would be
  // labelled "/config" instead of "/api/v1/metrics/config". So the longest prefix seen during the request is
  // remembered, that is the one of the deepest router.
  let currentBase = req.baseUrl;
  let lastBase = '';
  Object.defineProperty(req, 'baseUrl', {
    configurable: true,
    enumerable: true,
    get: () => currentBase,
    set: (value: string | undefined) => {
      // Express may restore the initial value, which is undefined: never assume a string.
      currentBase = value as string;
      // When leaving a nested router Express restores the parent prefix: keep the longest one (the deepest).
      if (typeof value === 'string' && value.length > lastBase.length) lastBase = value;
    },
  });

  res.on('finish', () => {
    const route = req.route?.path ? `${lastBase || req.baseUrl}${req.route.path}` : 'unmatched';
    const labels = { method: req.method, route };
    end(labels);
    httpRequests.inc({ ...labels, status: String(res.statusCode) });
  });
  next();
}
