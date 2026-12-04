import http from 'node:http';
import { registry } from '../../config/metrics.ts';
import { AppSettingModel } from '../../models/appSetting.model.ts';
// Registers the CrowdSec connector metrics in the registry: a scrape shows them even when no instance has run
// in this process yet.
import '../../config/crowdsecMetrics.ts';
import type { MetricsConfig, MetricsStatus } from '@hipe/shared/types/metrics.types.ts';
import type { Actor } from '../../auth/actor.ts';
import { getConfig } from '../../config/env.ts';
import { logger } from '../../config/logger.ts';
import { AppError } from '../../errors.ts';
import { recordAudit } from '../audit.service.ts';
import { countUsableCredentials, findUsableCredential } from '../credential.service.ts';

// Prometheus export: the metrics are served on a port SEPARATE from the application port, to the bearer of an API
// credential with the metrics:scrape scope, and switched on and off at runtime from the UI (setting in the
// database). Off by default.
//
//  - HIPE_METRICS_PORT=0 (environment) locks the export off;
//  - several replicas: each one follows the stored setting (periodic reconciliation).

const CONFIG_KEY = 'metrics.config';
const DEFAULT_PORT = 9102;
const RECONCILE_EVERY_MS = 15_000;
const MIN_PORT = 1024;

export type { MetricsConfig, MetricsStatus };

// --- Settings ----------------------------------------------------------------------------------------------

// HIPE_METRICS_PORT=0: export locked off by the operator.
function envPort(): number | null {
  const { metricsPort } = getConfig();
  return metricsPort > 0 ? metricsPort : null;
}

export function isLockedByOperator(): boolean {
  return envPort() === null;
}

async function readSetting<T>(key: string): Promise<T | null> {
  const doc = await AppSettingModel.findOne({ key }).lean();
  return (doc?.value as T | undefined) ?? null;
}

async function writeSetting(key: string, value: unknown, actor: Actor): Promise<void> {
  await AppSettingModel.updateOne({ key }, { $set: { value, updatedBy: actor.name } }, { upsert: true });
}

export async function getMetricsConfig(): Promise<MetricsConfig> {
  const stored = await readSetting<Partial<MetricsConfig>>(CONFIG_KEY);
  return {
    enabled: stored?.enabled === true,
    port: typeof stored?.port === 'number' && Number.isInteger(stored.port) ? stored.port : (envPort() ?? DEFAULT_PORT),
  };
}

export function extractBearer(header: string | undefined): string | null {
  if (!header) return null;
  const match = /^Bearer\s+(\S+)\s*$/i.exec(header);
  return match ? match[1] : null;
}

// --- Serveur HTTP -------------------------------------------------------------------------------------------

interface RuntimeState {
  server: http.Server | null;
  port: number | null;
  startedAt: Date | null;
  lastScrapeAt: Date | null;
  scrapeCount: number;
  error: MetricsStatus['runtime']['error'];
  lastLoggedError: string | null;
}

const runtime: RuntimeState = {
  server: null,
  port: null,
  startedAt: null,
  lastScrapeAt: null,
  scrapeCount: 0,
  error: null,
  lastLoggedError: null,
};

// Reusable HTTP listener (also for the smoke test): `authorize` decides on access.
export function createMetricsListener(
  authorize: (bearer: string | null) => Promise<boolean>,
  onScrape?: () => void
): http.RequestListener {
  return async (req, res) => {
    const path = (req.url ?? '').split('?')[0];
    if (path !== '/metrics') {
      res.writeHead(404).end();
      return;
    }
    if (req.method !== 'GET') {
      res.writeHead(405, { Allow: 'GET' }).end();
      return;
    }
    try {
      if (!(await authorize(extractBearer(req.headers.authorization)))) {
        res.writeHead(401, { 'WWW-Authenticate': 'Bearer realm="hipe-metrics"' }).end();
        return;
      }
      const body = await registry.metrics();
      onScrape?.();
      res.writeHead(200, { 'Content-Type': registry.contentType });
      res.end(body);
    } catch (err) {
      logger.error({ event: 'metrics_error', err }, 'Cannot render the metrics');
      res.writeHead(500).end();
    }
  };
}

async function authorizeScrape(bearer: string | null): Promise<boolean> {
  if (!bearer) return false;
  const credential = await findUsableCredential(bearer);
  return credential?.scopes.includes('metrics:scrape') ?? false;
}

function closeServer(): Promise<void> {
  const server = runtime.server;
  runtime.server = null;
  runtime.port = null;
  runtime.startedAt = null;
  if (!server) return Promise.resolve();
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

function startServer(port: number): Promise<void> {
  return new Promise((resolve) => {
    const server = http.createServer(
      createMetricsListener(authorizeScrape, () => {
        runtime.lastScrapeAt = new Date();
        runtime.scrapeCount += 1;
      })
    );
    server.once('error', (err: NodeJS.ErrnoException) => {
      runtime.error = err.code === 'EADDRINUSE' ? 'port_in_use' : 'listen_failed';
      if (runtime.lastLoggedError !== runtime.error) {
        runtime.lastLoggedError = runtime.error;
        logger.error({ event: 'metrics_listen_failed', port, code: err.code }, 'Cannot open the metrics port');
      }
      resolve();
    });
    server.listen(port, () => {
      runtime.server = server;
      runtime.port = port;
      runtime.startedAt = new Date();
      runtime.error = null;
      runtime.lastLoggedError = null;
      logger.info({ event: 'metrics_listening', port }, `Metrics exposed on port ${port}`);
      resolve();
    });
  });
}

// Aligns the server state with the stored setting. Idempotent; called after every change and periodically.
let reconciling: Promise<void> | null = null;

export function reconcileMetricsServer(): Promise<void> {
  if (reconciling) return reconciling;
  reconciling = (async () => {
    try {
      const config = await getMetricsConfig();
      const wanted = !isLockedByOperator() && config.enabled && config.port >= MIN_PORT;

      if (!wanted) {
        if (runtime.server) {
          const port = runtime.port;
          await closeServer();
          logger.info({ event: 'metrics_stopped', port }, 'Metrics export stopped');
        }
        runtime.error = null;
        return;
      }
      if (runtime.server && runtime.port === config.port) return;
      if (runtime.server) await closeServer();
      await startServer(config.port);
    } finally {
      reconciling = null;
    }
  })();
  return reconciling;
}

export interface MetricsIntegrationHandle {
  stop(): Promise<void>;
}

// To call at startup, after the Mongo connection.
export function startMetricsIntegration(options: { reconcileEveryMs?: number } = {}): MetricsIntegrationHandle {
  let stopped = false;
  let timer: NodeJS.Timeout | null = null;

  const loop = async () => {
    if (stopped) return;
    try {
      await reconcileMetricsServer();
    } catch (err) {
      logger.error({ event: 'metrics_reconcile_failed', err }, 'Cannot reconcile the metrics server');
    }
    if (!stopped) {
      timer = setTimeout(() => void loop(), options.reconcileEveryMs ?? RECONCILE_EVERY_MS);
      timer.unref?.();
    }
  };
  void loop();

  return {
    async stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      await closeServer();
    },
  };
}

// --- Administration API --------------------------------------------------------------------------------------

export async function getMetricsStatus(): Promise<MetricsStatus> {
  const [config, scrapeCredentials] = await Promise.all([getMetricsConfig(), countUsableCredentials('metrics:scrape')]);
  return {
    locked: isLockedByOperator(),
    config,
    scrapeCredentials,
    runtime: {
      listening: runtime.server !== null,
      port: runtime.port,
      startedAt: runtime.startedAt?.toISOString() ?? null,
      lastScrapeAt: runtime.lastScrapeAt?.toISOString() ?? null,
      scrapeCount: runtime.scrapeCount,
      error: runtime.error,
    },
  };
}

export async function setMetricsConfig(
  input: { enabled?: boolean; port?: number },
  actor: Actor
): Promise<MetricsStatus> {
  const current = await getMetricsConfig();
  const next: MetricsConfig = {
    enabled: input.enabled ?? current.enabled,
    port: input.port ?? current.port,
  };

  if (!Number.isInteger(next.port) || next.port < MIN_PORT || next.port > 65535) {
    throw new AppError(400, 'metrics.invalid_port', `Invalid port (${MIN_PORT} to 65535)`);
  }
  const appPort = getConfig().port;
  if (next.port === appPort) {
    throw new AppError(400, 'metrics.invalid_port', 'The metrics port must differ from the application port');
  }
  if (next.enabled) {
    if (isLockedByOperator()) {
      throw new AppError(
        409,
        'metrics.locked_by_operator',
        'Export disabled by the operator (HIPE_METRICS_PORT=0): remove this variable to enable it'
      );
    }
  }

  await writeSetting(CONFIG_KEY, next, actor);
  await recordAudit(
    {
      action: 'metrics.config.update',
      targetType: 'setting',
      targetId: CONFIG_KEY,
      targetName: 'metrics',
      fields: [...(input.enabled !== undefined ? ['enabled'] : []), ...(input.port !== undefined ? ['port'] : [])],
    },
    actor
  );
  await reconcileMetricsServer();
  return getMetricsStatus();
}

// For the tests only.
export async function _resetMetricsIntegrationForTests(): Promise<void> {
  await closeServer();
  runtime.lastScrapeAt = null;
  runtime.scrapeCount = 0;
  runtime.error = null;
  runtime.lastLoggedError = null;
}
