import type { Server } from 'node:http';
import mongoose from 'mongoose';
import app from './app.ts';
import { getConfig } from './config/env.ts';
import { logger } from './config/logger.ts';
import redis from './config/redis.ts';
import { followScheduleSettings, scheduler } from './jobs/index.ts';
import { runMigrations } from './migrations/index.ts';
import { AppSettingModel } from './models/appSetting.model.ts';
import { AuditEventModel } from './models/auditEvent.model.ts';
import { CredentialModel } from './models/credential.model.ts';
import { CrowdSecInstanceModel } from './models/crowdSecInstance.model.ts';
import { ForwardAuthDenialModel } from './models/forwardAuthDenial.model.ts';
import { HistoryEntryModel } from './models/history.model.ts';
import { IpEntryModel } from './models/ip.model.ts';
import { SecretKeyringModel } from './models/secretKeyring.model.ts';
import { ThreatFeedSourceModel } from './models/threatFeedSource.model.ts';
import { UserModel } from './models/user.model.ts';
import { createRedisLock } from './scheduler/lock.ts';
import { startCrowdSecSync } from './services/crowdsec/syncWorker.ts';
import { flushForwardAuthDenials } from './services/forwardAuthDenial.service.ts';
import { refreshGeoipIndex } from './services/geoip/geoipIndex.ts';
import { hasStoredSourceToken } from './services/geoip/geoipSources.service.ts';
import { startMetricsIntegration } from './services/metrics/metricsIntegration.service.ts';
import { initSecretVault } from './services/secrets/vault.service.ts';
import {
  getSetting,
  loadSettings,
  onSettingsChanged,
  startSettingsSync,
  stopSettingsSync,
} from './services/settings.service.ts';
import { prepareFirstRun } from './services/user.service.ts';

// Startup (after server.ts validated the configuration) and graceful shutdown.

const SHUTDOWN_TIMEOUT_MS = 30_000;

async function start() {
  const { mongoUri, port } = getConfig();
  await mongoose.connect(mongoUri);
  // Indexes are built before accepting traffic.
  await Promise.all(
    [
      IpEntryModel,
      HistoryEntryModel,
      CredentialModel,
      UserModel,
      ThreatFeedSourceModel,
      CrowdSecInstanceModel,
      SecretKeyringModel,
      AppSettingModel,
      AuditEventModel,
      ForwardAuthDenialModel,
    ].map((model) => model.init())
  );

  await runMigrations(createRedisLock());

  // In-app settings: applied at once when changed, here or on another replica.
  onSettingsChanged(() => {
    logger.level = getSetting('observability.logLevel');
  });
  followScheduleSettings();
  await loadSettings();
  await startSettingsSync();

  // The secret vault is optional while no credential is stored. Once credentials exist, the passphrase is required
  // and must be right, otherwise startup is refused (no silent fallback).
  const instancesWithSecrets = await CrowdSecInstanceModel.countDocuments({
    $or: [{ 'credentials.machineId': { $ne: null } }, { 'credentials.bouncerKey': { $ne: null } }],
  });
  await initSecretVault({ requireVault: instancesWithSecrets > 0 || (await hasStoredSourceToken()) });
  await prepareFirstRun();
  logger.info({ event: 'mongo_ready' }, 'MongoDB connected, indexes synchronised');

  if (getConfig().trustedProxies.length === 0) {
    logger.warn(
      { event: 'no_trusted_proxy' },
      'No trusted proxy (HIPE_TRUSTED_PROXIES): forward-auth sees the connection address, X-Forwarded-For is ignored'
    );
  }

  scheduler.start();
  void refreshGeoipIndex(); // flags of the lists: built in the background, rows show none meanwhile
  const crowdsec = startCrowdSecSync(); // no active instance: no worker, no network call
  const metrics = startMetricsIntegration(); // disabled by default: no port opened until an admin enables it

  const server: Server = app.listen(port, () => {
    logger.info({ event: 'server_started', port }, `HiPe listening on port ${port}`);
  });

  let shuttingDown = false;
  async function shutdown(signal: string) {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ event: 'shutdown_started', signal }, `${signal} received: shutting down`);

    const forced = setTimeout(() => {
      logger.error({ event: 'shutdown_timeout' }, 'Graceful shutdown timed out: exiting');
      process.exit(1);
    }, SHUTDOWN_TIMEOUT_MS + 5_000);
    forced.unref();

    try {
      // Stop accepting requests; requests in flight finish.
      const httpClosed = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeIdleConnections();
      crowdsec.stop();
      await stopSettingsSync();
      await Promise.all([httpClosed, scheduler.stop(SHUTDOWN_TIMEOUT_MS), metrics.stop()]);
      await flushForwardAuthDenials(); // refusals gathered since the last write
      await mongoose.disconnect();
      await redis.quit().catch(() => redis.disconnect());
      logger.info({ event: 'shutdown_done' }, 'Shutdown complete');
      process.exit(0);
    } catch (err) {
      logger.error({ event: 'shutdown_failed', err }, 'Shutdown failed');
      process.exit(1);
    }
  }
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));
}

start().catch((err) => {
  logger.fatal({ event: 'startup_failed', err }, 'Startup failed');
  process.exit(1);
});
