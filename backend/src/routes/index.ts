import type { ApiRouter } from '../http/apiRouter.ts';
import auditRoutes from './audit.routes.ts';
import authRoutes from './auth.routes.ts';
import credentialRoutes from './credential.routes.ts';
import crowdsecRoutes from './crowdsec.routes.ts';
import firewallFeedRoutes from './firewallFeed.routes.ts';
import forwardAuthRoutes from './forwardAuth.routes.ts';
import forwardAuthDenialRoutes from './forwardAuthDenial.routes.ts';
import geoipRoutes from './geoip.routes.ts';
import historyRoutes from './history.routes.ts';
import ipRoutes from './ip.routes.ts';
import jobReportRoutes from './jobReport.routes.ts';
import maintenanceRoutes from './maintenance.routes.ts';
import metricsRoutes from './metrics.routes.ts';
import overviewRoutes from './overview.routes.ts';
import secretsRoutes from './secrets.routes.ts';
import settingsRoutes from './settings.routes.ts';
import threatFeedSourceRoutes from './threatFeedSource.routes.ts';
import userRoutes from './user.routes.ts';

// Every API router, in documentation order. app.ts mounts them; the OpenAPI document lists them.
export const ROUTERS: ApiRouter[] = [
  authRoutes,
  forwardAuthRoutes,
  forwardAuthDenialRoutes,
  firewallFeedRoutes,
  geoipRoutes,
  overviewRoutes,
  ipRoutes,
  historyRoutes,
  userRoutes,
  credentialRoutes,
  threatFeedSourceRoutes,
  maintenanceRoutes,
  jobReportRoutes,
  auditRoutes,
  crowdsecRoutes,
  secretsRoutes,
  settingsRoutes,
  metricsRoutes,
];
