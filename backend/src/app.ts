import { API_BASE_PATH } from '@hipe/shared/constants.ts';
import express from 'express';
import helmet from 'helmet';
import swaggerUi from 'swagger-ui-express';
import packageJson from '../package.json' with { type: 'json' };
import { logger } from './config/logger.ts';
import { httpMetrics } from './config/metrics.ts';
import { DEFAULT_FRONTEND_DIR, frontendRouter } from './http/frontend.ts';
import { buildOpenApiDocument } from './http/openapi.ts';
import { apiNotFound, errorHandler } from './middleware/errorHandler.ts';
import { ROUTERS } from './routes/index.ts';

const openApiDocument = buildOpenApiDocument(ROUTERS, {
  title: 'HiPe API',
  version: packageJson.version,
  description:
    'IP address management (whitelist / blacklist / greylist) for firewalls, reverse proxies and CrowdSec. ' +
    'Errors are RFC 9457 problem documents with a stable `code`.',
});

const app = express();

// First: times every request (metrics are exposed on a separate port).
app.use(httpMetrics);
app.use(
  helmet({
    // Not upgrade-insecure-requests: reached over plain HTTP (a LAN address, no proxy), the web UI would ask for its
    // own files over HTTPS and never load. HTTPS is the reverse proxy's job (HIPE_PUBLIC_URL).
    contentSecurityPolicy: { directives: { upgradeInsecureRequests: null } },
  })
);
app.use(express.json());

// Public health check (Docker / monitoring).
app.get('/health', (_req, res) => res.json({ success: true, status: 'ok' }));

// Public API documentation, generated from the route declarations.
app.get(`${API_BASE_PATH}/openapi.json`, (_req, res) => res.json(openApiDocument));
app.use(`${API_BASE_PATH}/docs`, swaggerUi.serve, swaggerUi.setup(openApiDocument));

// Each route checks its own access (ApiRouter).
for (const api of ROUTERS) {
  app.use(api.mountPath, api.router);
}

// Unknown API routes (any version) get a problem response, never the web UI.
app.use('/api', apiNotFound);

// The web UI, from the same origin as the API (no CORS, the session cookie just works).
const frontend = frontendRouter();
if (frontend) {
  app.use(frontend);
} else {
  logger.info({ event: 'frontend_absent', dir: DEFAULT_FRONTEND_DIR }, 'No web UI build found: serving the API only');
}

// Last: every error as an RFC 9457 problem.
app.use(errorHandler);

export default app;
