import { existsSync } from 'node:fs';
import path from 'node:path';
import express, { type Router } from 'express';

// Where the image puts the built web UI (`npm run build --workspace=frontend` gives the same layout locally).
export const DEFAULT_FRONTEND_DIR = path.resolve(import.meta.dirname, '../../../frontend/dist');

// Serves the built web UI: hashed bundles cached for good, every other path answered with index.html so the
// client-side router handles it. Null when the directory holds no build (development runs Vite instead).
export function frontendRouter(dir: string = DEFAULT_FRONTEND_DIR): Router | null {
  const indexFile = path.join(dir, 'index.html');
  if (!existsSync(indexFile)) return null;

  const router = express.Router();
  router.use(
    express.static(dir, {
      index: false,
      setHeaders(res, filePath) {
        // Vite fingerprints everything under assets/: a new build means new file names.
        const immutable = path.relative(dir, filePath).split(path.sep)[0] === 'assets';
        res.setHeader('Cache-Control', immutable ? 'public, max-age=31536000, immutable' : 'no-cache');
      },
    })
  );
  // A missing bundle stays a 404: an HTML page in its place would only break the browser further.
  router.use('/assets', (_req, res) => {
    res.status(404).end();
  });
  router.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next();
    res.sendFile(indexFile, { headers: { 'Cache-Control': 'no-cache' } });
  });
  return router;
}
