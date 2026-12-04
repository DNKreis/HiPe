import { readFileSync } from 'node:fs';
import path from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// The version shown at the bottom of the app: the one of this package, bumped with every release.
const { version } = JSON.parse(readFileSync(path.resolve(import.meta.dirname, 'package.json'), 'utf-8')) as {
  version: string;
};

export default defineConfig({
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  resolve: {
    // The shared workspace sits next to the frontend (repository and image build layouts alike).
    alias: { '@hipe/shared': path.resolve(import.meta.dirname, '../shared') },
    // One copy of zod, from the frontend, for the shared schemas too (the Docker build has no shared/node_modules).
    dedupe: ['zod'],
  },
  build: {
    rolldownOptions: {
      output: {
        // Dependencies in their own long-lived chunks: a HiPe release does not invalidate them in browser caches.
        codeSplitting: {
          groups: [
            { name: 'react', test: /node_modules[\\/](react|react-dom|scheduler|react-router)[\\/]/, priority: 3 },
            { name: 'ui', test: /node_modules[\\/](@base-ui|@floating-ui|lucide-react)[\\/]/, priority: 2 },
            { name: 'vendor', test: /node_modules[\\/]/, priority: 1 },
          ],
        },
      },
    },
  },
  server: {
    port: 5173,
    // The frontend, the shared workspace and the hoisted dependencies only.
    fs: {
      allow: [
        import.meta.dirname,
        path.resolve(import.meta.dirname, '../shared'),
        path.resolve(import.meta.dirname, '../node_modules'), // workspace dependencies hoisted to the root
      ],
    },
    proxy: {
      // HIPE_DEV_API: backend address, when it is not `npm run dev:backend` on this machine.
      // The Host header is kept: the backend compares it with Origin to refuse cross-site changes.
      '/api': { target: process.env.HIPE_DEV_API ?? 'http://localhost:3000' },
    },
  },
});
