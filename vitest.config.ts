import { defineConfig } from 'vitest/config';

// Backend configuration is validated on first access (backend/src/config/env.ts): tests get a complete, inert
// default environment. Files that need real services override these values before importing the app.
const backendEnv = {
  HIPE_MONGO_URI: 'mongodb://127.0.0.1:1/unused',
  HIPE_REDIS_URL: 'redis://127.0.0.1:1',
  HIPE_ROOT_API_KEY: 'vitest-default-root-key-0123456789',
  HIPE_LOG_LEVEL: 'silent',
};

export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: 'shared',
          environment: 'node',
          include: ['shared/**/*.test.ts'],
        },
      },
      {
        test: {
          name: 'frontend',
          environment: 'node',
          include: ['frontend/src/**/*.test.ts'],
        },
      },
      {
        test: {
          name: 'relay',
          environment: 'node',
          include: ['crowdsec-relay/src/**/*.test.ts'],
        },
      },
      {
        test: {
          name: 'backend',
          environment: 'node',
          include: ['backend/src/**/*.test.ts'],
          exclude: ['backend/src/**/*.integration.test.ts'],
          env: backendEnv,
          // Some unit tests import the whole Express app: a cold import (fresh checkout, CI) can exceed the default 10 s.
          hookTimeout: 60_000,
        },
      },
      {
        // Real MongoDB + Redis, started once for the whole run (see backend/test/containers.ts).
        // Files run one after another: they share the two services.
        test: {
          name: 'integration',
          environment: 'node',
          include: ['backend/src/**/*.integration.test.ts', 'backend/test/**/*.integration.test.ts'],
          globalSetup: ['backend/test/containers.ts'],
          env: backendEnv,
          fileParallelism: false,
          testTimeout: 30_000,
          hookTimeout: 120_000,
        },
      },
    ],
  },
});
