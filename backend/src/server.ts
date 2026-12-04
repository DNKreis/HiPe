import { ConfigError, getConfig } from './config/env.ts';

// Entry point. The configuration is validated before anything else is loaded (the logger, Redis and the app all read
// it at import time), so a misconfiguration ends with a readable list of problems instead of a stack trace.
try {
  getConfig();
} catch (err) {
  if (!(err instanceof ConfigError)) throw err;
  console.error(`HiPe cannot start. ${err.message}`);
  process.exit(1);
}

await import('./start.ts');
