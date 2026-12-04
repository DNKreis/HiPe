import pino, { type LoggerOptions } from 'pino';
import { getConfig } from './env.ts';

// Errors are logged by their type, message, code and stack only: some carry what they were about (a MongoDB bulk
// write error holds every document of the batch, an HTTP client error the request), which must not reach the logs.
const MAX_ERROR_MESSAGE = 2000;
export function serializeError(err: unknown): Record<string, unknown> {
  if (!(err instanceof Error)) return { message: String(err).slice(0, MAX_ERROR_MESSAGE) };
  const code = (err as Error & { code?: unknown }).code;
  return {
    type: err.name,
    message: err.message.slice(0, MAX_ERROR_MESSAGE),
    ...(typeof code === 'string' || typeof code === 'number' ? { code } : {}),
    stack: err.stack,
    ...(err.cause !== undefined ? { cause: serializeError(err.cause) } : {}),
  };
}

// JSON logs, one line per event, on stdout (collected by any log shipper).
// Level through HIPE_LOG_LEVEL (info by default; debug also traces the allowed requests).
// Convention: a stable snake_case `event` field for domain events
// (e.g. forward_auth_deny, threat_feed_sync, supernet_run), details in separate
// fields, the human message in `msg`. Keys and tokens are never logged:
// the redaction below is a safety net in case a request object gets passed.
// Exported so that a test can build the same logger on a stream it captures.
export const loggerOptions: LoggerOptions = {
  // The observability.logLevel setting replaces it once the settings are loaded (services/settings.service.ts).
  level: (getConfig().settingOverrides['observability.logLevel'] as string | undefined) ?? 'info',
  base: { service: 'hipe-backend' },
  timestamp: pino.stdTimeFunctions.isoTime,
  formatters: {
    level: (label) => ({ level: label }),
  },
  serializers: { err: serializeError },
  redact: {
    paths: ['req.headers.authorization', 'req.headers["x-api-key"]', 'req.headers.cookie', '*.apiKey', '*.token'],
    censor: '<redacted>',
  },
};

export const logger = pino(loggerOptions);
