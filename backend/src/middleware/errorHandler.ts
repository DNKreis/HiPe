import type { NextFunction, Request, Response } from 'express';
import { logger } from '../config/logger.ts';
import { AppError, sendAppError, sendProblem } from '../errors.ts';

// Some routes carry a credential in the URL path (firewall feed, GeoIP lists for firewalls that cannot send headers):
// it never reaches the logs.
export function redactPath(path: string): string {
  return path
    .replace(/(\/firewall-feed\/)[^/]+(?=\/[^/]+\/?$)/, '$1[token]')
    .replace(/(\/geoip\/t\/)[^/]+/, '$1[token]');
}

// Must be registered last: turns every error raised by a route into an RFC 9457 problem response.
export function errorHandler(err: unknown, req: Request, res: Response, _next: NextFunction) {
  if (err instanceof AppError) {
    return sendAppError(res, err);
  }

  if (err instanceof Error) {
    // Mongoose schema validation (e.g. an enum value) and malformed ObjectIds.
    if (err.name === 'ValidationError') {
      return sendProblem(res, 400, 'request.validation_failed', err.message);
    }
    if (err.name === 'CastError') {
      return sendProblem(res, 400, 'request.validation_failed', 'Malformed identifier');
    }

    // body-parser errors carry a `type`.
    const type = (err as Error & { type?: string }).type;
    if (type === 'entity.parse.failed') {
      return sendProblem(res, 400, 'request.malformed_json', 'The request body is not valid JSON');
    }
    if (type === 'entity.too.large') {
      return sendProblem(res, 413, 'request.too_large', 'The request body is too large');
    }
  }

  logger.error(
    { event: 'unhandled_error', method: req.method, path: redactPath(req.originalUrl.split('?')[0]), err },
    'Unhandled error'
  );
  return sendProblem(res, 500, 'internal_error', 'Internal server error');
}

// Unknown API route: a problem response instead of Express' default HTML page.
export function apiNotFound(req: Request, res: Response) {
  sendProblem(res, 404, 'route.not_found', `No route for ${req.method} ${req.baseUrl}${req.path}`);
}
