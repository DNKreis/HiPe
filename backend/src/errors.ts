import type { Response } from 'express';

// Expected errors (4xx, and 5xx that describe a known situation) carry a stable, machine-readable `code` (dotted,
// snake_case: "ip.duplicate", "vault.unavailable"…) and an English `detail` for humans. Clients branch on `code`;
// the UI translates it. Anything else is a bug and surfaces as a generic 500.
//
// Responses follow RFC 9457 (application/problem+json):
//   { "type": "about:blank", "title": "Conflict", "status": 409, "detail": "…", "code": "ip.duplicate" }
// plus optional members: `errors` (field-level validation issues) and error-specific extensions.

export interface FieldIssue {
  path: string; // dotted path in the request: "body.changes.list", "query.limit", "params.id"
  message: string;
}

export type ProblemExtensions = Record<string, unknown> & { errors?: FieldIssue[] };

export class AppError extends Error {
  status: number;
  code: string;
  extensions: ProblemExtensions;

  constructor(status: number, code: string, detail: string, extensions: ProblemExtensions = {}) {
    super(detail);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    this.extensions = extensions;
  }
}

const TITLES: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  409: 'Conflict',
  413: 'Content Too Large',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
};

export function sendProblem(
  res: Response,
  status: number,
  code: string,
  detail: string,
  extensions: ProblemExtensions = {}
): void {
  res
    .status(status)
    .type('application/problem+json')
    .json({ ...extensions, type: 'about:blank', title: TITLES[status] ?? 'Error', status, detail, code });
}

export function sendAppError(res: Response, err: AppError): void {
  sendProblem(res, err.status, err.code, err.message, err.extensions);
}

// MongoDB duplicate key error (unique index), from a driver or Mongoose call.
export function isDuplicateKey(err: unknown): boolean {
  return (err as { code?: number } | null)?.code === 11000;
}
