import { API_BASE_PATH, isOneOf, PERMISSIONS, type Permission } from '@hipe/shared/constants.ts';
import { type NextFunction, type Request, type RequestHandler, type Response, Router } from 'express';
import type { z } from 'zod';
import { AppError, type FieldIssue } from '../errors.ts';
import { authorize } from '../middleware/auth.ts';

// One declaration per route: HTTP method and path, access level, request schemas (validated with zod), documented
// responses and the handler. The same declarations generate the OpenAPI document (http/openapi.ts), so the
// documentation cannot drift from what the route actually accepts.

export type HttpMethod = 'get' | 'post' | 'put' | 'patch' | 'delete';

// public: no credential. urlToken: secret in the URL path, checked by the route itself (clients that cannot send
// headers). authenticated: any signed-in caller. A permission: the caller must be authenticated and hold it
// (middleware/auth.ts).
export type Access = 'public' | 'urlToken' | 'authenticated' | Permission;

// A router's default access: one for every route, or one for reads (GET) and one for changes.
export type DefaultAccess = Access | { read: Access; write: Access };

export function isPermission(access: Access): access is Permission {
  return isOneOf(PERMISSIONS, access);
}

// Whether the route needs an authenticated caller.
export function isProtected(access: Access): access is 'authenticated' | Permission {
  return access === 'authenticated' || isPermission(access);
}

export interface ResponseDoc {
  description: string;
  schema?: z.ZodType;
  contentType?: string; // application/json by default
}

type Schema = z.ZodType | undefined;
type Parsed<S extends Schema> = S extends z.ZodType ? z.output<S> : undefined;

export interface RouteInput<B extends Schema, Q extends Schema, P extends Schema> {
  body: Parsed<B>;
  query: Parsed<Q>;
  params: Parsed<P>;
}

export interface RouteSpec<B extends Schema = Schema, Q extends Schema = Schema, P extends Schema = Schema> {
  method: HttpMethod;
  path: string; // Express syntax, relative to the router's base path: "/", "/:id", "/lookup/:ip"
  summary: string;
  description?: string;
  tags?: string[]; // defaults to the router's
  access?: Access; // defaults to the router's
  body?: B;
  query?: Q;
  params?: P;
  responses: Record<number, ResponseDoc>;
  middleware?: RequestHandler[]; // run before validation (e.g. rate limiting)
  // The schemas are documented but not applied: the handler validates them itself, in its own order (e.g. a secret
  // in the path must be checked before anything that could reveal that the route exists).
  manualValidation?: boolean;
  handler: (input: RouteInput<B, Q, P>, req: Request, res: Response) => unknown | Promise<unknown>;
}

export interface RegisteredRoute extends RouteSpec {
  fullPath: string; // base path + path, relative to API_BASE_PATH, Express syntax
  access: Access;
  tags: string[];
}

function issuesOf(location: 'body' | 'query' | 'params', error: z.ZodError): FieldIssue[] {
  return error.issues.map((issue) => ({
    path: [location, ...issue.path.map(String)].join('.'),
    message: issue.message,
  }));
}

export class ApiRouter {
  readonly router = Router();
  readonly routes: RegisteredRoute[] = [];
  readonly basePath: string; // relative to API_BASE_PATH
  readonly mountPath: string; // where app.ts mounts the router
  private readonly access: DefaultAccess;
  private readonly tags: string[];

  constructor(basePath: string, defaults: { access: DefaultAccess; tags: string[] }) {
    this.basePath = basePath;
    this.mountPath = `${API_BASE_PATH}${basePath}`;
    this.access = defaults.access;
    this.tags = defaults.tags;
  }

  add<B extends Schema = undefined, Q extends Schema = undefined, P extends Schema = undefined>(
    spec: RouteSpec<B, Q, P>
  ): this {
    const registered: RegisteredRoute = {
      ...(spec as unknown as RouteSpec),
      fullPath: `${this.basePath}${spec.path === '/' ? '' : spec.path}` || '/',
      access: spec.access ?? this.defaultAccess(spec.method),
      tags: spec.tags ?? this.tags,
    };
    this.routes.push(registered);

    const run = async (req: Request, res: Response, next: NextFunction) => {
      try {
        const issues: FieldIssue[] = [];
        const parse = <S extends Schema>(schema: S, value: unknown, location: 'body' | 'query' | 'params') => {
          if (!schema || spec.manualValidation) return undefined as Parsed<S>;
          const result = schema.safeParse(value);
          if (!result.success) {
            issues.push(...issuesOf(location, result.error));
            return undefined as Parsed<S>;
          }
          return result.data as Parsed<S>;
        };
        const input = {
          params: parse(spec.params, req.params, 'params'),
          query: parse(spec.query, req.query, 'query'),
          body: parse(spec.body, req.body ?? {}, 'body'),
        } as RouteInput<B, Q, P>;
        if (issues.length > 0) {
          throw new AppError(400, 'request.validation_failed', `${issues[0].path}: ${issues[0].message}`, {
            errors: issues,
          });
        }
        await spec.handler(input, req, res);
      } catch (err) {
        next(err);
      }
    };

    const access = registered.access;
    const guard = isProtected(access) ? [authorize(access === 'authenticated' ? null : access)] : [];
    this.router[spec.method](spec.path, ...guard, ...(spec.middleware ?? []), run);
    return this;
  }

  private defaultAccess(method: HttpMethod): Access {
    if (typeof this.access === 'string') return this.access;
    return method === 'get' ? this.access.read : this.access.write;
  }
}
