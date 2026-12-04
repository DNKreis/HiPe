import { API_BASE_PATH } from '@hipe/shared/constants.ts';
import { problemSchema } from '@hipe/shared/schemas/common.ts';
import { z } from 'zod';
import { type ApiRouter, isPermission, isProtected, type RegisteredRoute, type ResponseDoc } from './apiRouter.ts';

// Builds the OpenAPI 3.1 document from the routes declared with ApiRouter. OpenAPI 3.1 schemas are JSON Schema
// 2020-12, which zod generates natively; schemas registered with `.meta({ id })` become #/components/schemas/<id>.

type JsonSchema = Record<string, unknown>;

const COMPONENT_REF = '#/components/schemas/';

function security(route: RegisteredRoute): Array<Record<string, string[]>> {
  return isProtected(route.access) ? [{ BearerAuth: [] }, { ApiKeyAuth: [] }, { SessionCookie: [] }] : [];
}

function accessNote(route: RegisteredRoute): string | null {
  if (isPermission(route.access)) return `Requires the \`${route.access}\` permission.`;
  if (route.access === 'authenticated') return 'Requires authentication.';
  if (route.access === 'urlToken') return 'Authenticated by the secret token in the URL path.';
  return null;
}

class SchemaConverter {
  readonly components: Record<string, JsonSchema> = {};

  // Converts one schema; named sub-schemas are hoisted into the components and referenced.
  convert(schema: z.ZodType, io: 'input' | 'output'): JsonSchema {
    const json = z.toJSONSchema(schema, { target: 'draft-2020-12', io, unrepresentable: 'any' }) as JsonSchema;
    const { $schema: _ignored, $defs, ...rest } = json as JsonSchema & { $defs?: Record<string, JsonSchema> };
    for (const [id, def] of Object.entries($defs ?? {})) {
      this.components[id] ??= this.rewriteRefs(def) as JsonSchema;
    }
    const id = z.globalRegistry.get(schema)?.id;
    if (id) {
      this.components[id] ??= this.rewriteRefs(rest) as JsonSchema;
      return { $ref: `${COMPONENT_REF}${id}` };
    }
    return this.rewriteRefs(rest) as JsonSchema;
  }

  private rewriteRefs(value: unknown): unknown {
    if (Array.isArray(value)) return value.map((v) => this.rewriteRefs(v));
    if (value && typeof value === 'object') {
      return Object.fromEntries(
        Object.entries(value).map(([k, v]) => [
          k,
          k === '$ref' && typeof v === 'string' ? v.replace('#/$defs/', COMPONENT_REF) : this.rewriteRefs(v),
        ])
      );
    }
    return value;
  }
}

function openApiPath(expressPath: string): string {
  return expressPath.replace(/:(\w+)/g, '{$1}');
}

function parameters(converter: SchemaConverter, route: RegisteredRoute) {
  const out: JsonSchema[] = [];
  for (const [location, schema] of [
    ['path', route.params],
    ['query', route.query],
  ] as const) {
    if (!schema) continue;
    const json = converter.convert(schema, 'input') as {
      properties?: Record<string, JsonSchema>;
      required?: string[];
    };
    for (const [name, property] of Object.entries(json.properties ?? {})) {
      const { description, ...rest } = property as JsonSchema & { description?: string };
      out.push({
        name,
        in: location,
        required: location === 'path' || (json.required ?? []).includes(name),
        ...(description ? { description } : {}),
        schema: rest,
      });
    }
  }
  return out;
}

// Error responses every route of a kind can return, unless the route documents them itself.
function implicitErrors(route: RegisteredRoute): Record<number, ResponseDoc> {
  const out: Record<number, ResponseDoc> = {};
  if (route.body || route.query || route.params) {
    out[400] = { description: 'Invalid request (request.validation_failed)' };
  }
  if (isProtected(route.access)) {
    out[401] = { description: 'Missing or invalid credentials (auth.required, auth.invalid_credential)' };
  }
  if (isPermission(route.access)) {
    out[403] = { description: `Missing the ${route.access} permission (auth.forbidden)` };
  }
  return out;
}

// "get /ips/:id" -> "getIpsById"
function operationId(route: RegisteredRoute): string {
  const words = route.fullPath
    .split('/')
    .filter(Boolean)
    .map((segment) => (segment.startsWith(':') ? `By-${segment.slice(1)}` : segment))
    .flatMap((segment) => segment.split(/[^A-Za-z0-9]+/))
    .filter(Boolean);
  return route.method + words.map((w) => w[0].toUpperCase() + w.slice(1)).join('');
}

function operation(converter: SchemaConverter, route: RegisteredRoute) {
  const responses: Record<string, JsonSchema> = {};
  for (const [status, doc] of Object.entries({ ...implicitErrors(route), ...route.responses })) {
    const isError = Number(status) >= 400;
    const schema = doc.schema ?? (isError ? problemSchema : undefined);
    const contentType = doc.contentType ?? (isError ? 'application/problem+json' : 'application/json');
    responses[status] = {
      description: doc.description,
      ...(schema ? { content: { [contentType]: { schema: converter.convert(schema, 'output') } } } : {}),
    };
  }
  const note = accessNote(route);
  return {
    operationId: operationId(route),
    summary: route.summary,
    ...(route.description || note ? { description: [route.description, note].filter(Boolean).join('\n\n') } : {}),
    tags: route.tags,
    security: security(route),
    parameters: parameters(converter, route),
    ...(route.body
      ? {
          requestBody: {
            required: true,
            content: { 'application/json': { schema: converter.convert(route.body, 'input') } },
          },
        }
      : {}),
    responses,
  };
}

export function buildOpenApiDocument(
  routers: ApiRouter[],
  info: { title: string; version: string; description: string }
) {
  const converter = new SchemaConverter();
  const paths: Record<string, Record<string, unknown>> = {};
  for (const route of routers.flatMap((r) => r.routes)) {
    const path = openApiPath(route.fullPath);
    paths[path] ??= {};
    paths[path][route.method] = operation(converter, route);
  }
  converter.convert(problemSchema, 'output');

  return {
    openapi: '3.1.0',
    info,
    servers: [{ url: API_BASE_PATH, description: 'This server' }],
    paths,
    components: {
      securitySchemes: {
        BearerAuth: { type: 'http', scheme: 'bearer', description: 'An API credential token' },
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'x-api-key', description: 'Same token, in a header' },
        SessionCookie: {
          type: 'apiKey',
          in: 'cookie',
          name: '__Host-hipe_session',
          description: 'Browser session (hipe_session over plain HTTP); changes must come from the same site',
        },
      },
      schemas: converter.components,
    },
  };
}
