import { z } from 'zod';

// Building blocks shared by the request and response schemas. Schemas registered with `.meta({ id })` become named,
// reusable components in the generated OpenAPI document.

export const objectIdSchema = z.string().regex(/^[a-f0-9]{24}$/i, 'Invalid id (24 hexadecimal characters expected)');

export const idParamsSchema = z.object({ id: objectIdSchema });

// Query strings only carry text: booleans arrive as "true" / "false".
export const booleanQuerySchema = z.enum(['true', 'false']).transform((v) => v === 'true');

// ISO 8601 date-time; a timezone offset is accepted in addition to "Z".
export const dateTimeSchema = z.iso.datetime({ offset: true });

export function paginationQuerySchema(options: { defaultLimit: number; maxLimit: number }) {
  return z.object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(options.maxLimit).default(options.defaultLimit),
  });
}

export const paginationSchema = z
  .object({
    page: z.number().int(),
    limit: z.number().int(),
    total: z.number().int(),
    totalPages: z.number().int(),
  })
  .meta({ id: 'Pagination' });

// Success envelope used by the JSON API: { success: true, data }.
export function dataEnvelope<T extends z.ZodType>(data: T) {
  return z.object({ success: z.literal(true), data });
}

// Paginated list envelope: { success: true, data: [...], pagination }.
export function pageEnvelope<T extends z.ZodType>(item: T) {
  return z.object({ success: z.literal(true), data: z.array(item), pagination: paginationSchema });
}

// RFC 9457 problem document returned by every error response.
export const problemSchema = z
  .object({
    type: z.string(),
    title: z.string(),
    status: z.number().int(),
    detail: z.string(),
    code: z.string().meta({ description: 'Stable, machine-readable error code, e.g. "ip.duplicate"' }),
    errors: z
      .array(z.object({ path: z.string(), message: z.string() }))
      .optional()
      .meta({ description: 'Invalid fields, for code "request.validation_failed"' }),
  })
  .loose()
  .meta({ id: 'Problem', description: 'RFC 9457 problem details' });
