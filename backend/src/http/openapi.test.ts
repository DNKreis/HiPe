import { describe, expect, test } from 'vitest';

// The OpenAPI document is generated from the route declarations: these checks keep it complete and consistent.
describe('generated OpenAPI document', async () => {
  const { buildOpenApiDocument } = await import('./openapi.ts');
  const { ROUTERS: routers } = await import('../routes/index.ts');
  const doc = buildOpenApiDocument(routers, { title: 'HiPe API', version: 'test', description: '' });
  // biome-ignore lint/suspicious/noExplicitAny: walking an untyped JSON document
  const operations = Object.entries(doc.paths as Record<string, Record<string, any>>).flatMap(([path, ops]) =>
    Object.entries(ops).map(([method, op]) => ({ path, method, op }))
  );

  test('is an OpenAPI 3.1 document with every declared route', () => {
    expect(doc.openapi).toBe('3.1.0');
    const declared = routers.flatMap((r) => r.routes).length;
    expect(operations).toHaveLength(declared);
    expect(declared).toBeGreaterThan(30);
  });

  test('every $ref points to an existing component', () => {
    const refs: string[] = [];
    const walk = (v: unknown) => {
      if (Array.isArray(v)) v.forEach(walk);
      else if (v && typeof v === 'object') {
        for (const [k, child] of Object.entries(v)) {
          if (k === '$ref' && typeof child === 'string') refs.push(child);
          else walk(child);
        }
      }
    };
    walk(doc.paths);
    walk(doc.components.schemas);
    const components = Object.keys(doc.components.schemas);
    for (const ref of refs) {
      expect(components, ref).toContain(ref.replace('#/components/schemas/', ''));
    }
    expect(components).toEqual(expect.arrayContaining(['IpEntry', 'Problem', 'Pagination', 'IpList']));
  });

  test('path parameters use OpenAPI syntax and are declared', () => {
    const feed = operations.find((o) => o.path === '/firewall-feed/{token}/{list}');
    expect(feed?.op.security).toEqual([]);
    expect(feed?.op.parameters.map((p: { name: string; in: string }) => `${p.in}:${p.name}`)).toEqual([
      'path:token',
      'path:list',
      'query:offset',
      'query:limit',
    ]);
    expect(operations.every((o) => !o.path.includes(':'))).toBe(true);
  });

  test('protected routes declare the credential schemes, and error responses the problem schema', () => {
    const createIp = operations.find((o) => o.path === '/ips' && o.method === 'post')?.op;
    expect(createIp.security).toEqual([{ BearerAuth: [] }, { ApiKeyAuth: [] }, { SessionCookie: [] }]);
    expect(createIp.description).toContain('`ips:write` permission');
    expect(createIp.responses['403']).toBeDefined();
    expect(createIp.requestBody.content['application/json'].schema).toBeDefined();
    expect(createIp.responses['409'].content['application/problem+json'].schema).toEqual({
      $ref: '#/components/schemas/Problem',
    });
    const forwardAuth = operations.find((o) => o.path === '/forward-auth/check')?.op;
    expect(forwardAuth.security).toEqual([]);
  });
});
