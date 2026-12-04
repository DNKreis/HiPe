import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { ROOT_KEY, startTestApp, type TestApp } from '../helpers/testApp.ts';

// Every error response is an RFC 9457 problem with a stable `code`.
describe('error responses (RFC 9457)', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startTestApp('errors');
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  function expectProblem(res: { status: number; headers: Headers; json: unknown }, status: number, code: string) {
    expect(res.status).toBe(status);
    expect(res.headers.get('content-type')).toContain('application/problem+json');
    expect(res.json).toMatchObject({ type: 'about:blank', status, code });
    expect(typeof (res.json as { title: unknown }).title).toBe('string');
    expect(typeof (res.json as { detail: unknown }).detail).toBe('string');
  }

  test('authentication failures', async () => {
    expectProblem(await app.request('GET', '/api/v1/ips', { key: null }), 401, 'auth.required');
    expectProblem(await app.request('GET', '/api/v1/ips', { key: 'nope' }), 401, 'auth.invalid_credential');
    const { token } = await app.credential(['ips:read']);
    expectProblem(await app.request('GET', '/api/v1/credentials', { key: token }), 403, 'auth.forbidden');
  });

  test('domain errors carry their code', async () => {
    const body = { value: '192.0.2.1', list: 'blacklist', source: 'manual' };
    await app.request('POST', '/api/v1/ips', { body });
    expectProblem(await app.request('POST', '/api/v1/ips', { body }), 409, 'ip.duplicate');
    expectProblem(
      await app.request('POST', '/api/v1/ips', { body: { ...body, value: 'not-an-ip' } }),
      400,
      'ip.invalid_value'
    );
    expectProblem(await app.request('GET', '/api/v1/ips/5f0000000000000000000000'), 404, 'ip.not_found');
  });

  test('validation errors list every invalid field', async () => {
    const res = await app.request('POST', '/api/v1/ips', {
      body: { value: '192.0.2.1', list: 'pinklist', source: 'nope' },
    });
    expectProblem(res, 400, 'request.validation_failed');
    const paths = (res.json.errors as { path: string }[]).map((e) => e.path);
    expect(paths).toEqual(expect.arrayContaining(['body.list', 'body.source']));
  });

  test('malformed JSON body', async () => {
    const res = await fetch(`${app.url}/api/v1/ips`, {
      method: 'POST',
      headers: { 'x-api-key': ROOT_KEY, 'content-type': 'application/json' },
      body: '{"value": ',
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: 'request.malformed_json' });
  });

  test('unknown API route', async () => {
    expectProblem(await app.request('GET', '/api/v1/nothing-here'), 404, 'route.not_found');
  });

  test('unversioned paths no longer exist', async () => {
    expectProblem(await app.request('GET', '/api/ips'), 404, 'route.not_found');
    // Outside /api: the web UI page when a build is present, a 404 otherwise; never the forward-auth answer.
    const outside = await app.request('GET', '/forward-auth/check');
    expect([200, 404]).toContain(outside.status);
    expect(outside.headers.get('content-type') ?? '').not.toMatch(/json/);
  });

  test('the OpenAPI document is served under the version prefix', async () => {
    const res = await app.request('GET', '/api/v1/openapi.json', { key: null });
    expect(res.status).toBe(200);
    expect(res.json.servers).toEqual([{ url: '/api/v1', description: 'This server' }]);
    expect(res.json.paths['/ips']).toBeDefined();
  });
});
