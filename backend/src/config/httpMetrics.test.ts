import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import express, { type NextFunction, type Request, type Response, Router } from 'express';
import { afterAll, beforeAll, test } from 'vitest';
import { httpMetrics, registry } from './metrics.ts';

// Error responses produced by an application errorHandler must keep the full prefix of their route.
let server: http.Server;
let port: number;

beforeAll(async () => {
  const app = express();
  app.use(httpMetrics);

  const inner = Router();
  inner.get('/:id', (_req, _res, next) => next(new Error('boom')));
  inner.get('/ok/:id', (_req, res) => res.send('ok'));
  const outer = Router();
  outer.use('/nested', inner);
  app.use('/api/outer', outer);

  const flat = Router();
  flat.put('/config', (_req, _res, next) => next(new Error('conflict')));
  app.use('/api/flat', flat);

  app.use((_err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    res.status(409).json({ success: false });
  });

  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => resolve());
  });
  port = (server.address() as AddressInfo).port;
});

afterAll(() => {
  server.closeAllConnections?.();
  server.close();
});

function request(method: string, path: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode ?? 0));
    });
    req.on('error', reject);
    req.end();
  });
}

test('an error handled by errorHandler keeps the full route prefix', async () => {
  assert.equal(await request('PUT', '/api/flat/config'), 409);
  const text = await registry.metrics();
  assert.match(text, /hipe_http_requests_total\{method="PUT",route="\/api\/flat\/config",status="409"\} 1/);
  assert.ok(!/route="\/config"/.test(text), 'no truncated label');
});

test('nested routers: the deepest prefix is kept, on success as on error', async () => {
  assert.equal(await request('GET', '/api/outer/nested/42'), 409);
  assert.equal(await request('GET', '/api/outer/nested/ok/7'), 200);
  const text = await registry.metrics();
  assert.match(text, /route="\/api\/outer\/nested\/:id",status="409"\} 1/);
  assert.match(text, /route="\/api\/outer\/nested\/ok\/:id",status="200"\} 1/);
});

test('request without route: "unmatched", and no raw identifier in the labels', async () => {
  assert.equal(await request('GET', '/unknown/SECRET-TOKEN'), 404);
  const text = await registry.metrics();
  assert.match(text, /route="unmatched",status="404"\} 1/);
  assert.ok(!text.includes('SECRET-TOKEN'));
});
