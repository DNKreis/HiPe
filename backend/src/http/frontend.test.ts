import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import express from 'express';
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { frontendRouter } from './frontend.ts';

describe('frontendRouter', () => {
  let dir: string;
  let server: Server;
  let base: string;

  beforeAll(async () => {
    dir = mkdtempSync(path.join(tmpdir(), 'hipe-ui-'));
    mkdirSync(path.join(dir, 'assets'));
    writeFileSync(path.join(dir, 'index.html'), '<!doctype html><title>HiPe</title>');
    writeFileSync(path.join(dir, 'assets', 'main-abc123.js'), 'console.log(1)');
    writeFileSync(path.join(dir, 'theme-init.js'), '// theme');
    const router = frontendRouter(dir);
    if (!router) throw new Error('expected a router');
    const app = express();
    app.use(router);
    app.post('/form', (_req, res) => res.status(418).end());
    server = app.listen(0);
    await new Promise((resolve) => server.once('listening', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });

  test('no build, no router', () => {
    expect(frontendRouter(path.join(dir, 'missing'))).toBeNull();
  });

  test('client-side routes get index.html, never cached', async () => {
    for (const url of ['/', '/ips', '/settings/anything']) {
      const res = await fetch(base + url);
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toMatch(/text\/html/);
      expect(res.headers.get('cache-control')).toBe('no-cache');
      expect(await res.text()).toContain('<title>HiPe</title>');
    }
  });

  test('fingerprinted bundles are cached for good; other files are revalidated', async () => {
    const bundle = await fetch(`${base}/assets/main-abc123.js`);
    expect(bundle.status).toBe(200);
    expect(bundle.headers.get('cache-control')).toContain('immutable');
    expect((await fetch(`${base}/theme-init.js`)).headers.get('cache-control')).toBe('no-cache');
  });

  test('a missing bundle is a 404, not the page', async () => {
    expect((await fetch(`${base}/assets/gone-123.js`)).status).toBe(404);
  });

  test('other methods pass through', async () => {
    expect((await fetch(`${base}/form`, { method: 'POST' })).status).toBe(418);
  });
});
