import type http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { CredentialScope } from '@hipe/shared/constants.ts';
import mongoose from 'mongoose';

// Boots the real Express app against the integration MongoDB/Redis (see test/containers.ts) on a random port.
// Environment variables are set BEFORE the app modules are imported: several of them are read at import time.

export const ROOT_KEY = 'test-root-key-0123456789abcdef0123456789';

export interface TestResponse {
  status: number;
  headers: Headers;
  text: string;
  // biome-ignore lint/suspicious/noExplicitAny: response bodies are asserted field by field in the tests
  json: any;
}

export interface RequestOptions {
  key?: string | null;
  body?: unknown;
  headers?: Record<string, string>;
}

export interface TestApp {
  url: string;
  request(method: string, urlPath: string, options?: RequestOptions): Promise<TestResponse>;
  // Creates an API credential with the root key; returns its id and token.
  credential(scopes: CredentialScope[], name?: string): Promise<{ id: string; token: string }>;
  reset(): Promise<void>;
  close(): Promise<void>;
}

export async function startTestApp(name: string): Promise<TestApp> {
  const mongoUri = process.env.TEST_MONGO_URI;
  if (!mongoUri) throw new Error('TEST_MONGO_URI is not set: run through the "integration" Vitest project');

  process.env.HIPE_MONGO_URI = mongoUri;
  process.env.HIPE_REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6379';
  process.env.HIPE_ROOT_API_KEY = ROOT_KEY;
  process.env.HIPE_LOG_LEVEL = 'silent';
  // Test requests come from the loopback: it plays the reverse proxy for forward-auth.
  process.env.HIPE_TRUSTED_PROXIES = '127.0.0.1/32, ::1/128';

  await mongoose.connect(mongoUri, { dbName: `hipe_${name}_${Date.now()}` });
  const { default: app } = await import('../../src/app.ts');
  const { default: redis } = await import('../../src/config/redis.ts');
  await mongoose.syncIndexes();

  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, () => resolve(s));
  });
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const testApp: TestApp = {
    url,
    async request(method, urlPath, { key = ROOT_KEY, body, headers = {} } = {}) {
      const res = await fetch(`${url}${urlPath}`, {
        method,
        headers: {
          ...(key ? { 'x-api-key': key } : {}),
          ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let json: unknown = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }
      return { status: res.status, headers: res.headers, text, json };
    },
    async credential(scopes, name = scopes.join('+')) {
      const res = await testApp.request('POST', '/api/v1/credentials', { body: { name, scopes } });
      if (res.status !== 201) throw new Error(`Cannot create a credential: ${res.status} ${res.text}`);
      return { id: res.json.data.credential._id, token: res.json.data.token };
    },
    async reset() {
      await mongoose.connection.dropDatabase();
      await mongoose.syncIndexes();
      await redis.flushdb();
    },
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await mongoose.connection.dropDatabase();
      await mongoose.disconnect();
      await redis.quit();
    },
  };
  return testApp;
}
