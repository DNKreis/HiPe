import crypto from 'node:crypto';
import http from 'node:http';
import { type CscliRunner, classifyFailure, hasErrorLine } from './cscli.ts';
import { parseComment, parseExpiration, parseListName, parseValues, RelayInputError } from './validate.ts';

// HTTP front of `cscli allowlists`: the CrowdSec LAPI can read allowlists but has no route to change them, so HiPe
// writes through this relay, which runs next to the LAPI and shares its configuration and database.
//
//   GET  /health                          no authentication, for the container health check
//   GET  /v1/info                         relay and cscli versions, lists the relay may change
//   POST /v1/allowlists                   { name, description? }                         create a list
//   POST /v1/allowlists/:name/add         { values[], expirationSeconds?, comment? }    add entries
//   POST /v1/allowlists/:name/remove      { values[] }                                   remove entries
//
// Every /v1 route needs `Authorization: Bearer <RELAY_TOKEN>`. Answers are JSON: { ok: true, … } or { error: code }.

export const RELAY_API_VERSION = 1;
const MAX_BODY_BYTES = 16 * 1024;

export interface RelayConfig {
  token: string;
  allowedLists: Set<string> | null; // null: every list
  cscli: CscliRunner;
  log?: (entry: Record<string, unknown>) => void;
}

function digest(value: string): Buffer {
  return crypto.createHash('sha256').update(value).digest();
}

function send(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

class HttpError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function readJson(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const type = String(req.headers['content-type'] ?? '');
    if (!type.toLowerCase().startsWith('application/json')) {
      reject(new HttpError(415, 'unsupported_media_type'));
      req.resume();
      return;
    }
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new HttpError(413, 'body_too_large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(new HttpError(400, 'invalid_json'));
      }
    });
    req.on('error', () => reject(new HttpError(400, 'invalid_request')));
  });
}

export function createRelayServer(config: RelayConfig): http.Server {
  const expected = digest(config.token);
  const log = config.log ?? ((entry) => process.stdout.write(`${JSON.stringify({ time: new Date(), ...entry })}\n`));

  const authorized = (req: http.IncomingMessage): boolean => {
    const header = String(req.headers.authorization ?? '');
    const token = header.startsWith('Bearer ') ? header.slice(7) : '';
    // Fixed-length comparison of digests: the time taken does not tell how much of the token is right.
    return token.length > 0 && crypto.timingSafeEqual(digest(token), expected);
  };

  const assertListAllowed = (name: string) => {
    if (config.allowedLists && !config.allowedLists.has(name)) throw new HttpError(403, 'list_not_allowed');
  };

  async function runWrite(action: string, list: string, args: string[], count: number) {
    const result = await config.cscli(args);
    const failed = result.code !== 0 || hasErrorLine(result);
    log({
      action,
      list,
      values: count,
      outcome: failed ? 'failed' : 'ok',
      ...(failed ? { cscli: (result.stderr || result.stdout).trim().slice(0, 500) } : {}),
    });
    if (failed) {
      const code = classifyFailure(result);
      throw new HttpError(code === 'allowlist_not_found' ? 404 : code === 'allowlist_exists' ? 409 : 502, code);
    }
    return result;
  }

  async function handle(req: http.IncomingMessage, res: http.ServerResponse) {
    const url = new URL(req.url ?? '/', 'http://relay');
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (path === '/health' && req.method === 'GET') return send(res, 200, { status: 'up' });
    if (!path.startsWith('/v1/')) throw new HttpError(404, 'not_found');
    if (!authorized(req)) throw new HttpError(401, 'unauthorized');

    if (path === '/v1/info' && req.method === 'GET') {
      const version = await config.cscli(['version'], { bare: true });
      const line = `${version.stdout}\n${version.stderr}`.split('\n').find((l) => l.startsWith('version:'));
      return send(res, 200, {
        ok: true,
        relay: RELAY_API_VERSION,
        cscli: line ? line.slice('version:'.length).trim() : null,
        allowedLists: config.allowedLists ? [...config.allowedLists] : null,
      });
    }

    if (req.method !== 'POST') throw new HttpError(405, 'method_not_allowed');

    if (path === '/v1/allowlists') {
      const body = await readJson(req);
      const name = parseListName(body.name);
      assertListAllowed(name);
      const description = parseComment(body.description) ?? 'Managed from HiPe';
      await runWrite('create', name, ['allowlists', 'create', name, '-d', description], 0);
      return send(res, 201, { ok: true, name });
    }

    const match = /^\/v1\/allowlists\/([^/]+)\/(add|remove)$/.exec(path);
    if (!match) throw new HttpError(404, 'not_found');
    const name = parseListName(decodeURIComponent(match[1]));
    assertListAllowed(name);
    const body = await readJson(req);
    const values = parseValues(body.values, { removal: match[2] === 'remove' });

    if (match[2] === 'add') {
      const expiration = parseExpiration(body.expirationSeconds);
      const comment = parseComment(body.comment);
      await runWrite(
        'add',
        name,
        [
          'allowlists',
          'add',
          name,
          ...values,
          ...(expiration ? ['-e', expiration] : []),
          ...(comment ? ['-d', comment] : []),
        ],
        values.length
      );
      return send(res, 200, { ok: true, values });
    }

    await runWrite('remove', name, ['allowlists', 'remove', name, ...values], values.length);
    return send(res, 200, { ok: true, values });
  }

  return http.createServer((req, res) => {
    handle(req, res).catch((err: unknown) => {
      if (err instanceof RelayInputError) return send(res, 400, { error: err.code });
      if (err instanceof HttpError) return send(res, err.status, { error: err.code });
      log({ action: 'request', outcome: 'error', message: err instanceof Error ? err.message : String(err) });
      send(res, 500, { error: 'internal_error' });
    });
  });
}
