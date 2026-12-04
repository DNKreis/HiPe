import fs from 'node:fs';
import https from 'node:https';
import { createCscliRunner } from './cscli.ts';
import { createRelayServer } from './server.ts';
import { parseAllowedLists } from './validate.ts';

// Entry point: configuration from the environment, see crowdsec-relay/README.md.

const MIN_TOKEN_LENGTH = 32;

function fail(message: string): never {
  process.stderr.write(`hipe-crowdsec-relay: ${message}\n`);
  process.exit(1);
}

function readToken(): string {
  const file = process.env.RELAY_TOKEN_FILE;
  const token = (file ? fs.readFileSync(file, 'utf8') : (process.env.RELAY_TOKEN ?? '')).trim();
  if (token.length < MIN_TOKEN_LENGTH) {
    fail(`RELAY_TOKEN (or RELAY_TOKEN_FILE) must hold at least ${MIN_TOKEN_LENGTH} characters`);
  }
  return token;
}

const token = readToken();
let allowedLists: Set<string> | null;
try {
  allowedLists = parseAllowedLists(process.env.RELAY_ALLOWED_LISTS);
} catch (err) {
  fail((err as Error).message);
}

const certFile = process.env.RELAY_TLS_CERT_FILE;
const keyFile = process.env.RELAY_TLS_KEY_FILE;
if (Boolean(certFile) !== Boolean(keyFile)) fail('RELAY_TLS_CERT_FILE and RELAY_TLS_KEY_FILE go together');
const tls = certFile && keyFile ? { cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile) } : null;

const port = Number(process.env.RELAY_PORT ?? 8090);
if (!Number.isInteger(port) || port < 1 || port > 65535) fail('RELAY_PORT must be a port number');
const host = process.env.RELAY_LISTEN ?? '0.0.0.0';

const cscli = createCscliRunner(process.env.CSCLI_PATH ?? 'cscli', process.env.CSCLI_CONFIG || undefined);
const plain = createRelayServer({ token, allowedLists, cscli });

// With TLS, the same request handler is mounted on an HTTPS server.
const server = tls ? https.createServer(tls, (req, res) => plain.emit('request', req, res)) : plain;
server.listen(port, host, () => {
  process.stdout.write(
    `${JSON.stringify({
      time: new Date(),
      action: 'start',
      listen: `${tls ? 'https' : 'http'}://${host}:${port}`,
      allowedLists: allowedLists ? [...allowedLists] : '*',
    })}\n`
  );
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
