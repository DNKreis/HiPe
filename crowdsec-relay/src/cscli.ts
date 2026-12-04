import { execFile } from 'node:child_process';

// Runs cscli without a shell (arguments are passed as an array) and one call at a time: cscli opens the CrowdSec
// database directly, and a SQLite database does not like concurrent writers.

export interface CscliResult {
  code: number;
  stdout: string;
  stderr: string;
}

// `bare`: no global flag. `cscli version` reads the configuration as soon as a global flag is given, and fails
// without one (a relay started before its volumes are mounted, the CI check).
export type CscliRunner = (args: string[], opts?: { bare?: boolean }) => Promise<CscliResult>;

const TIMEOUT_MS = 20_000;
const MAX_OUTPUT = 256 * 1024;

export function createCscliRunner(binary: string, configPath?: string): CscliRunner {
  let queue: Promise<unknown> = Promise.resolve();
  const base = [...(configPath ? ['-c', configPath] : []), '--color', 'no'];

  const runOnce = (args: string[], bare: boolean) =>
    new Promise<CscliResult>((resolve) => {
      execFile(
        binary,
        bare ? args : [...base, ...args],
        { timeout: TIMEOUT_MS, maxBuffer: MAX_OUTPUT, env: { ...process.env, NO_COLOR: '1' } },
        (err, stdout, stderr) => {
          const code = err ? (typeof err.code === 'number' ? err.code : -1) : 0;
          resolve({ code, stdout: String(stdout), stderr: String(stderr) || (err && code === -1 ? err.message : '') });
        }
      );
    });

  return (args, opts = {}) => {
    const run = queue.then(() => runOnce(args, opts.bare === true));
    queue = run.catch(() => undefined);
    return run;
  };
}

export type CscliErrorCode = 'allowlist_not_found' | 'allowlist_exists' | 'cscli_failed';

// Error code from a failed call. cscli exits 1 with "Error: … not found" for a missing list (v1.8.2).
export function classifyFailure(result: CscliResult): CscliErrorCode {
  const text = `${result.stderr}\n${result.stdout}`.toLowerCase();
  if (text.includes('not found')) return 'allowlist_not_found';
  if (text.includes('already exists')) return 'allowlist_exists';
  return 'cscli_failed';
}

// cscli reports some refusals as error-level log lines but still exits 0: they count as failures.
export function hasErrorLine(result: CscliResult): boolean {
  return /level=(error|fatal)/i.test(`${result.stderr}\n${result.stdout}`);
}
