import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import zlib from 'node:zlib';
import { fetchFeedText, streamFeed } from '../threatFeedSync.service.ts';
import { type CountryRecord, csvNetworkReader } from './sourceFiles.ts';

// IPinfo add-on: the free IPinfo Lite database (CC BY-SA 4.0), country of where an address is used, refreshed daily.
// Off until an administrator enables it with the token of their IPinfo account (geoipSources.service.ts).

export const IPINFO_FILE_URL = 'https://ipinfo.io/data/ipinfo_lite.csv.gz';
export const IPINFO_ATTRIBUTION = 'IP address data is powered by IPinfo (https://ipinfo.io, CC BY-SA 4.0)';
const MAX_FILE_BYTES = 512 * 1024 * 1024; // compressed; about 30 MB today
const DOWNLOAD_TIMEOUT_MS = 10 * 60_000;
const MIN_RECORDS = 100_000; // the file has several million ranges: fewer means a truncated or wrong file

const withToken = (url: string, token: string) => `${url}?token=${encodeURIComponent(token)}`;

// SHA-256 of the current file, from IPinfo's checksum endpoint (does not count in the daily download limit). Also
// the token check: a refused token answers 401 or 403.
export async function ipinfoChecksum(token: string): Promise<string> {
  let text: string;
  try {
    text = await fetchFeedText(withToken(`${IPINFO_FILE_URL}/checksums`, token), {
      maxBytes: 64 * 1024,
      accept: 'application/json',
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (/HTTP (401|403)\b/.test(message)) throw new Error('IPinfo refused the token');
    throw new Error(`IPinfo: ${message}`);
  }
  let sha256: string | undefined;
  try {
    const json = JSON.parse(text) as { checksums?: { sha256?: unknown }; sha256?: unknown };
    const value = json.checksums?.sha256 ?? json.sha256;
    if (typeof value === 'string') sha256 = value;
  } catch {
    // not JSON: looked for below
  }
  sha256 ??= text.match(/\b[0-9a-f]{64}\b/i)?.[0];
  if (!sha256 || !/^[0-9a-f]{64}$/i.test(sha256)) throw new Error('IPinfo: no SHA-256 in the checksum response');
  return sha256.toLowerCase();
}

export async function checkIpinfoToken(token: string): Promise<{ ok: boolean; error: string | null }> {
  try {
    await ipinfoChecksum(token);
    return { ok: true, error: null };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export type IpinfoRecord = CountryRecord;

// Downloads the file (gzip) and hands each range with a country to onRecord, as it is read. The file is accepted only
// when its SHA-256 is the published one and it holds a plausible number of ranges: the caller must not use what it
// received before this function resolves.
export async function readIpinfoFile(
  token: string,
  expectedSha256: string,
  onRecord: (record: IpinfoRecord) => void
): Promise<{ bytes: number; records: number }> {
  const hash = crypto.createHash('sha256');
  const gunzip = zlib.createGunzip();
  const decoder = new StringDecoder('utf8');
  let bytes = 0;
  let records = 0;
  const splitter = csvNetworkReader('IPinfo', { network: 'network', country: 'country_code' }, (record) => {
    records++;
    onRecord(record);
  });

  const done = new Promise<void>((resolve, reject) => {
    gunzip.on('data', (chunk: Buffer) => {
      try {
        splitter.push(decoder.write(chunk));
      } catch (err) {
        reject(err);
        gunzip.destroy();
      }
    });
    gunzip.on('end', () => {
      try {
        splitter.push(decoder.end());
        splitter.end();
        resolve();
      } catch (err) {
        reject(err);
      }
    });
    gunzip.on('error', (err) => reject(new Error(`IPinfo: not a gzip file (${err.message})`)));
  });
  try {
    await streamFeed(
      withToken(IPINFO_FILE_URL, token),
      (chunk) => {
        bytes += chunk.length;
        hash.update(chunk);
        gunzip.write(chunk);
      },
      { maxBytes: MAX_FILE_BYTES, timeoutMs: DOWNLOAD_TIMEOUT_MS }
    );
  } catch (err) {
    gunzip.destroy();
    const message = err instanceof Error ? err.message : String(err);
    if (/HTTP 429\b/.test(message)) throw new Error('IPinfo: daily download limit reached, retry tomorrow');
    if (/HTTP (401|403)\b/.test(message)) throw new Error('IPinfo refused the token');
    throw new Error(message.startsWith('IPinfo') ? message : `IPinfo: ${message}`);
  }
  gunzip.end();
  await done;

  const sha256 = hash.digest('hex');
  if (sha256 !== expectedSha256) throw new Error(`IPinfo: SHA-256 mismatch (download ${sha256})`);
  if (records < MIN_RECORDS) throw new Error(`IPinfo: not the IPinfo Lite file (${records} ranges)`);
  return { bytes, records };
}
