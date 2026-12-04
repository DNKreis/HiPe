import crypto from 'node:crypto';
import { probeFeed, streamFeed } from '../threatFeedSync.service.ts';
import { createLineSplitter, type Family } from './rirData.ts';
import { type CountryRecord, createZipMemberReader, splitCsvLine } from './sourceFiles.ts';

// IP2Location LITE DB1 (country), free account, CC BY-SA 4.0. One file covers both IP versions: the IPv6 CSV
// ("DB1LITECSVIPV6"), where IPv4 addresses appear as IPv4-mapped IPv6 (::ffff:a.b.c.d). The CSV is chosen over the
// BIN and MMDB formats (no reader needed, read as a stream) and over the CIDR files (one file per IP version: two
// downloads). IP2Location publishes LITE once a month and asks for one download a month (accounts that download too
// often are disabled): HiPe keeps what it read and downloads again only in a new month (geoip.service.ts).

export const IP2LOCATION_FILE_CODE = 'DB1LITECSVIPV6';
const DOWNLOAD_URL = 'https://www.ip2location.com/download';
export const IP2LOCATION_ATTRIBUTION =
  'This product uses the IP2Location LITE database for IP geolocation (https://lite.ip2location.com, CC BY-SA 4.0)';
const MAX_FILE_BYTES = 256 * 1024 * 1024; // zip; about 12 MB today
const DOWNLOAD_TIMEOUT_MS = 10 * 60_000;
const MIN_RECORDS = 200_000; // about 670 000 ranges with a country today
const MAPPED_V4 = 0xffff00000000n; // ::ffff:0.0.0.0
const MAPPED_V4_END = MAPPED_V4 + 0xffffffffn;

const downloadUrl = (token: string) =>
  `${DOWNLOAD_URL}?token=${encodeURIComponent(token)}&file=${IP2LOCATION_FILE_CODE}`;

// IP2Location answers 200 with a short message instead of the file: wrong token, no access to that file, or too
// many downloads. Never the token itself.
function refusal(body: string): string {
  const text = body
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);
  if (/no permission|invalid/i.test(text)) return 'IP2Location refused the token';
  if (/times|limit|exceed/i.test(text)) return `IP2Location: download limit reached (${text})`;
  return `IP2Location: unexpected answer${text ? ` (${text})` : ''}`;
}

// Checks a token without downloading the file: a valid token gets a redirect to the file.
export async function checkIp2locationToken(token: string): Promise<{ ok: boolean; error: string | null }> {
  try {
    const res = await probeFeed(downloadUrl(token), { maxBytes: 16 * 1024 });
    if (res.status >= 300 && res.status < 400 && res.location) return { ok: true, error: null };
    if (res.status === 200) return { ok: false, error: refusal(res.body) };
    return { ok: false, error: `IP2Location: HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, error: `IP2Location: ${err instanceof Error ? err.message : String(err)}` };
  }
}

// One line: "ip_from","ip_to","country_code","country_name" (decimal IPv6 numbers). "-" means no country.
export function parseIp2locationLine(line: string): CountryRecord | null {
  if (line === '') return null;
  const [from = '', to = '', code = ''] = splitCsvLine(line);
  const cc = code.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc) || !/^\d{1,39}$/.test(from) || !/^\d{1,39}$/.test(to)) return null;
  let start = BigInt(from);
  let end = BigInt(to);
  if (end < start || end >= 1n << 128n) return null;
  let family: Family = 6;
  if (start >= MAPPED_V4 && end <= MAPPED_V4_END) {
    family = 4;
    start -= MAPPED_V4;
    end -= MAPPED_V4;
  } else if (end >= MAPPED_V4 && start <= MAPPED_V4_END) return null; // straddles the IPv4 space: not a real range
  return { cc, family, range: { start, end } };
}

// Downloads the file and hands each range with a country to onRecord, as it is read. Accepted only when the archive
// is sound (CRC of its CSV) and holds a plausible number of ranges: the caller must not use what it received before
// this function resolves. The checksum is the MD5 of the archive.
export async function readIp2locationFile(
  token: string,
  onRecord: (record: CountryRecord) => void
): Promise<{ checksum: string; bytes: number; records: number }> {
  const hash = crypto.createHash('md5');
  let bytes = 0;
  let records = 0;
  const splitter = createLineSplitter((line) => {
    const record = parseIp2locationLine(line);
    if (!record) return;
    records++;
    onRecord(record);
  });
  const zip = createZipMemberReader('IP2Location', /\.csv$/i, (text) => splitter.push(text));
  try {
    await streamFeed(
      downloadUrl(token),
      (chunk) => {
        bytes += chunk.length;
        hash.update(chunk);
        zip.push(chunk);
      },
      { maxBytes: MAX_FILE_BYTES, timeoutMs: DOWNLOAD_TIMEOUT_MS }
    );
    await zip.end();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const answer = message.match(/^IP2Location: not a ZIP file \((.*)\)$/)?.[1];
    if (answer !== undefined) throw new Error(refusal(answer));
    throw new Error(message.startsWith('IP2Location') ? message : `IP2Location: ${message}`);
  }
  splitter.end();
  if (records < MIN_RECORDS) throw new Error(`IP2Location: not the DB1 LITE file (${records} ranges)`);
  return { checksum: hash.digest('hex'), bytes, records };
}
