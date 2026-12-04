import crypto from 'node:crypto';
import { fetchFeedText, streamFeed } from '../threatFeedSync.service.ts';
import { type CountryRecord, createZipMemberReader, csvNetworkReader } from './sourceFiles.ts';

// IPLocate.io free "IP to Country" database (CC BY-SA 4.0), published every day in a public GitHub repository
// (github.com/iplocate/ip-address-databases), no account. The file is stored with Git LFS: the small pointer file
// gives the SHA-256 and size of the current archive, so a run checks for a change without downloading it.

const REPO_PATH = 'iplocate/ip-address-databases/main/ip-to-country/ip-to-country.csv.zip';
export const IPLOCATE_POINTER_URL = `https://raw.githubusercontent.com/${REPO_PATH}`;
export const IPLOCATE_FILE_URL = `https://media.githubusercontent.com/media/${REPO_PATH}`;
export const IPLOCATE_ATTRIBUTION = 'IP address data powered by IPLocate.io (https://www.iplocate.io, CC BY-SA 4.0)';
const MAX_FILE_BYTES = 256 * 1024 * 1024; // zip; about 9 MB today
const DOWNLOAD_TIMEOUT_MS = 10 * 60_000;
const MIN_RECORDS = 500_000; // about 2.2 million ranges today

// SHA-256 and size of the current archive, from its Git LFS pointer.
export async function iplocateChecksum(): Promise<{ sha256: string; size: number }> {
  let text: string;
  try {
    text = await fetchFeedText(IPLOCATE_POINTER_URL, { maxBytes: 4096 });
  } catch (err) {
    throw new Error(`IPLocate: ${err instanceof Error ? err.message : String(err)}`);
  }
  const sha256 = text.match(/^oid sha256:([0-9a-f]{64})$/m)?.[1];
  const size = Number(text.match(/^size (\d+)$/m)?.[1]);
  if (!sha256 || !Number.isSafeInteger(size)) throw new Error('IPLocate: no Git LFS pointer for the file');
  return { sha256, size };
}

// Downloads the archive and hands each range with a country to onRecord, as it is read. Accepted only when its
// SHA-256 and size are the published ones and it holds a plausible number of ranges: the caller must not use what
// it received before this function resolves.
export async function readIplocateFile(
  expected: { sha256: string; size: number },
  onRecord: (record: CountryRecord) => void
): Promise<{ bytes: number; records: number }> {
  const hash = crypto.createHash('sha256');
  let bytes = 0;
  let records = 0;
  const splitter = csvNetworkReader('IPLocate', { network: 'network', country: 'country_code' }, (record) => {
    records++;
    onRecord(record);
  });
  const zip = createZipMemberReader('IPLocate', /\.csv$/i, (text) => splitter.push(text));
  try {
    await streamFeed(
      IPLOCATE_FILE_URL,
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
    throw new Error(message.startsWith('IPLocate') ? message : `IPLocate: ${message}`);
  }
  splitter.end();
  const sha256 = hash.digest('hex');
  if (sha256 !== expected.sha256 || bytes !== expected.size) {
    throw new Error(`IPLocate: SHA-256 mismatch (download ${sha256}, published ${expected.sha256})`);
  }
  if (records < MIN_RECORDS) throw new Error(`IPLocate: not the IP to Country file (${records} ranges)`);
  return { bytes, records };
}
