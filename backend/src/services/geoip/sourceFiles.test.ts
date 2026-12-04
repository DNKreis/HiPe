import zlib from 'node:zlib';
import { describe, expect, test } from 'vitest';
import { ip2locationRefreshDue } from './geoip.service.ts';
import { parseIp2locationLine } from './ip2location.service.ts';
import { createZipMemberReader, csvNetworkReader, parseNetwork, splitCsvLine } from './sourceFiles.ts';

// A ZIP archive as the providers send it: local headers with sizes, then a central directory (not read).
export function zipArchive(members: { name: string; text: string; store?: boolean }[]): Buffer {
  const parts: Buffer[] = [];
  for (const member of members) {
    const raw = Buffer.from(member.text);
    const data = member.store ? raw : zlib.deflateRawSync(raw);
    const name = Buffer.from(member.name);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(member.store ? 0 : 8, 8);
    header.writeUInt32LE(zlib.crc32(raw), 14);
    header.writeUInt32LE(data.length, 18);
    header.writeUInt32LE(raw.length, 22);
    header.writeUInt16LE(name.length, 26);
    parts.push(header, name, data);
  }
  parts.push(Buffer.from([0x50, 0x4b, 0x01, 0x02, 1, 2, 3, 4])); // start of a central directory
  return Buffer.concat(parts);
}

async function readZip(archive: Buffer, member = /\.csv$/i, chunk = 7): Promise<string> {
  let text = '';
  const reader = createZipMemberReader('Test', member, (t) => {
    text += t;
  });
  for (let i = 0; i < archive.length; i += chunk) reader.push(archive.subarray(i, i + chunk));
  await reader.end();
  return text;
}

describe('ZIP member reader', () => {
  const csv = 'network,country_code\n1.0.0.0/24,AU\n'.repeat(50);

  test('finds the CSV after other members, deflated or stored, in small chunks', async () => {
    const archive = zipArchive([
      { name: 'LICENSE.TXT', text: 'licence text '.repeat(100) },
      { name: 'README.TXT', text: 'readme', store: true },
      { name: 'DATA.CSV', text: csv },
    ]);
    expect(await readZip(archive)).toBe(csv);
    expect(await readZip(zipArchive([{ name: 'a.csv', text: csv, store: true }]), /\.csv$/i, 1000)).toBe(csv);
  });

  test('refuses what is not a ZIP, a missing member, a corrupted one', async () => {
    await expect(readZip(Buffer.from('NO PERMISSION'))).rejects.toThrow('Test: not a ZIP file (NO PERMISSION)');
    await expect(
      readZip(Buffer.from(`<html><body>THIS FILE CAN ONLY BE DOWNLOADED 5 TIMES</body></html>`))
    ).rejects.toThrow(/not a ZIP file \(THIS FILE CAN ONLY BE DOWNLOADED 5 TIMES\)/);
    await expect(readZip(zipArchive([{ name: 'README.TXT', text: 'x' }]))).rejects.toThrow(/not found/);
    const bad = zipArchive([{ name: 'a.csv', text: csv, store: true }]);
    bad[40] ^= 0xff; // a byte of the data: CRC mismatch
    await expect(readZip(bad)).rejects.toThrow(/CRC or size mismatch/);
    const truncated = zipArchive([{ name: 'a.csv', text: csv }]);
    await expect(readZip(truncated.subarray(0, 60))).rejects.toThrow(/truncated/);
  });
});

describe('source files', () => {
  test('CSV lines and networks', () => {
    expect(splitCsvLine('a,"b, c","d ""e"""')).toEqual(['a', 'b, c', 'd "e"']);
    expect(parseNetwork('1.0.0.7/24')).toEqual({ family: 4, range: { start: 0x01000000n, end: 0x010000ffn } });
    expect(parseNetwork('2001:db8::/32')?.family).toBe(6);
    expect(parseNetwork('1.0.0.0/33')).toBeNull();
    const records: string[] = [];
    const reader = csvNetworkReader('X', { network: 'network', country: 'country_code' }, (r) => records.push(r.cc));
    reader.push('network,continent_code,country_code,country_name\n1.0.0.0/24,OC,AU,Australia\n1.0.1.0/24,AS,,\n');
    reader.end();
    expect(records).toEqual(['AU']);
    expect(() => {
      const r = csvNetworkReader('X', { network: 'network', country: 'country_code' }, () => {});
      r.push('ip,cc\n');
    }).toThrow('X: unexpected CSV header');
  });

  test('IP2Location lines: IPv4-mapped addresses are IPv4, "-" has no country', () => {
    expect(parseIp2locationLine('"281470698520576","281470698520831","AU","Australia"')).toEqual({
      cc: 'AU',
      family: 4,
      range: { start: 0x01000000n, end: 0x010000ffn },
    });
    const v6 = parseIp2locationLine(
      '"42540766411282592856903984951653826560","42540766490510755371168322545197776895","FR","France"'
    );
    expect(v6).toMatchObject({ cc: 'FR', family: 6, range: { start: 0x20010db8n << 96n } });
    expect(parseIp2locationLine('"0","281470681743359","-","-"')).toBeNull();
    expect(parseIp2locationLine('"10","5","FR","France"')).toBeNull();
    expect(parseIp2locationLine('')).toBeNull();
  });

  test('IP2Location is downloaded again in a new month, from the 3rd', () => {
    const fetched = new Date('2026-11-15T10:00:00Z');
    expect(ip2locationRefreshDue(fetched, new Date('2026-11-30T23:00:00Z'))).toBe(false);
    expect(ip2locationRefreshDue(fetched, new Date('2026-12-02T12:00:00Z'))).toBe(false);
    expect(ip2locationRefreshDue(fetched, new Date('2026-12-03T00:00:00Z'))).toBe(true);
    expect(ip2locationRefreshDue(fetched, new Date('2027-01-01T00:00:00Z'))).toBe(false);
    expect(ip2locationRefreshDue(new Date('2026-12-31T00:00:00Z'), new Date('2027-01-05T00:00:00Z'))).toBe(true);
  });
});

describe('manual refresh limits', async () => {
  const { nextRefreshAt } = await import('./geoipSources.service.ts');
  const now = new Date('2026-11-18T12:00:00Z');
  const ago = (minutes: number) => new Date(now.getTime() - minutes * 60_000);

  test('a pause after each refresh', () => {
    expect(nextRefreshAt('arin', null, now)).toEqual({ at: null, recentDownloads: 0 });
    expect(nextRefreshAt('arin', { refreshedAt: ago(4), downloads: [] }, now).at).toEqual(
      new Date('2026-11-18T12:06:00Z')
    );
    expect(nextRefreshAt('arin', { refreshedAt: ago(11), downloads: [] }, now).at).toBeNull();
    expect(nextRefreshAt('ip2location', { refreshedAt: ago(60), downloads: [] }, now).at).toEqual(
      new Date('2026-11-19T11:00:00Z')
    );
  });

  test('IPinfo: 8 downloads in 24 hours, then room as the oldest leave the window', () => {
    const downloads = Array.from({ length: 8 }, (_, i) => ago(60 * (20 - i))); // 20 h ago to 13 h ago
    expect(nextRefreshAt('ipinfo', { refreshedAt: null, downloads }, now)).toEqual({
      at: new Date('2026-11-18T16:00:00Z'), // 20 h ago + 24 h
      recentDownloads: 8,
    });
    expect(nextRefreshAt('ipinfo', { refreshedAt: null, downloads: downloads.slice(1) }, now).at).toBeNull();
  });
});
