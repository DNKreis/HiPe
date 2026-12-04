import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

// The registry files are replaced by generated ones (the real ones weigh about 50 MB and change every day): same
// format, at least 1000 blocks each, with their MD5 published next to them.
const rir = vi.hoisted(() => ({
  unreachable: null as string | null, // a registry whose .md5 cannot be fetched
  files: new Map<string, string>(),
  registryDownloads: [] as string[], // registry files downloaded, by name
  md5Override: new Map<string, string>(),
  ipinfo: null as Buffer | null, // gzip of the IPinfo Lite CSV
  ipinfoDownloads: 0,
  ip2location: null as Buffer | null, // zip of the IP2Location LITE DB1 IPv6 CSV
  ip2locationDownloads: 0,
  iplocate: null as Buffer | null, // zip of the IPLocate IP to Country CSV
  iplocateDownloads: 0,
}));
const GOOD_TOKEN = 'good-token-123456';
const IP2L_URL = 'https://www.ip2location.com/download?token=';
const IPLOCATE_PATH = 'iplocate/ip-address-databases/main/ip-to-country/ip-to-country.csv.zip';
vi.mock('../../src/services/threatFeedSync.service.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/services/threatFeedSync.service.ts')>()),
  fetchFeedText: async (url: string) => {
    if (url.startsWith('https://ipinfo.io/data/ipinfo_lite.csv.gz/checksums?token=')) {
      if (!url.endsWith(`token=${GOOD_TOKEN}`)) throw new Error('HTTP 403 while fetching https://ipinfo.io/data/x');
      const sha256 = crypto
        .createHash('sha256')
        .update(rir.ipinfo ?? '')
        .digest('hex');
      return JSON.stringify({ checksums: { md5: 'x', sha1: 'y', sha256 } });
    }
    if (url === `https://raw.githubusercontent.com/${IPLOCATE_PATH}` && rir.iplocate) {
      const oid = crypto.createHash('sha256').update(rir.iplocate).digest('hex');
      return `version https://git-lfs.github.com/spec/v1\noid sha256:${oid}\nsize ${rir.iplocate.length}\n`;
    }
    const file = url.replace(/\.md5$/, '');
    if (rir.unreachable && file.includes(rir.unreachable)) throw new Error('Timed out');
    const body = rir.files.get(file);
    if (!url.endsWith('.md5') || body === undefined) throw new Error(`unexpected download ${url}`);
    const md5 = rir.md5Override.get(file) ?? crypto.createHash('md5').update(body).digest('hex');
    return file.includes('arin') ? `${md5}  delegated-arin-extended-20261025\n` : `MD5 (${file}) = ${md5}\n`;
  },
  probeFeed: async (url: string) =>
    url === `${IP2L_URL}${GOOD_TOKEN}&file=DB1LITECSVIPV6`
      ? { status: 302, location: 'https://example.r2.cloudflarestorage.com/x.zip?X-Amz-Signature=s', body: '' }
      : { status: 200, body: 'NO PERMISSION' },
  streamFeed: async (url: string, onData: (chunk: Buffer) => void) => {
    const send = (file: Buffer) => {
      for (let i = 0; i < file.length; i += 65_536) onData(file.subarray(i, i + 65_536));
    };
    if (url === `https://ipinfo.io/data/ipinfo_lite.csv.gz?token=${GOOD_TOKEN}` && rir.ipinfo) {
      rir.ipinfoDownloads++;
      send(rir.ipinfo);
      return;
    }
    if (url.startsWith(IP2L_URL)) {
      rir.ip2locationDownloads++;
      const good = url === `${IP2L_URL}${GOOD_TOKEN}&file=DB1LITECSVIPV6` && rir.ip2location;
      send(good ? (rir.ip2location as Buffer) : Buffer.from('NO PERMISSION'));
      return;
    }
    if (url === `https://media.githubusercontent.com/media/${IPLOCATE_PATH}` && rir.iplocate) {
      rir.iplocateDownloads++;
      send(rir.iplocate);
      return;
    }
    const body = rir.files.get(url);
    if (body === undefined) throw new Error(`unexpected download ${url}`);
    rir.registryDownloads.push(url.replace(/^.*delegated-(\w+)-extended-latest$/, '$1'));
    const half = Math.floor(body.length / 2); // two chunks: a line is cut in the middle
    onData(Buffer.from(body.slice(0, half)));
    onData(Buffer.from(body.slice(half)));
  },
}));

const ip4 = (n: number) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');

// A ZIP archive as IPLocate and IP2Location send them (IP2Location puts a licence file first).
function zipArchive(members: { name: string; text: string }[]): Buffer {
  const parts: Buffer[] = [];
  for (const member of members) {
    const raw = Buffer.from(member.text);
    const data = zlib.deflateRawSync(raw);
    const name = Buffer.from(member.name);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(8, 8);
    header.writeUInt32LE(zlib.crc32(raw), 14);
    header.writeUInt32LE(data.length, 18);
    header.writeUInt32LE(raw.length, 22);
    header.writeUInt16LE(name.length, 26);
    parts.push(header, name, data);
  }
  return Buffer.concat(parts);
}

function delegationFile(registry: string, records: string[]): string {
  return [
    '# comment line',
    `2|${registry}|20261025|${records.length}|19830705|20261024|+0000`,
    `${registry}|*|ipv4|*|${records.length}|summary`,
    ...records.map((r) => `${registry}|${r}|20100101|allocated|opaque`),
    `${registry}|ZZ|ipv4|100.0.0.0|256|20100101|reserved|`,
  ].join('\n');
}

// FR: every other /24 from 2.0.0.0; DE: the /24 between the first two FR blocks; filler countries elsewhere.
function buildFiles(extraFr: string[] = []) {
  const fr = Array.from({ length: 600 }, (_, i) => `FR|ipv4|${ip4(0x02000000 + i * 512)}|256`);
  const ripe = [
    ...fr,
    'DE|ipv4|2.0.1.0|256',
    'RU|ipv4|5.0.0.0|1024',
    'FR|ipv6|2001:db8::|32',
    'DE|ipv6|2001:db9::|32',
    ...extraFr,
    ...Array.from({ length: 400 }, (_, i) => `NL|ipv4|${ip4(0x06000000 + i * 256)}|256`),
  ];
  const filler = (cc: string, base: number) =>
    Array.from({ length: 1000 }, (_, i) => `${cc}|ipv4|${ip4(base + i * 1024)}|1024`);
  const files: [string, string][] = [
    ['afrinic', delegationFile('afrinic', [...filler('ZA', 0x29000000), 'ZA|ipv4|41.200.0.0|384'])],
    ['apnic', delegationFile('apnic', filler('CN', 0x24000000))],
    ['arin', delegationFile('arin', filler('US', 0x03000000))],
    ['lacnic', delegationFile('lacnic', filler('BR', 0xb1000000))],
    ['ripencc', delegationFile('ripencc', ripe)],
  ];
  rir.files.clear();
  for (const [name, body] of files) {
    const path =
      name === 'apnic'
        ? 'https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest'
        : name === 'ripencc'
          ? 'https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest'
          : `https://ftp.${name}.net/pub/stats/${name}/delegated-${name}-extended-latest`;
    rir.files.set(path, body);
  }
}

describe('GeoIP lists', () => {
  let app: TestApp;
  let settings: typeof import('../../src/services/settings.service.ts');

  beforeAll(async () => {
    app = await startTestApp('geoip');
    settings = await import('../../src/services/settings.service.ts');
    // The IPinfo token goes to the secret vault.
    process.env.HIPE_SECRET_PASSPHRASE = 'geoip integration passphrase';
    (await import('../../src/config/env.ts'))._resetConfigForTests();
  });
  afterAll(async () => {
    await settings.stopSettingsSync();
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
    await settings.loadSettings();
    rir.md5Override.clear();
    rir.unreachable = null;
    rir.ipinfo = null;
    rir.ipinfoDownloads = 0;
    rir.ip2location = null;
    rir.ip2locationDownloads = 0;
    rir.iplocate = null;
    rir.iplocateDownloads = 0;
    rir.registryDownloads = [];
    buildFiles();
    await (await import('../../src/services/secrets/vault.service.ts')).initSecretVault({ requireVault: false });
  });

  const sync = () => app.request('POST', '/api/v1/maintenance/geoip/sync');
  const list = (path: string) => app.request('GET', `/api/v1/geoip/${path}`);

  test('answers 503 until the first synchronisation, then serves each country', async () => {
    expect((await list('lists/FR')).json).toMatchObject({ status: 503, code: 'geoip.not_ready' });
    expect((await app.request('GET', '/api/v1/geoip/status')).json.data).toMatchObject({ ready: false, countries: [] });

    const run = await sync();
    expect(run.status).toBe(200);
    expect(run.json.data).toMatchObject({ unchanged: false, countries: 8 });
    expect(run.json.data.sources.map((s: { name: string }) => s.name)).toEqual([
      'afrinic',
      'apnic',
      'arin',
      'lacnic',
      'ripencc',
    ]);

    const status = (await app.request('GET', '/api/v1/geoip/status')).json.data;
    expect(status.ready).toBe(true);
    expect(status.countries.find((c: { code: string }) => c.code === 'FR')).toEqual({
      code: 'FR',
      v4Addresses: 600 * 256,
      v4Disputed: 0,
      v4Cidrs: 600,
      v6Cidrs: 1,
    });

    const fr = await list('lists/FR');
    expect(fr.status).toBe(200);
    expect(fr.headers.get('content-type')).toMatch(/^text\/plain/);
    const lines = fr.text.split('\n');
    expect(lines).toHaveLength(601);
    expect(lines.slice(0, 2)).toEqual(['2.0.0.0/24', '2.0.2.0/24']);
    expect(lines.at(-1)).toBe('2001:db8::/32');

    // Countries side by side are merged: FR 2.0.0.0/24 + DE 2.0.1.0/24 + FR 2.0.2.0/24…
    const both = (await list('lists/fr+DE?family=4')).text.split('\n');
    expect(both.slice(0, 2)).toEqual(['2.0.0.0/23', '2.0.2.0/24']);
    expect((await list('lists/FR+DE?family=6')).text).toBe('2001:db8::/31');

    // A block that is not a power of 2 is split.
    expect((await list('lists/ZA')).text.split('\n').slice(-2)).toEqual(['41.200.0.0/24', '41.200.1.0/25']);
  });

  test('exclusions, groups, errors', async () => {
    await sync();
    const all = (await list('lists/ALL-RU-CN-US-BR-ZA-NL?family=4')).text.split('\n');
    expect(all.slice(0, 1)).toEqual(['2.0.0.0/23']); // FR and DE only
    expect((await list('lists/@europe-FR-NL?family=6')).text).toBe('2001:db9::/32');
    expect((await list('groups/europe?family=6')).text).toBe('2001:db8::/31');
    expect((await list('lists/AQ')).text).toBe(''); // known code, no block

    await app.request('PUT', '/api/v1/settings', { body: { values: { 'geoip.groups': { de_only: 'DE' } } } });
    expect((await list('groups/de_only')).text).toBe('2.0.1.0/24\n2001:db9::/32');
    expect((await list('lists/@de_only+RU?family=4')).text).toBe('2.0.1.0/24\n5.0.0.0/22');
    const badGroups = await app.request('PUT', '/api/v1/settings', {
      body: { values: { 'geoip.groups': { europe: 'FR' } } },
    });
    expect(badGroups.status).toBe(400);

    expect((await list('lists/XX')).json.code).toBe('geoip.unknown_country');
    expect((await list('lists/FR+')).json.code).toBe('geoip.invalid_expression');
    expect((await list('lists/@nope')).json.code).toBe('geoip.unknown_group');
    expect((await list('groups/nope')).status).toBe(404);
  });

  test('geoip:read credentials, in a header or in the URL', async () => {
    await sync();
    const { token } = await app.credential(['geoip:read']);
    const basic = await app.request('GET', '/api/v1/geoip/lists/DE?family=4', {
      key: null,
      headers: { authorization: `Basic ${Buffer.from(`fw:${token}`).toString('base64')}` },
    });
    expect(basic.text).toBe('2.0.1.0/24');
    expect((await app.request('GET', `/api/v1/geoip/t/${token}/groups/europe?family=6`, { key: null })).text).toBe(
      '2001:db8::/31'
    );
    expect((await app.request('GET', '/api/v1/geoip/t/wrong/lists/FR', { key: null })).status).toBe(404);

    const anonymous = await app.request('GET', '/api/v1/geoip/lists/FR', { key: null });
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers.get('www-authenticate')).toMatch(/^Basic/);
    const { token: other } = await app.credential(['feed:read']);
    expect((await app.request('GET', '/api/v1/geoip/lists/FR', { key: other })).status).toBe(403);
    expect((await app.request('GET', `/api/v1/geoip/t/${other}/lists/FR`, { key: null })).status).toBe(404);
  });

  test('unchanged files are not rewritten; a bad file keeps the lists in force', async () => {
    await sync();
    const { GeoipCountryModel, GeoipDatasetModel } = await import('../../src/models/geoip.model.ts');
    const first = await GeoipDatasetModel.findById('current').lean();

    expect((await sync()).json.data).toMatchObject({ unchanged: true });
    expect((await GeoipDatasetModel.findById('current').lean())?.generation).toBe(first?.generation);

    // A corrupted download: refused, nothing changes.
    buildFiles(['FR|ipv4|9.0.0.0|256']);
    rir.md5Override.set('https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest', '0'.repeat(32));
    const failed = await sync();
    expect(failed.status).toBe(502);
    expect(failed.json).toMatchObject({
      code: 'geoip.download_failed',
      detail: expect.stringMatching(/^ripencc: MD5 mismatch/),
    });
    expect((await GeoipDatasetModel.findById('current').lean())?.generation).toBe(first?.generation);
    expect((await list('lists/FR?family=4')).text).not.toContain('9.0.0.0/24');

    // A new day: the dataset is replaced, the old generation removed.
    rir.md5Override.clear();
    expect((await sync()).json.data).toMatchObject({ unchanged: false });
    const second = await GeoipDatasetModel.findById('current').lean();
    expect(second?.generation).not.toBe(first?.generation);
    expect(await GeoipCountryModel.countDocuments({ generation: first?.generation })).toBe(0);
    expect((await list('lists/FR?family=4')).text).toContain('9.0.0.0/24');
  });

  // IPinfo Lite: 2.0.0.0/24 (FR at the registry) used in NL, 2.0.1.0/24 (DE at the registry) used in FR, and enough
  // other ranges (JP, contiguous: they shrink as they are read) to look like the real file.
  function buildIpinfo() {
    const lines = [
      'network,country,country_code,continent,continent_code,asn,as_name,as_domain',
      '2.0.0.0/24,Netherlands,NL,Europe,EU,AS1,"Example, B.V.",example.nl',
      '2.0.1.0/24,France,FR,Europe,EU,AS2,"Exemple ""SA""",example.fr',
      '2001:db9:8000::/33,France,FR,Europe,EU,AS2,Exemple,example.fr',
      ...Array.from(
        { length: 100_000 },
        (_, i) => `${ip4(0x3c000000 + i * 256)}/24,Japan,JP,Asia,AS,AS3,JP,jp.example`
      ),
      '9.9.9.9,,,,,,,', // no country: ignored
    ];
    rir.ipinfo = zlib.gzipSync(lines.join('\n'));
  }

  test('IPinfo add-on: token in the vault, IPinfo first, the registries for the rest', async () => {
    const addon = (body?: unknown, method = 'PUT') => app.request(method, '/api/v1/geoip/sources/ipinfo', { body });
    expect((await app.request('GET', '/api/v1/geoip/sources')).json.data).toMatchObject({
      rir: { enabled: true, weight: 2 },
      ipinfo: { enabled: false, hasToken: false, weight: 5 },
      ip2location: { enabled: false, hasToken: false, weight: 3, fetchedAt: null },
      iplocate: { enabled: false, hasToken: false, weight: 4 },
      vaultAvailable: true,
    });
    expect((await addon({ enabled: true })).json.code).toBe('geoip.ipinfo_token_missing');
    const refused = await addon({ token: 'wrong-token-000000' });
    expect(refused.json.code).toBe('geoip.ipinfo_token_refused');
    expect(refused.text).not.toContain('wrong-token');

    buildIpinfo();
    const enabled = await addon({ token: GOOD_TOKEN, enabled: true });
    expect(enabled.json.data.ipinfo).toMatchObject({ enabled: true, hasToken: true });
    expect(enabled.text).not.toContain(GOOD_TOKEN);
    const { GeoipSourceConfigModel } = await import('../../src/models/geoip.model.ts');
    const stored = await GeoipSourceConfigModel.findById('ipinfo').select('+token').lean();
    expect(stored?.token).toBeTruthy();
    expect(stored?.token).not.toContain(GOOD_TOKEN); // encrypted
    expect((await app.request('POST', '/api/v1/geoip/sources/ipinfo/test')).json.data).toEqual({
      ok: true,
      error: null,
    });

    const run = await sync();
    expect(run.json.data).toMatchObject({ unchanged: false, ipinfo: true });
    expect(run.json.data.sources[0]).toMatchObject({ name: 'ipinfo', records: 100_003 }); // priority order

    // IPinfo wins where it has a country; the registries fill around it.
    const fr = await list('lists/FR?family=4');
    expect(fr.text.split('\n').slice(0, 2)).toEqual(['2.0.1.0/24', '2.0.2.0/24']);
    expect(fr.headers.get('x-hipe-geoip-sources')).toBe('ipinfo,rir');
    expect(fr.headers.get('x-hipe-geoip-attribution')).toMatch(/powered by IPinfo/);
    expect((await list('lists/DE?family=4')).text).toBe('');
    expect((await list('lists/NL?family=4')).text.split('\n')[0]).toBe('2.0.0.0/24');
    expect((await list('lists/DE?family=6')).text).toBe('2001:db9::/33'); // the other half went to FR
    expect((await list('lists/JP?family=4')).text.split('\n')[0]).toBe('60.0.0.0/8');

    const status = (await app.request('GET', '/api/v1/geoip/status')).json.data;
    expect(status).toMatchObject({ ipinfo: true, attribution: expect.stringMatching(/IPinfo/) });
    expect(status.countries.find((c: { code: string }) => c.code === 'FR').v4Disputed).toBe(256); // 2.0.1.0/24
    expect(status.providers.map((p: { name: string; weight: number }) => [p.name, p.weight])).toEqual([
      ['ipinfo', 5],
      ['rir', 2],
    ]);

    // Which source placed an address.
    const lookup = (ip: string) => app.request('GET', `/api/v1/geoip/lookup/${ip}`).then((r) => r.json.data);
    expect(await lookup('2.0.1.7')).toEqual({
      ip: '2.0.1.7',
      family: 4,
      country: 'FR',
      cidr: '2.0.1.0/24',
      source: 'ipinfo',
      votes: [
        { source: 'ipinfo', weight: 5, country: 'FR' },
        { source: 'rir', weight: 2, country: 'DE' },
      ],
    });
    expect(await lookup('2.0.2.9')).toMatchObject({ country: 'FR', cidr: '2.0.2.0/24', source: 'rir' });
    expect(await lookup('2001:db9::1')).toMatchObject({ country: 'DE', cidr: '2001:db9::/33', source: 'rir' });
    expect(await lookup('2001:db9:8000::1')).toMatchObject({ country: 'FR', source: 'ipinfo' });
    expect(await lookup('100.0.0.1')).toMatchObject({ country: null, cidr: null, source: null });
    expect((await app.request('GET', '/api/v1/geoip/lookup/nope')).status).toBe(400);

    // Same files: nothing downloaded again.
    expect((await sync()).json.data).toMatchObject({ unchanged: true, ipinfo: true });
    expect(rir.ipinfoDownloads).toBe(1);

    // The token never reaches reports, the audit journal or the settings export.
    const { JobReportModel } = await import('../../src/models/jobReport.model.ts');
    const { AuditEventModel } = await import('../../src/models/auditEvent.model.ts');
    expect(JSON.stringify(await JobReportModel.find().lean())).not.toContain(GOOD_TOKEN);
    expect(JSON.stringify(await AuditEventModel.find().lean())).not.toContain(GOOD_TOKEN);
    expect((await app.request('GET', '/api/v1/settings/export')).text).not.toContain(GOOD_TOKEN);

    // Disabled: the next run goes back to the registries alone.
    await addon({ enabled: false });
    expect((await sync()).json.data).toMatchObject({ unchanged: false, ipinfo: false });
    expect((await list('lists/DE?family=4')).text).toBe('2.0.1.0/24');
    expect((await list('lists/FR?family=4')).headers.get('x-hipe-geoip-attribution')).toBeNull();

    expect((await addon(undefined, 'DELETE')).status).toBe(204);
    expect((await app.request('GET', '/api/v1/geoip/sources')).json.data.ipinfo).toMatchObject({
      enabled: false,
      hasToken: false,
    });
    const { token } = await app.credential(['geoip:read']);
    expect((await app.request('GET', '/api/v1/geoip/sources', { key: token })).status).toBe(403);
  });

  test('sources: registries can be turned off, at least one source is needed', async () => {
    const rirSource = (enabled: boolean) =>
      app.request('PUT', '/api/v1/geoip/sources/rir', { body: { enabled } }).then((r) => r.json.data);
    expect((await rirSource(false)).rir).toMatchObject({ enabled: false, updatedBy: 'root' });
    const none = await sync();
    expect(none.status).toBe(409);
    expect(none.json.code).toBe('geoip.no_source');

    // IPinfo alone: only what IPinfo places.
    buildIpinfo();
    await app.request('PUT', '/api/v1/geoip/sources/ipinfo', { body: { token: GOOD_TOKEN, enabled: true } });
    const run = await sync();
    expect(run.json.data).toMatchObject({ ipinfo: true });
    expect(run.json.data.sources.map((s: { name: string }) => s.name)).toEqual(['ipinfo']);
    expect((await list('lists/FR?family=4')).text).toBe('2.0.1.0/24');
    expect((await list('lists/US')).text).toBe('');
    expect((await list('lists/FR')).headers.get('x-hipe-geoip-sources')).toBe('ipinfo');

    // Registries back on: both, IPinfo first.
    await rirSource(true);
    const both = await sync();
    expect(both.json.data.sources).toHaveLength(6);
  });

  // IPLocate: 2.0.0.0/24 (FR at the registry) in NL; IP2Location: 2.0.0.0/24 in FR, 2.0.1.0/24 (DE at the registry) in
  // NL. Both: JP ranges to look like the real files (contiguous: they shrink as they are read).
  function buildAddons() {
    const jp = (n: number) => Array.from({ length: n }, (_, i) => `${ip4(0x3c000000 + i * 256)}/24`);
    rir.iplocate = zipArchive([
      {
        name: 'ip-to-country-20261115.csv',
        text: [
          'network,continent_code,country_code,country_name',
          '2.0.0.0/24,EU,NL,Netherlands',
          ...jp(500_000).map((n) => `${n},AS,JP,Japan`),
        ].join('\n'),
      },
    ]);
    const mapped = (n: number) => BigInt(n) + 0xffff00000000n;
    const line = (from: bigint, to: bigint, cc: string, name: string) => `"${from}","${to}","${cc}","${name}"`;
    rir.ip2location = zipArchive([
      { name: 'LICENSE-CC-BY-SA-4.0.TXT', text: 'Creative Commons '.repeat(200) },
      { name: 'README_LITE.TXT', text: 'IP2Location LITE' },
      {
        name: 'IP2LOCATION-LITE-DB1.IPV6.CSV',
        text: [
          line(0n, mapped(0x01ffffff), '-', '-'),
          line(mapped(0x02000000), mapped(0x020000ff), 'FR', 'France'),
          line(mapped(0x02000100), mapped(0x020001ff), 'NL', 'Netherlands'),
          ...Array.from({ length: 200_000 }, (_, i) =>
            line(mapped(0x3c000000 + i * 256), mapped(0x3c000000 + i * 256 + 255), 'JP', 'Japan')
          ),
        ].join('\r\n'),
      },
    ]);
  }

  test('IP2Location and IPLocate add-ons: points decide, files are downloaded only when they change', async () => {
    const source = (name: string, body?: unknown, method = 'PUT') =>
      app.request(method, `/api/v1/geoip/sources/${name}`, { body });
    buildAddons();
    const refused = await source('ip2location', { token: 'wrong-token-000000', enabled: true });
    expect(refused.json.code).toBe('geoip.ip2location_token_refused');
    expect((await source('ip2location', { enabled: true })).json.code).toBe('geoip.ip2location_token_missing');
    expect((await source('iplocate', { token: GOOD_TOKEN })).json.code).toBe('geoip.no_token');
    expect((await source('iplocate', { weight: 11 })).status).toBe(400);
    expect((await source('rir', undefined, 'DELETE')).json.code).toBe('geoip.builtin_source');

    const enabled = await source('ip2location', { token: GOOD_TOKEN, enabled: true });
    expect(enabled.json.data.ip2location).toMatchObject({ enabled: true, hasToken: true, weight: 3 });
    expect(enabled.text).not.toContain(GOOD_TOKEN);
    expect((await source('ip2location/test', undefined, 'POST')).json.data).toEqual({ ok: true, error: null });
    expect((await source('iplocate', { enabled: true })).json.data.iplocate).toMatchObject({ enabled: true });
    expect(rir.ip2locationDownloads).toBe(0); // the token check does not download the file

    const run = await sync();
    expect(run.status).toBe(200);
    expect(run.json.data.sources.map((s: { name: string }) => s.name)).toEqual([
      'iplocate',
      'ip2location',
      'afrinic',
      'apnic',
      'arin',
      'lacnic',
      'ripencc',
    ]);
    expect(run.json.data.sources[0]).toMatchObject({ records: 500_001 });
    expect(run.json.data.sources[1]).toMatchObject({ records: 200_002 });

    // 2.0.0.0/24: IPLocate NL (4) against IP2Location and the registries FR (3 + 2). 2.0.1.0/24: IP2Location NL (3)
    // against the registries DE (2).
    const fr = await list('lists/FR?family=4');
    expect(fr.text.split('\n').slice(0, 2)).toEqual(['2.0.0.0/24', '2.0.2.0/24']);
    expect(fr.headers.get('x-hipe-geoip-sources')).toBe('iplocate,ip2location,rir');
    expect(fr.headers.get('x-hipe-geoip-attribution')).toMatch(/IPLocate\.io.*\| .*IP2Location LITE/);
    expect((await list('lists/NL?family=4')).text.split('\n')[0]).toBe('2.0.1.0/24');
    expect((await list('lists/DE?family=4')).text).toBe('');
    expect((await list('lists/NL?family=6')).text).toBe(''); // no add-on gives IPv6 here: the registries' DE
    const lookup = (ip: string) => app.request('GET', `/api/v1/geoip/lookup/${ip}`).then((r) => r.json.data);
    expect(await lookup('2.0.0.9')).toMatchObject({
      country: 'FR',
      source: 'ip2location',
      votes: [
        { source: 'iplocate', weight: 4, country: 'NL' },
        { source: 'ip2location', weight: 3, country: 'FR' },
        { source: 'rir', weight: 2, country: 'FR' },
      ],
    });
    const status = (await app.request('GET', '/api/v1/geoip/status')).json.data;
    expect(status.countries.find((c: { code: string }) => c.code === 'FR').v4Disputed).toBe(256);
    const iplocateStats = status.providers.find((p: { name: string }) => p.name === 'iplocate');
    expect(iplocateStats.v4Placed - iplocateStats.v4Agreed).toBe(256);

    // More points for IPLocate: it now wins alone. Nothing is downloaded again, the lists are rebuilt.
    await source('iplocate', { weight: 6 });
    expect((await sync()).json.data).toMatchObject({ unchanged: false });
    expect((await list('lists/NL?family=4')).text.split('\n')[0]).toBe('2.0.0.0/23');
    expect([rir.iplocateDownloads, rir.ip2locationDownloads]).toEqual([1, 1]);
    expect((await sync()).json.data).toMatchObject({ unchanged: true });
    const sources = (await app.request('GET', '/api/v1/geoip/sources')).json.data;
    expect(sources.ip2location.fetchedAt).toEqual(expect.any(String));

    // IP2Location: downloaded again only in a new month.
    const { GeoipSnapshotModel, GeoipSourceRangeModel } = await import('../../src/models/geoip.model.ts');
    await GeoipSnapshotModel.updateOne({ _id: 'ip2location' }, { $set: { fetchedAt: new Date('2020-01-10') } });
    expect((await sync()).status).toBe(200);
    expect(rir.ip2locationDownloads).toBe(2);
    expect((await sync()).json.data).toMatchObject({ unchanged: true });
    expect(rir.ip2locationDownloads).toBe(2);

    // A new IPLocate file: downloaded, the previous snapshot cleaned up once unused.
    rir.iplocate = zipArchive([
      {
        name: 'ip-to-country-20261116.csv',
        text: ['network,continent_code,country_code,country_name', '2.0.0.0/24,EU,BE,Belgium']
          .concat(Array.from({ length: 500_000 }, (_, i) => `${ip4(0x3c000000 + i * 256)}/24,AS,JP,Japan`))
          .join('\n'),
      },
    ]);
    expect((await sync()).json.data).toMatchObject({ unchanged: false });
    expect((await list('lists/BE?family=4')).text).toBe('2.0.0.0/24');
    expect(rir.iplocateDownloads).toBe(2);
    expect(await GeoipSourceRangeModel.distinct('checksum', { source: 'iplocate' })).toHaveLength(1);

    // Removed: its token and downloaded data go; the next run does without it.
    expect((await source('ip2location', undefined, 'DELETE')).status).toBe(204);
    expect((await app.request('GET', '/api/v1/geoip/sources')).json.data.ip2location).toMatchObject({
      enabled: false,
      hasToken: false,
      fetchedAt: null,
    });
    const without = await sync();
    expect(without.json.data.providers.map((p: { name: string }) => p.name)).toEqual(['iplocate', 'rir']);
    expect(await GeoipSourceRangeModel.countDocuments({ source: 'ip2location' })).toBe(0);
    const { AuditEventModel } = await import('../../src/models/auditEvent.model.ts');
    expect(JSON.stringify(await AuditEventModel.find().lean())).not.toContain(GOOD_TOKEN);
  });

  test('preview: countries, size and first lines of a list', async () => {
    await sync();
    const preview = (path: string) => app.request('GET', `/api/v1/geoip/preview/${path}`).then((r) => r.json);
    expect((await preview('FR+DE?family=4')).data).toEqual({
      countries: ['DE', 'FR'],
      lines: 600, // FR every other /24 + DE in the first gap: 2.0.0.0/23, 2.0.2.0/24, then 598 /24
      bytes: expect.any(Number),
      sample: expect.arrayContaining(['2.0.0.0/23', '2.0.2.0/24']),
    });
    expect((await preview('FR')).data.sample).toHaveLength(20);
    expect((await preview('XX')).code).toBe('geoip.unknown_country');
  });

  test('an unreachable registry fails the run with its name, and the lists in force stay', async () => {
    await sync();
    rir.unreachable = 'apnic';
    const failed = await sync();
    expect(failed.status).toBe(502);
    expect(failed.json).toMatchObject({ code: 'geoip.download_failed', detail: 'apnic: Timed out' });
    expect((await list('lists/DE?family=4')).text).toBe('2.0.1.0/24');

    // One registry refreshed on its own: the unreachable one is read from its last download.
    buildFiles(['FR|ipv4|9.0.0.0|256']);
    rir.registryDownloads = [];
    const refresh = (file: string) => app.request('POST', `/api/v1/geoip/files/${file}/refresh`);
    const refreshed = await refresh('ripencc');
    expect(refreshed.status).toBe(200);
    expect(refreshed.json.data).toMatchObject({ unchanged: false, refreshed: 'ripencc', downloaded: ['ripencc'] });
    expect(rir.registryDownloads).toEqual(['ripencc']);
    expect((await list('lists/FR?family=4')).text).toContain('9.0.0.0/24');

    // Not again within its pause; another file can be.
    const again = await refresh('ripencc');
    expect(again.status).toBe(429);
    expect(again.json).toMatchObject({ code: 'geoip.refresh_too_soon', retryAt: expect.any(String) });
    expect((await refresh('arin')).json.data).toMatchObject({ unchanged: true, downloaded: [] }); // same MD5
    expect((await refresh('ipinfo')).json.code).toBe('geoip.source_disabled');
    expect((await refresh('nope')).status).toBe(400);

    const files = (await app.request('GET', '/api/v1/geoip/sources')).json.data.files;
    expect(files.ripencc).toMatchObject({
      fetchedAt: expect.any(String),
      refreshedAt: expect.any(String),
      nextRefreshAt: expect.any(String),
      recentDownloads: 2,
    });
    expect(files.ipinfo).toMatchObject({ fetchedAt: null, nextRefreshAt: null, recentDownloads: 0 });
    const { AuditEventModel } = await import('../../src/models/auditEvent.model.ts');
    expect(await AuditEventModel.countDocuments({ action: 'geoip.file.refresh' })).toBe(4); // refused ones too
  });

  test('download quotas: IP2Location at most 3 downloads in 30 days, refreshes included', async () => {
    buildAddons();
    await app.request('PUT', '/api/v1/geoip/sources/ip2location', { body: { token: GOOD_TOKEN, enabled: true } });
    const { GeoipFileUsageModel } = await import('../../src/models/geoip.model.ts');
    const day = 24 * 3600_000;
    const now = Date.now();
    await GeoipFileUsageModel.create({
      _id: 'ip2location',
      downloads: [new Date(now - 20 * day), new Date(now - 10 * day), new Date(now - 2 * day)],
    });
    const refused = await app.request('POST', '/api/v1/geoip/files/ip2location/refresh');
    expect(refused.status).toBe(429);
    // Room again when the oldest download leaves the 30-day window.
    expect(Date.parse(refused.json.retryAt)).toBeCloseTo(now + 10 * day, -5);
    expect(rir.ip2locationDownloads).toBe(0);

    await GeoipFileUsageModel.updateOne({ _id: 'ip2location' }, { $set: { downloads: [] } });
    const ok = await app.request('POST', '/api/v1/geoip/files/ip2location/refresh');
    expect(ok.json.data).toMatchObject({
      refreshed: 'ip2location',
      downloaded: expect.arrayContaining(['ip2location']),
    });
    expect(rir.ip2locationDownloads).toBe(1);
    // A refresh forces IP2Location's download, but only once a day.
    expect((await app.request('POST', '/api/v1/geoip/files/ip2location/refresh')).status).toBe(429);
    expect(rir.ip2locationDownloads).toBe(1);
  });

  test('flags: the country of each IP entry, from the in-memory index', async () => {
    const { refreshGeoipIndex, geoOfText, _resetGeoipIndexForTests } = await import(
      '../../src/services/geoip/geoipIndex.ts'
    );
    _resetGeoipIndexForTests();
    for (const value of ['2.0.0.5', '2.0.1.0/24', '2.0.0.0/22', '10.0.0.1', '2001:db8::1']) {
      const created = await app.request('POST', '/api/v1/ips', {
        body: { value, list: 'blacklist', source: 'manual' },
      });
      expect(created.status).toBe(201);
    }
    // No GeoIP data yet: no flag.
    expect((await app.request('GET', '/api/v1/ips?limit=10')).json.data[0].geo).toBeNull();

    await sync();
    await refreshGeoipIndex();
    const byCidr = Object.fromEntries(
      (await app.request('GET', '/api/v1/ips?limit=10')).json.data.map((e: { cidr: string; geo: unknown }) => [
        e.cidr,
        e.geo,
      ])
    );
    expect(byCidr['2.0.0.5/32']).toEqual({ country: 'FR', mixed: false });
    expect(byCidr['2.0.1.0/24']).toEqual({ country: 'DE', mixed: false });
    expect(byCidr['2.0.0.0/22']).toEqual({ country: 'FR', mixed: true }); // FR, DE, FR, then a gap
    expect(byCidr['10.0.0.1/32']).toEqual({ country: null, mixed: false });
    expect(byCidr['2001:db8::1/128']).toEqual({ country: 'FR', mixed: false });

    const one = (await app.request('GET', '/api/v1/ips?limit=10')).json.data[0];
    expect((await app.request('GET', `/api/v1/ips/${one._id}`)).json.data.geo).toEqual(one.geo);
    expect((await app.request('GET', '/api/v1/ips/lookup/2.0.1.9')).json.data.geo).toEqual({
      country: 'DE',
      mixed: false,
    });
    expect(geoOfText('not an ip')).toBeNull();

    // A new dataset: the index follows.
    buildIpinfo();
    await app.request('PUT', '/api/v1/geoip/sources/ipinfo', { body: { token: GOOD_TOKEN, enabled: true } });
    await sync();
    await refreshGeoipIndex();
    expect(geoOfText('2.0.1.9')).toEqual({ country: 'FR', mixed: false }); // IPinfo places it in FR now
  });
});
