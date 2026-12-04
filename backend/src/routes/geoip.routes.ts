import { BUILTIN_GEOIP_GROUPS, GEOIP_GROUP_NAME } from '@hipe/shared/geoip.ts';
import { dataEnvelope } from '@hipe/shared/schemas/common.ts';
import {
  type GeoipSourceName,
  geoipFileNameSchema,
  geoipLookupSchema,
  geoipPreviewSchema,
  geoipRunSchema,
  geoipSourceNameSchema,
  geoipSourcesSchema,
  geoipStatusSchema,
  updateGeoipSourceBodySchema,
} from '@hipe/shared/schemas/geoip.schemas.ts';
import type { Response } from 'express';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { AppError } from '../errors.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { GEOIP_JOB, scheduler } from '../jobs/index.ts';
import type { GeoipDatasetRecord } from '../models/geoip.model.ts';
import { recordAudit } from '../services/audit.service.ts';
import { findUsableCredential } from '../services/credential.service.ts';
import {
  assertRefreshAllowed,
  type GeoipRunResult,
  geoipGroups,
  listGeoipCountries,
  lookupGeoip,
  previewGeoipList,
  resolveGeoipCodes,
  writeGeoipList,
} from '../services/geoip/geoip.service.ts';
import {
  ATTRIBUTIONS,
  checkSourceToken,
  getGeoipSources,
  removeGeoipSource,
  updateGeoipSource,
} from '../services/geoip/geoipSources.service.ts';
import type { Family } from '../services/geoip/rirData.ts';
import { isVaultAvailable } from '../services/secrets/vault.service.ts';

// GeoIP lists for firewalls and scripts: CIDRs by country, from the RIR delegation files (country a block is
// registered in) and, when enabled, IPinfo Lite, IPLocate and IP2Location LITE (country where an address is used);
// where they disagree, the country with the most points wins. Plain text, one CIDR per line, like the firewall feed.
// A credential with the geoip:read scope authenticates them, in a header (bearer token, or basic auth with the token
// as password) or in the URL path.
const api = new ApiRouter('/geoip', { access: 'geoip:read', tags: ['GeoIP'] });

const FAMILIES = { '4': [4], '6': [6], all: [4, 6] } as const satisfies Record<string, readonly Family[]>;
const querySchema = z.object({
  family: z.enum(['4', '6', 'all']).default('all').meta({ description: 'IPv4 only, IPv6 only, or both (IPv4 first)' }),
});

const expressionSchema = z
  .string()
  .min(1)
  .max(1000)
  .meta({
    description:
      'Country codes joined by + or , (union) and - (exclusion), read from left to right; ALL is every country, ' +
      '@name a group. E.g. FR, FR+BE+NL, ALL-RU-CN, @europe-RU.',
    example: 'FR+BE+NL',
  });
const groupNameSchema = z
  .string()
  .regex(GEOIP_GROUP_NAME)
  .meta({ description: 'Built-in or custom group', example: 'europe' });

const listResponse = {
  description: 'CIDRs, one per line (IPv4 then IPv6)',
  schema: z.string().meta({ example: '2.0.0.0/12\n5.39.0.0/17\n2001:41d0::/32' }),
  contentType: 'text/plain',
};
const listErrors = {
  400: { description: 'Invalid expression, unknown country or group (geoip.invalid_expression, geoip.unknown_*)' },
  503: { description: 'No synchronisation has completed yet (geoip.not_ready)' },
};

// The sources of a dataset (one built before the points existed only lists its files).
function providerNames(dataset: GeoipDatasetRecord): GeoipSourceName[] {
  if (dataset.providers?.length) return dataset.providers.map((p) => p.name);
  return dataset.sources.some((s) => s.name === 'ipinfo') ? ['ipinfo', 'rir'] : ['rir'];
}

function attributionOf(providers: GeoipSourceName[]): string | null {
  const notices = providers.map((name) => ATTRIBUTIONS[name]).filter((n): n is string => Boolean(n));
  return notices.length > 0 ? notices.join(' | ') : null;
}

async function sendList(res: Response, expression: string, family: keyof typeof FAMILIES) {
  const { dataset, codes } = await resolveGeoipCodes(expression);
  res.type('text/plain');
  res.setHeader('Last-Modified', dataset.syncedAt.toUTCString());
  res.setHeader('X-HiPe-GeoIP-Countries', codes.join(',') || '-');
  const providers = providerNames(dataset);
  res.setHeader('X-HiPe-GeoIP-Sources', providers.join(','));
  // CC BY-SA 4.0: lists built with an add-on's data carry its attribution (a text list has no room for it).
  const attribution = attributionOf(providers);
  if (attribution) res.setHeader('X-HiPe-GeoIP-Attribution', attribution);
  await writeGeoipList((text) => res.write(text), dataset.generation, codes, [...FAMILIES[family]]);
  res.end();
}

function groupExpression(name: string): string {
  const expression = geoipGroups()[name] ?? BUILTIN_GEOIP_GROUPS[name];
  if (expression === undefined) throw new AppError(404, 'geoip.unknown_group', `Unknown GeoIP group: ${name}`);
  return expression;
}

api.add({
  method: 'get',
  path: '/status',
  access: 'authenticated',
  summary: 'GeoIP dataset: last synchronisation, countries, groups',
  description: 'For the web UI and monitoring. ready is false until the first synchronisation completes.',
  responses: { 200: { description: 'Status', schema: dataEnvelope(geoipStatusSchema) } },
  handler: async (_input, _req, res) => {
    const { dataset, countries } = await listGeoipCountries();
    const custom = geoipGroups();
    res.json({
      success: true,
      data: {
        ready: dataset !== null,
        syncedAt: dataset?.syncedAt.toISOString() ?? null,
        sources: dataset?.sources ?? [],
        countries,
        providers: dataset?.providers ?? [],
        ipinfo: dataset ? providerNames(dataset).includes('ipinfo') : false,
        attribution: dataset ? attributionOf(providerNames(dataset)) : null,
        groups: [
          ...Object.entries(BUILTIN_GEOIP_GROUPS).map(([name, expression]) => ({ name, expression, builtin: true })),
          ...Object.entries(custom).map(([name, expression]) => ({ name, expression, builtin: false })),
        ],
      },
    });
  },
});

api.add({
  method: 'get',
  path: '/lists/:expression',
  summary: 'CIDRs of countries, one per line',
  description: 'Basic auth: any user name, the token as password.',
  params: z.object({ expression: expressionSchema }),
  query: querySchema,
  responses: { 200: listResponse, ...listErrors },
  handler: async ({ params, query }, _req, res) => {
    await sendList(res, params.expression, query.family);
  },
});

api.add({
  method: 'get',
  path: '/groups/:name',
  summary: 'CIDRs of a group, one per line',
  description:
    'Built-in groups: africa, americas, asia, europe, oceania, eu_members; custom ones: geoip.groups setting.',
  params: z.object({ name: groupNameSchema }),
  query: querySchema,
  responses: { 200: listResponse, ...listErrors, 404: { description: 'Unknown group (geoip.unknown_group)' } },
  handler: async ({ params, query }, _req, res) => {
    await sendList(res, groupExpression(params.name), query.family);
  },
});

// --- Sources (administrators) -------------------------------------------------------------------------------------

const sourcesState = async () => ({ ...(await getGeoipSources()), vaultAvailable: isVaultAvailable() });
const sourcesResponse = { description: 'Sources', schema: dataEnvelope(geoipSourcesSchema) };
const sourceParams = z.object({
  name: geoipSourceNameSchema.meta({ description: 'rir (the registries), ipinfo, ip2location or iplocate' }),
});

api.add({
  method: 'get',
  path: '/sources',
  access: 'admin',
  summary: 'Sources of the GeoIP lists: registries, IPinfo, IP2Location, IPLocate, and their points',
  description: 'Tokens are never returned, only whether one is stored.',
  responses: { 200: sourcesResponse },
  handler: async (_input, _req, res) => {
    res.json({ success: true, data: await sourcesState() });
  },
});

api.add({
  method: 'put',
  path: '/sources/:name',
  access: 'admin',
  summary: 'A source: enable, disable, set its points or its token',
  description:
    'Applied at the next synchronisation. The registries are enabled by default; IPinfo and IP2Location need the ' +
    'token of an account (checked with the provider, then stored in the secret vault: HIPE_SECRET_PASSPHRASE ' +
    'needed); IPLocate needs none. Where sources disagree on an address, each gives its points (weight, 1 to 10) ' +
    'to the country it says and the most points win; a tie goes to the first source in the order ipinfo, ' +
    'iplocate, ip2location, rir. With no source enabled, a synchronisation fails (geoip.no_source).',
  params: sourceParams,
  body: updateGeoipSourceBodySchema,
  responses: {
    200: sourcesResponse,
    400: { description: 'Token refused or missing (geoip.<name>_token_refused, geoip.<name>_token_missing)' },
    503: { description: 'Secret vault locked (vault.unavailable)' },
  },
  handler: async ({ params, body }, req, res) => {
    await updateGeoipSource(params.name, body, requestActor(req));
    res.json({ success: true, data: await sourcesState() });
  },
});

api.add({
  method: 'post',
  path: '/sources/:name/test',
  access: 'admin',
  summary: 'A source with a token: check the stored token',
  description: 'IP2Location: asks for a download link without downloading the file.',
  params: sourceParams,
  responses: {
    200: {
      description: 'Outcome',
      schema: dataEnvelope(z.object({ ok: z.boolean(), error: z.string().nullable() })),
    },
  },
  handler: async ({ params }, _req, res) => {
    res.json({ success: true, data: await checkSourceToken(params.name) });
  },
});

api.add({
  method: 'delete',
  path: '/sources/:name',
  access: 'admin',
  summary: 'An add-on: remove it, its token and its downloaded data',
  description: 'The lists keep its data until the next synchronisation. The registries cannot be removed.',
  params: sourceParams,
  responses: { 204: { description: 'Removed' }, 400: { description: 'The registries (geoip.builtin_source)' } },
  handler: async ({ params }, req, res) => {
    await removeGeoipSource(params.name, requestActor(req));
    res.status(204).send();
  },
});

api.add({
  method: 'post',
  path: '/files/:file/refresh',
  access: 'admin',
  summary: 'Refresh one file of the sources now (a registry, IPinfo, IPLocate or IP2Location), then the lists',
  description:
    'Checks that file with its provider and downloads it when it changed (IP2Location: downloaded whatever the ' +
    'month), the other files being read from what was last downloaded; then rebuilds the lists. Limited to stay ' +
    'within what providers allow: a pause between two refreshes of a file (10 min for the registries and ' +
    'IPLocate, 30 min for IPinfo, 24 h for IP2Location) and, for IPinfo, at most 8 downloads in 24 h; for ' +
    'IP2Location, 3 in 30 days. Runs under the GeoIP job lock.',
  params: z.object({ file: geoipFileNameSchema }),
  responses: {
    200: { description: 'Outcome', schema: dataEnvelope(geoipRunSchema) },
    409: {
      description: 'Its source is not enabled (geoip.source_disabled), or the job is running (job.already_running)',
    },
    429: { description: 'Refreshed too recently or quota used up (geoip.refresh_too_soon, retryAt)' },
    502: { description: 'The download failed (geoip.download_failed): the lists in force stay' },
  },
  handler: async ({ params }, req, res) => {
    await recordAudit(
      { action: 'geoip.file.refresh', targetType: 'geoip_source', targetName: params.file },
      requestActor(req)
    );
    await assertRefreshAllowed(params.file); // refused here: not a failed job run
    res.json({
      success: true,
      data: await scheduler.runNow<GeoipRunResult>(GEOIP_JOB, requestActor(req), { refresh: params.file }),
    });
  },
});

// --- Tools (signed in: the GeoIP page) ----------------------------------------------------------------------------

api.add({
  method: 'get',
  path: '/lookup/:ip',
  access: 'authenticated',
  summary: 'Country of an address in the lists, and the source that placed it',
  params: z.object({ ip: z.string().min(2).max(64).meta({ example: '193.51.24.1' }) }),
  responses: {
    200: { description: 'Lookup', schema: dataEnvelope(geoipLookupSchema) },
    400: { description: 'Not an IP address (request.validation_failed)' },
    503: { description: 'No synchronisation has completed yet (geoip.not_ready)' },
  },
  handler: async ({ params }, _req, res) => {
    res.json({ success: true, data: await lookupGeoip(params.ip) });
  },
});

api.add({
  method: 'get',
  path: '/preview/:expression',
  access: 'authenticated',
  summary: 'What a list would hold: countries, number of lines, size, first lines',
  params: z.object({ expression: expressionSchema }),
  query: querySchema,
  responses: { 200: { description: 'Preview', schema: dataEnvelope(geoipPreviewSchema) }, ...listErrors },
  handler: async ({ params, query }, _req, res) => {
    res.json({ success: true, data: await previewGeoipList(params.expression, [...FAMILIES[query.family]]) });
  },
});

// Token in the URL, for firewalls that cannot send credentials. Checked before anything else: a wrong token answers
// like an unknown route.
async function tokenAllowed(token: unknown, res: Response): Promise<boolean> {
  const credential = await findUsableCredential(String(token));
  if (credential?.scopes.includes('geoip:read')) return true;
  res.status(404).send('');
  return false;
}

function familyOf(raw: unknown): keyof typeof FAMILIES {
  const parsed = querySchema.safeParse(raw);
  if (!parsed.success) throw new AppError(400, 'request.validation_failed', 'family must be 4, 6 or all');
  return parsed.data.family;
}

const tokenParam = z
  .string()
  .meta({ description: 'A credential token with the geoip:read scope. A wrong one answers 404.' });
const TOKEN_NOTE =
  'For firewalls that cannot send credentials. The URL is then a secret: prefer the header form when possible.';

api.add({
  method: 'get',
  path: '/t/:token/lists/:expression',
  access: 'urlToken',
  summary: 'CIDRs of countries, token in the URL',
  description: TOKEN_NOTE,
  params: z.object({ token: tokenParam, expression: expressionSchema }),
  query: querySchema,
  manualValidation: true,
  responses: { 200: listResponse, ...listErrors, 404: { description: 'Wrong token' } },
  handler: async (_input, req, res) => {
    if (!(await tokenAllowed(req.params.token, res))) return;
    await sendList(res, String(req.params.expression), familyOf(req.query));
  },
});

api.add({
  method: 'get',
  path: '/t/:token/groups/:name',
  access: 'urlToken',
  summary: 'CIDRs of a group, token in the URL',
  description: TOKEN_NOTE,
  params: z.object({ token: tokenParam, name: groupNameSchema }),
  query: querySchema,
  manualValidation: true,
  responses: { 200: listResponse, ...listErrors, 404: { description: 'Wrong token, or unknown group' } },
  handler: async (_input, req, res) => {
    if (!(await tokenAllowed(req.params.token, res))) return;
    await sendList(res, groupExpression(String(req.params.name)), familyOf(req.query));
  },
});

export default api;
