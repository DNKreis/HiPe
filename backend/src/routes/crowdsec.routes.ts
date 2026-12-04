import { dataEnvelope, idParamsSchema } from '@hipe/shared/schemas/common.ts';
import {
  allowlistAddBodySchema,
  allowlistCreateBodySchema,
  allowlistRemoveBodySchema,
  allowlistsQuerySchema,
  banBodySchema,
  createCrowdSecInstanceBodySchema,
  crowdSecInstanceSchema,
  decisionsQuerySchema,
  unblockBodySchema,
  updateCrowdSecInstanceBodySchema,
} from '@hipe/shared/schemas/crowdsec.schemas.ts';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { AppError } from '../errors.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { rateLimit } from '../middleware/rateLimit.ts';
import {
  addAllowlistEntry,
  createAllowlist,
  listAllowlists,
  removeAllowlistEntry,
} from '../services/crowdsec/allowlist.service.ts';
import { banTarget, unblockTarget } from '../services/crowdsec/controlActions.service.ts';
import { listActiveDecisions } from '../services/crowdsec/decisionView.service.ts';
import {
  createInstance,
  deleteInstance,
  getInstance,
  listInstances,
  testInstance,
  updateInstance,
} from '../services/crowdsec/instance.service.ts';
import { runInstanceSyncNow } from '../services/crowdsec/syncWorker.ts';
import { isVaultAvailable } from '../services/secrets/vault.service.ts';

// Administration of the CrowdSec integration. Credentials are write-only: responses only say whether they are set
// (hasMachineCredentials / hasBouncerKey).
const api = new ApiRouter('/crowdsec', { access: 'admin', tags: ['CrowdSec'] });

// Outbound calls triggered by a user are throttled.
const testLimiter = rateLimit({ windowMs: 60_000, max: 10 });
const actionLimiter = rateLimit({ windowMs: 60_000, max: 30 });

const looseObject = (id: string, description: string) => z.object({}).loose().meta({ id, description });
const testResultSchema = looseObject(
  'CrowdSecTestResult',
  'Reachability and authentication status, never LAPI content'
);
const syncSummarySchema = looseObject('CrowdSecSyncSummary', 'Counters of one synchronisation cycle');
const decisionsPageSchema = looseObject(
  'CrowdSecDecisionsPage',
  'Active decisions, pagination and per-instance status'
);
const actionResultSchema = looseObject('CrowdSecActionResult', 'Outcome on HiPe and on each targeted instance');
const allowlistsPageSchema = looseObject(
  'CrowdSecAllowlistsPage',
  'Allowlist entries of the active instances, with their HiPe state, and per-instance status'
);
const allowlistResultSchema = looseObject('CrowdSecAllowlistResult', 'Instance, allowlist and value changed');

api.add({
  method: 'get',
  path: '/status',
  access: 'ips:read',
  summary: 'State of the CrowdSec integration (vault, instance counts)',
  responses: {
    200: {
      description: 'State',
      schema: dataEnvelope(
        z.object({
          vaultAvailable: z.boolean(),
          instanceCount: z.number().int(),
          activeInstanceCount: z.number().int(),
        })
      ),
    },
  },
  handler: async (_input, _req, res) => {
    const instances = await listInstances();
    res.json({
      success: true,
      data: {
        vaultAvailable: isVaultAvailable(),
        instanceCount: instances.length,
        activeInstanceCount: instances.filter((i) => i.active).length,
      },
    });
  },
});

api.add({
  method: 'get',
  path: '/instances',
  summary: 'List CrowdSec instances (without any secret)',
  responses: { 200: { description: 'Instances', schema: dataEnvelope(z.array(crowdSecInstanceSchema)) } },
  handler: async (_input, _req, res) => {
    res.json({ success: true, data: await listInstances() });
  },
});

api.add({
  method: 'post',
  path: '/instances',
  summary: 'Add a CrowdSec instance',
  description:
    'Credentials (machineId/machinePassword, bouncerKey) are encrypted at rest and never returned. The instance is ' +
    'created inactive by default: test the connection before activating it.',
  body: createCrowdSecInstanceBodySchema,
  responses: {
    201: { description: 'Created instance', schema: dataEnvelope(crowdSecInstanceSchema) },
    400: { description: 'Invalid request or refused URL' },
    409: { description: 'Duplicate name (crowdsec.instance_duplicate_name)' },
    503: { description: 'Secret vault locked (vault.unavailable)' },
  },
  handler: async ({ body }, req, res) => {
    res.status(201).json({ success: true, data: await createInstance(body, requestActor(req)) });
  },
});

api.add({
  method: 'get',
  path: '/instances/:id',
  summary: 'Get an instance (without any secret)',
  params: idParamsSchema,
  responses: {
    200: { description: 'Instance', schema: dataEnvelope(crowdSecInstanceSchema) },
    404: { description: 'Not found (crowdsec.instance_not_found)' },
  },
  handler: async ({ params }, _req, res) => {
    res.json({ success: true, data: await getInstance(params.id) });
  },
});

api.add({
  method: 'put',
  path: '/instances/:id',
  summary: 'Update an instance',
  description: 'A credential absent from the request is left unchanged; use `clearCredentials` to remove one.',
  params: idParamsSchema,
  body: updateCrowdSecInstanceBodySchema,
  responses: {
    200: { description: 'Updated instance', schema: dataEnvelope(crowdSecInstanceSchema) },
    404: { description: 'Not found (crowdsec.instance_not_found)' },
  },
  handler: async ({ params, body }, req, res) => {
    res.json({ success: true, data: await updateInstance(params.id, body, requestActor(req)) });
  },
});

api.add({
  method: 'delete',
  path: '/instances/:id',
  summary: 'Delete an instance',
  params: idParamsSchema,
  responses: {
    204: { description: 'Deleted' },
    404: { description: 'Not found (crowdsec.instance_not_found)' },
  },
  handler: async ({ params }, req, res) => {
    await deleteInstance(params.id, requestActor(req));
    res.status(204).send();
  },
});

api.add({
  method: 'post',
  path: '/instances/:id/test',
  summary: 'Test the connection and authentication to the LAPI of an instance',
  description: 'Limited to 10 calls per minute. The result holds statuses and an error code only.',
  middleware: [testLimiter],
  params: idParamsSchema,
  responses: {
    200: { description: 'Test result', schema: dataEnvelope(testResultSchema) },
    404: { description: 'Not found (crowdsec.instance_not_found)' },
    429: { description: 'Too many requests (request.rate_limited)' },
  },
  handler: async ({ params }, req, res) => {
    res.json({ success: true, data: await testInstance(params.id, requestActor(req)) });
  },
});

api.add({
  method: 'post',
  path: '/instances/:id/sync',
  summary: 'Run a full synchronisation of an instance now',
  description: 'Full reconciliation with the current LAPI state. The instance must be active. 10 calls per minute.',
  middleware: [testLimiter],
  params: idParamsSchema,
  responses: {
    200: { description: 'Synchronisation counters', schema: dataEnvelope(syncSummarySchema) },
    409: { description: 'Instance inactive (crowdsec.instance_inactive)' },
    502: { description: 'Synchronisation failed (crowdsec.sync_failed, connector code in `reason`)' },
  },
  handler: async ({ params }, _req, res) => {
    const outcome = await runInstanceSyncNow(params.id);
    if (outcome.status === 'inactive') {
      throw new AppError(
        409,
        'crowdsec.instance_inactive',
        'Instance inactive or not found: activate it before synchronising'
      );
    }
    if (outcome.status === 'error') {
      throw new AppError(502, 'crowdsec.sync_failed', `Synchronisation failed (${outcome.code})`, {
        reason: outcome.code,
      });
    }
    res.json({ success: true, data: outcome.summary });
  },
});

api.add({
  method: 'get',
  path: '/decisions',
  access: 'ips:read',
  summary: 'Active decisions of the CrowdSec instances (read-only)',
  description:
    'Reads the LAPI of each active instance without moving the synchronisation cursor. By default only the ' +
    'origins imported by the instance and "hipe" are listed; origins=* lists every origin. An unreachable ' +
    'instance does not prevent listing the others.',
  query: decisionsQuerySchema,
  responses: { 200: { description: 'Page of decisions', schema: dataEnvelope(decisionsPageSchema) } },
  handler: async ({ query }, _req, res) => {
    const data = await listActiveDecisions({
      instanceIds: query.instanceIds,
      search: query.search,
      type: query.type,
      origins: query.origins?.includes('*') ? '*' : query.origins,
      page: query.page,
      limit: query.limit,
    });
    res.json({ success: true, data });
  },
});

api.add({
  method: 'post',
  path: '/actions/unblock',
  access: 'ips:write',
  summary: 'Unblock an IP or a CIDR (HiPe and CrowdSec instances)',
  description:
    'Removes the exact blacklist entry from HiPe and the exact decisions on each targeted instance (every active ' +
    'instance by default). Covering range decisions are only removed with includeRanges. whitelistTtlSeconds then ' +
    'whitelists the target for a limited time: a whitelisted IP is allowed by forward-auth. A failing instance ' +
    'does not stop the others (complete=false and details per instance).',
  middleware: [actionLimiter],
  body: unblockBodySchema,
  responses: {
    200: { description: 'Outcome per instance', schema: dataEnvelope(actionResultSchema) },
    409: { description: 'No active instance, or list conflict' },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await unblockTarget(body, requestActor(req)) });
  },
});

api.add({
  method: 'post',
  path: '/actions/ban',
  access: 'ips:write',
  summary: 'Ban an IP or a CIDR (HiPe and CrowdSec instances)',
  description:
    'Creates the HiPe blacklist entry (manual source, expiry = duration) then a ban of origin "hipe" on each ' +
    'targeted instance. Refused when the target is whitelisted, private or too broad.',
  middleware: [actionLimiter],
  body: banBodySchema,
  responses: {
    200: { description: 'Outcome per instance', schema: dataEnvelope(actionResultSchema) },
    409: { description: 'Whitelisted, already in another list, or no active instance' },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await banTarget(body, requestActor(req)) });
  },
});

// --- Allowlists ---------------------------------------------------------------------------------------------------

api.add({
  method: 'get',
  path: '/allowlists',
  access: 'ips:read',
  summary: 'Allowlists of the CrowdSec instances, with their entries',
  description:
    'Read through the LAPI with the machine account of each active instance (CrowdSec 1.6.8 or later). Each entry ' +
    'says whether HiPe whitelists or blacklists it. `writable` tells whether a relay can change the instance lists.',
  query: allowlistsQuerySchema,
  responses: { 200: { description: 'Entries and per-instance status', schema: dataEnvelope(allowlistsPageSchema) } },
  handler: async ({ query }, _req, res) => {
    res.json({ success: true, data: await listAllowlists({ instanceIds: query.instanceIds }) });
  },
});

const allowlistErrors = {
  404: { description: 'Instance or allowlist not found' },
  409: { description: 'Instance inactive, no relay, or list managed from the CrowdSec console' },
  502: { description: 'The relay failed (crowdsec.allowlist_failed, connector code in `reason`)' },
};

api.add({
  method: 'post',
  path: '/allowlists/add',
  access: 'ips:write',
  summary: 'Add an IP or a CIDR to a CrowdSec allowlist (through the relay)',
  description:
    'Adds to `allowlist`, or to the allowlist the instance manages by default. Without durationSeconds the entry ' +
    'never expires. Ranges broader than /16 (IPv4) or /32 (IPv6) are refused.',
  middleware: [actionLimiter],
  body: allowlistAddBodySchema,
  responses: { 200: { description: 'Added', schema: dataEnvelope(allowlistResultSchema) }, ...allowlistErrors },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await addAllowlistEntry(body, requestActor(req)) });
  },
});

api.add({
  method: 'post',
  path: '/allowlists/remove',
  access: 'ips:write',
  summary: 'Remove an entry from a CrowdSec allowlist (through the relay)',
  description:
    'The value is given as listed by GET /allowlists. removeHipeWhitelist also deletes the exact HiPe whitelist ' +
    'entry. CrowdSec may then decide on the address again; ban it with /actions/ban if needed.',
  middleware: [actionLimiter],
  body: allowlistRemoveBodySchema,
  responses: { 200: { description: 'Removed', schema: dataEnvelope(allowlistResultSchema) }, ...allowlistErrors },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await removeAllowlistEntry(body, requestActor(req)) });
  },
});

api.add({
  method: 'post',
  path: '/allowlists/create',
  access: 'admin',
  summary: 'Create an allowlist on an instance (through the relay)',
  description: 'Creates `name`, or the allowlist the instance manages by default.',
  middleware: [actionLimiter],
  body: allowlistCreateBodySchema,
  responses: {
    201: { description: 'Created', schema: dataEnvelope(z.object({ name: z.string() })) },
    ...allowlistErrors,
  },
  handler: async ({ body }, req, res) => {
    res.status(201).json({ success: true, data: await createAllowlist(body, requestActor(req)) });
  },
});

export default api;
