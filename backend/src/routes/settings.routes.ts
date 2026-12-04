import { dataEnvelope } from '@hipe/shared/schemas/common.ts';
import { settingStateSchema, updateSettingsBodySchema } from '@hipe/shared/settings.ts';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { exportSettings, importSettings, listSettings, updateSettings } from '../services/settings.service.ts';

// In-app settings (registry: shared/settings.ts), applied at once on every replica.
const api = new ApiRouter('/settings', { access: 'admin', tags: ['Settings'] });

const settingsListSchema = dataEnvelope(z.array(settingStateSchema));

api.add({
  method: 'get',
  path: '/',
  summary: 'Every setting: value in force, default, and where the value comes from',
  responses: { 200: { description: 'Settings', schema: settingsListSchema } },
  handler: async (_input, _req, res) => {
    res.json({ success: true, data: listSettings() });
  },
});

api.add({
  method: 'put',
  path: '/',
  summary: 'Change settings (all or none)',
  description:
    'Only the listed keys change; null resets one to its default. A setting forced by its environment variable ' +
    'cannot be changed here (settings.locked_by_env).',
  body: updateSettingsBodySchema,
  responses: {
    200: { description: 'Settings after the change', schema: settingsListSchema },
    400: { description: 'Unknown key or invalid value (request.validation_failed, with the field errors)' },
    409: { description: 'Set by the environment (settings.locked_by_env)' },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await updateSettings(body.values, requestActor(req)) });
  },
});

const exportSchema = z
  .object({
    format: z.literal('hipe-settings'),
    version: z.literal(1),
    exportedAt: z.string(),
    values: z.record(z.string(), z.unknown()),
  })
  .meta({ id: 'SettingsExport' });

api.add({
  method: 'get',
  path: '/export',
  summary: 'Export the settings saved from the UI (JSON)',
  description: 'Neither the defaults nor the values forced by the environment: what another instance needs.',
  responses: { 200: { description: 'Export', schema: exportSchema } },
  handler: async (_input, _req, res) => {
    res.setHeader('Content-Disposition', 'attachment; filename="hipe-settings.json"');
    res.json(exportSettings());
  },
});

api.add({
  method: 'post',
  path: '/import',
  summary: 'Import an export (all or none)',
  description: 'Settings forced by the environment of this instance are skipped and listed as such.',
  body: exportSchema,
  responses: {
    200: {
      description: 'Settings applied and skipped',
      schema: dataEnvelope(z.object({ applied: z.array(z.string()), skipped: z.array(z.string()) })),
    },
    400: { description: 'Unknown key or invalid value (request.validation_failed)' },
  },
  handler: async ({ body }, req, res) => {
    res.json({ success: true, data: await importSettings(body.values, requestActor(req)) });
  },
});

export default api;
