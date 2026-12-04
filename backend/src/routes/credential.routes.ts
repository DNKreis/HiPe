import {
  createCredentialBodySchema,
  createdCredentialSchema,
  credentialSchema,
} from '@hipe/shared/schemas/admin.schemas.ts';
import { dataEnvelope, idParamsSchema } from '@hipe/shared/schemas/common.ts';
import { bulkDeleteResultSchema } from '@hipe/shared/schemas/ip.schemas.ts';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import {
  createCredential,
  listCredentials,
  purgeRevokedCredentials,
  revokeCredential,
} from '../services/credential.service.ts';

const api = new ApiRouter('/credentials', { access: 'admin', tags: ['API credentials'] });

api.add({
  method: 'post',
  path: '/',
  summary: 'Create an API credential',
  description: 'The token is returned once, in this response only.',
  body: createCredentialBodySchema,
  responses: {
    201: { description: 'Created credential and its token', schema: dataEnvelope(createdCredentialSchema) },
  },
  handler: async ({ body }, req, res) => {
    res.status(201).json({ success: true, data: await createCredential(body, requestActor(req)) });
  },
});

api.add({
  method: 'get',
  path: '/',
  summary: 'List API credentials (never their token)',
  description: 'Revoked credentials are listed after the others.',
  responses: { 200: { description: 'Credentials', schema: dataEnvelope(z.array(credentialSchema)) } },
  handler: async (_input, _req, res) => {
    res.json({ success: true, data: await listCredentials() });
  },
});

// Before /:id, which would take "revoked" for an id.
api.add({
  method: 'delete',
  path: '/revoked',
  summary: 'Delete the revoked API credentials',
  description: 'Tidies the list. The audit journal keeps their names.',
  responses: { 200: { description: 'Number deleted', schema: dataEnvelope(bulkDeleteResultSchema) } },
  handler: async (_input, req, res) => {
    res.json({ success: true, data: { deleted: await purgeRevokedCredentials(requestActor(req)) } });
  },
});

api.add({
  method: 'delete',
  path: '/:id',
  summary: 'Revoke an API credential (unusable immediately)',
  params: idParamsSchema,
  responses: {
    200: { description: 'The revoked credential', schema: dataEnvelope(credentialSchema) },
    404: { description: 'Not found (credential.not_found)' },
    409: { description: 'Already revoked (credential.already_revoked)' },
  },
  handler: async ({ params }, req, res) => {
    res.json({ success: true, data: await revokeCredential(params.id, requestActor(req)) });
  },
});

export default api;
