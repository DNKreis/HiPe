import { createUserBodySchema, updateUserBodySchema, userSchema } from '@hipe/shared/schemas/auth.schemas.ts';
import { dataEnvelope, idParamsSchema } from '@hipe/shared/schemas/common.ts';
import { z } from 'zod';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { createUser, deleteUser, listUsers, updateUser } from '../services/user.service.ts';

// Accounts of people (administrators only).
const api = new ApiRouter('/users', { access: 'admin', tags: ['Users'] });

api.add({
  method: 'get',
  path: '/',
  summary: 'List accounts',
  responses: { 200: { description: 'Accounts', schema: dataEnvelope(z.array(userSchema)) } },
  handler: async (_input, _req, res) => {
    res.json({ success: true, data: await listUsers() });
  },
});

api.add({
  method: 'post',
  path: '/',
  summary: 'Create a local account',
  body: createUserBodySchema,
  responses: {
    201: { description: 'Created account', schema: dataEnvelope(userSchema) },
    409: { description: 'Username taken (user.duplicate)' },
  },
  handler: async ({ body }, req, res) => {
    res.status(201).json({ success: true, data: await createUser(body, requestActor(req)) });
  },
});

api.add({
  method: 'patch',
  path: '/:id',
  summary: 'Change an account: name, role, disabled, or a new password',
  description: 'Disabling an account or setting its password signs it out everywhere.',
  params: idParamsSchema,
  body: updateUserBodySchema,
  responses: {
    200: { description: 'Updated account', schema: dataEnvelope(userSchema) },
    404: { description: 'Not found (user.not_found)' },
    409: { description: 'Last enabled administrator (user.last_admin), or no password (user.not_local)' },
  },
  handler: async ({ params, body }, req, res) => {
    res.json({ success: true, data: await updateUser(params.id, body, requestActor(req)) });
  },
});

api.add({
  method: 'delete',
  path: '/:id',
  summary: 'Delete an account',
  description: 'Its past actions keep its name in the history.',
  params: idParamsSchema,
  responses: {
    204: { description: 'Deleted' },
    404: { description: 'Not found (user.not_found)' },
    409: { description: 'Last enabled administrator (user.last_admin), or the caller itself (user.self)' },
  },
  handler: async ({ params }, req, res) => {
    const callerId = req.principal?.user ? String(req.principal.user._id) : null;
    await deleteUser(params.id, requestActor(req), callerId);
    res.status(204).send();
  },
});

export default api;
