import { rotatePassphraseBodySchema } from '@hipe/shared/schemas/admin.schemas.ts';
import { requestActor } from '../auth/actor.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { rateLimit } from '../middleware/rateLimit.ts';
import { recordAudit } from '../services/audit.service.ts';
import { rotatePassphrase } from '../services/secrets/vault.service.ts';

const api = new ApiRouter('/secrets', { access: 'admin', tags: ['Secrets'] });

api.add({
  method: 'post',
  path: '/rotate-passphrase',
  summary: 'Change the passphrase of the secret vault',
  description:
    'Re-wraps the encryption key; stored secrets are untouched. After success, update HIPE_SECRET_PASSPHRASE (or ' +
    'the file of HIPE_SECRET_PASSPHRASE_FILE) BEFORE the next restart, otherwise HiPe refuses to start. ' +
    'Limited to 5 calls per minute.',
  middleware: [rateLimit({ windowMs: 60_000, max: 5 })],
  body: rotatePassphraseBodySchema,
  responses: {
    204: { description: 'Passphrase changed' },
    403: { description: 'Incorrect current passphrase (vault.passphrase_invalid)' },
    409: { description: 'No keyring yet (vault.no_keyring)' },
    429: { description: 'Too many requests (request.rate_limited)' },
  },
  handler: async ({ body }, req, res) => {
    await rotatePassphrase(body.currentPassphrase, body.newPassphrase);
    await recordAudit(
      {
        action: 'secrets.passphrase.rotate',
        targetType: 'vault',
        targetId: 'main',
        targetName: 'vault',
      },
      requestActor(req)
    );
    res.status(204).send();
  },
});

export default api;
