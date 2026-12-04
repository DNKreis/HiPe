import type { DenialReason } from '@hipe/shared/schemas/forwardAuthDenial.schemas.ts';
import { z } from 'zod';
import { logger } from '../config/logger.ts';
import { forwardAuthDecisions } from '../config/metrics.ts';
import { ApiRouter } from '../http/apiRouter.ts';
import { extractClientIp } from '../middleware/clientIp.ts';
import { recordForwardAuthDenial } from '../services/forwardAuthDenial.service.ts';
import { countForwardAuthDecision } from '../services/forwardAuthStats.service.ts';
import { lookupIp } from '../services/ip.service.ts';
import { renderBlockedPage } from '../views/blockedPage.ts';

// Reverse-proxy authorisation (Traefik forwardAuth, nginx auth_request…): fail-closed, only an active whitelisted
// client IP is allowed.
const api = new ApiRouter('/forward-auth', { access: 'public', tags: ['Integrations'] });

api.add({
  method: 'get',
  path: '/check',
  summary: 'Allow only active whitelisted client IPs (reverse-proxy forward authentication)',
  description:
    'Called by the reverse proxy before each proxied request. The client IP is read from X-Forwarded-For (set by ' +
    'the proxy). Fail-closed: unknown, greylisted, blacklisted or inactive addresses, and requests without a ' +
    'client IP, are refused with an HTML block page.',
  responses: {
    200: { description: 'Allowed (active whitelist entry)', schema: z.literal('OK'), contentType: 'text/plain' },
    403: { description: 'Refused', schema: z.string(), contentType: 'text/html' },
  },
  handler: async (_input, req, res) => {
    const clientIp = extractClientIp(req);

    if (!clientIp) {
      forwardAuthDecisions.inc({ decision: 'deny', reason: 'no_ip' });
      countForwardAuthDecision('deny');
      logger.warn({ event: 'forward_auth_deny', reason: 'no_ip' }, 'Access denied: no client IP');
      res.status(403).type('html').send(renderBlockedPage('unknown'));
      return;
    }

    const result = await lookupIp(clientIp);

    if (result.matched && result.entry?.list === 'whitelist' && result.entry?.active) {
      // One line per proxied request would be too verbose: debug level (the counter covers it continuously).
      forwardAuthDecisions.inc({ decision: 'allow', reason: 'whitelist' });
      countForwardAuthDecision('allow');
      logger.debug({ event: 'forward_auth_allow', clientIp, cidr: result.entry.cidr }, 'Access allowed (whitelist)');
      res.status(200).send('OK');
      return;
    }

    // Refusal reason: list of the matching entry, "inactive", or "unknown" when no range covers the IP.
    const entry = result.matched ? result.entry : undefined;
    const reason: DenialReason = !entry
      ? 'unknown'
      : !entry.active
        ? 'inactive'
        : entry.list === 'whitelist'
          ? 'unknown' // not reached: an active whitelist entry was allowed above
          : entry.list;
    forwardAuthDecisions.inc({ decision: 'deny', reason });
    countForwardAuthDecision('deny');
    recordForwardAuthDenial(clientIp, reason, entry ? { cidr: entry.cidr, list: entry.list } : null, {
      // Set by the proxy: Traefik sends X-Forwarded-*, nginx auth_request the X-Original-* of its configuration.
      method: req.get('x-forwarded-method') ?? req.get('x-original-method'),
      host: req.get('x-forwarded-host'),
      uri: req.get('x-forwarded-uri') ?? req.get('x-original-uri'),
      userAgent: req.get('user-agent'),
    });
    logger.info(
      { event: 'forward_auth_deny', clientIp, reason, cidr: result.entry?.cidr },
      `Access denied (${reason})`
    );
    res.status(403).type('html').send(renderBlockedPage(clientIp));
  },
});

export default api;
