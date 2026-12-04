import type { NextFunction, Request, Response } from 'express';
import { sendProblem } from '../errors.ts';

// Fixed-window limiter, in memory (per process). Enough to slow down the abuse of costly or sensitive
// actions (outbound connection test, passphrase change); not an application firewall.
export function rateLimit(opts: { windowMs: number; max: number; key?: (req: Request) => string }) {
  const hits = new Map<string, { count: number; resetAt: number }>();

  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    const key = opts.key ? opts.key(req) : 'global';

    // Opportunistic clean-up to bound the memory.
    if (hits.size > 1000) {
      for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
    }

    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + opts.windowMs });
      return next();
    }
    entry.count += 1;
    if (entry.count > opts.max) {
      res.setHeader('Retry-After', String(Math.ceil((entry.resetAt - now) / 1000)));
      return sendProblem(res, 429, 'request.rate_limited', 'Too many requests, retry later');
    }
    next();
  };
}
