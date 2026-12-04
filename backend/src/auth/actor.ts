import type { ActorKind, Permission } from '@hipe/shared/constants.ts';
import type { Request } from 'express';
import { AppError } from '../errors.ts';
import type { UserDocument } from '../models/user.model.ts';
import type { Session } from './session.ts';

// Who performs an action. Set once per request by the authentication middleware, built explicitly by jobs and
// connectors, and passed to every service that writes history or audit records.
//
//   root        the root key
//   user        a person (name = username)
//   credential  an API credential (name = credential name)
//   job         a scheduled task (name = "supernet-job"…)
//   connector   an external source (name = "crowdsec:<instance>", "threat-feed:<source>")
//
// `name` is the label stored in history (performedBy), audit (actor) and IP entries (addedBy). `kind` separates
// actions taken through the API from automated ones (different retention periods).
export type { ActorKind };

export interface Actor {
  kind: ActorKind;
  name: string;
}

export const ROOT_ACTOR: Actor = { kind: 'root', name: 'root' };

export function userActor(username: string): Actor {
  return { kind: 'user', name: username };
}

export function credentialActor(name: string): Actor {
  return { kind: 'credential', name };
}

export function jobActor(name: string): Actor {
  return { kind: 'job', name };
}

export function connectorActor(name: string): Actor {
  return { kind: 'connector', name };
}

export function isAutomated(actor: Actor): boolean {
  return actor.kind === 'job' || actor.kind === 'connector';
}

// An authenticated caller: who it is, and what it may do. A person signed in through the browser also carries the
// account and the session.
export interface Principal {
  actor: Actor;
  permissions: ReadonlySet<Permission>;
  user?: UserDocument;
  session?: Session;
  browser?: boolean; // authenticated by something a browser sends on its own (cookie, proxy headers)
}

declare global {
  namespace Express {
    interface Request {
      principal?: Principal;
    }
  }
}

// The authenticated actor of a request. A route reached without one is declared without a permission: a bug.
export function requestActor(req: Request): Actor {
  if (!req.principal) throw new AppError(500, 'internal_error', 'No authenticated actor on this request');
  return req.principal.actor;
}
