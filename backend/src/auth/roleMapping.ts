import type { Role } from '@hipe/shared/constants.ts';
import { getConfig } from '../config/env.ts';

// Role of a person authenticated elsewhere (identity provider, reverse proxy), from their groups: the highest role
// one of the groups grants (HIPE_AUTH_*_GROUPS), else HIPE_AUTH_DEFAULT_ROLE, else none (no access).
const BY_PRECEDENCE: Role[] = ['admin', 'operator', 'viewer'];

export function roleFromGroups(groups: readonly string[]): Role | null {
  const { roleGroups, defaultRole } = getConfig().auth;
  const member = new Set(groups.map((g) => g.trim().toLowerCase()));
  for (const role of BY_PRECEDENCE) {
    if (roleGroups[role].some((group) => member.has(group.toLowerCase()))) return role;
  }
  return defaultRole;
}
