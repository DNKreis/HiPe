import { getSetting } from '../settings.service.ts';
import { type AllowedHostEntry, parseAllowedHost } from './netGuard.ts';

// Private hosts that outgoing connections (CrowdSec LAPIs, threat feeds) may reach: the network.allowedPrivateHosts
// setting, validated when saved (services/settings.service.ts). Read on every connection, so that a withdrawn
// permission applies at once. An entry that no longer parses is ignored, hence refused.
export function getAllowedHostEntries(): AllowedHostEntry[] {
  return getSetting('network.allowedPrivateHosts')
    .map(parseAllowedHost)
    .filter((e): e is AllowedHostEntry => e !== null);
}
