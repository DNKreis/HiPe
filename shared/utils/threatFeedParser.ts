import type { ThreatFeedFormat } from '../types/threatFeed.types.ts';

// Extracts the raw IP/CIDR candidates of a text feed, before validation by parseToCidr.
// Never throws: an unreadable line is simply skipped (the fine sorting, valid IP
// or not, is done afterwards by the caller through parseToCidr).
export function extractCandidates(text: string, format: ThreatFeedFormat, commentPrefix = '#'): string[] {
  if (format === 'urlHost') {
    return extractUrlHosts(text);
  }
  return extractPlainEntries(text, commentPrefix);
}

// "plain" format: one IP/CIDR per line, everything after the comment prefix
// (on the whole line or at the end of the line) is ignored. Covers Feodo Tracker, Blocklist.de,
// FireHOL, Emerging Threats (prefix '#') and Spamhaus DROP (prefix ';').
function extractPlainEntries(text: string, commentPrefix: string): string[] {
  const candidates: string[] = [];
  for (const rawLine of text.split('\n')) {
    const withoutComment = commentPrefix ? rawLine.split(commentPrefix)[0] : rawLine;
    const trimmed = withoutComment.trim();
    if (trimmed) candidates.push(trimmed);
  }
  return candidates;
}

// "urlHost" format (URLhaus): every line is a full URL. Only the hosts
// that are IP literals are extracted; domain names (FQDN) are never resolved
// nor kept, on purpose: no DNS resolution from this parser.
const IPV4_HOST = /^\d{1,3}(\.\d{1,3}){3}$/;
const IPV6_HOST = /^\[?[0-9a-fA-F:]+\]?$/;

function extractUrlHosts(text: string): string[] {
  const hosts: string[] = [];
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    let host: string;
    try {
      host = new URL(line).hostname;
    } catch {
      continue; // not a URL, skipped
    }

    if (IPV4_HOST.test(host)) {
      hosts.push(host);
    } else if (host.includes(':') && IPV6_HOST.test(host)) {
      hosts.push(host.replace(/^\[|\]$/g, ''));
    }
    // otherwise: FQDN, skipped on purpose (no DNS resolution)
  }
  return hosts;
}
