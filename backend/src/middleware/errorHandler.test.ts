import { describe, expect, test } from 'vitest';
import { redactPath } from './errorHandler.ts';

describe('redactPath', () => {
  test('tokens in the URL never reach the logs', () => {
    expect(redactPath('/api/v1/firewall-feed/hipe_abc123/blacklist')).toBe('/api/v1/firewall-feed/[token]/blacklist');
    expect(redactPath('/api/v1/geoip/t/hipe_abc123/lists/FR')).toBe('/api/v1/geoip/t/[token]/lists/FR');
  });

  test('paths without a token are kept', () => {
    expect(redactPath('/api/v1/firewall-feed/whitelist')).toBe('/api/v1/firewall-feed/whitelist');
    expect(redactPath('/api/v1/ips/123')).toBe('/api/v1/ips/123');
  });
});
