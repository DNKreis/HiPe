import { describe, expect, test } from 'vitest';
import { extractCandidates } from './threatFeedParser.ts';

describe('extractCandidates — plain format', () => {
  test('one entry per line, comments and blank lines ignored', () => {
    const text = ['# header', '', '192.0.2.1', '198.51.100.0/24 # trailing comment', '   ', '203.0.113.7'].join('\n');
    expect(extractCandidates(text, 'plain', '#')).toEqual(['192.0.2.1', '198.51.100.0/24', '203.0.113.7']);
  });

  test('honours a custom comment prefix (Spamhaus DROP uses ";")', () => {
    const text = ['; Spamhaus DROP', '192.0.2.0/24 ; SBL123', '198.51.100.0/24'].join('\n');
    expect(extractCandidates(text, 'plain', ';')).toEqual(['192.0.2.0/24', '198.51.100.0/24']);
  });

  test('handles CRLF line endings', () => {
    expect(extractCandidates('192.0.2.1\r\n192.0.2.2\r\n', 'plain', '#')).toEqual(['192.0.2.1', '192.0.2.2']);
  });

  test('does not validate: invalid lines are returned for the caller to reject', () => {
    expect(extractCandidates('not-an-ip\n192.0.2.1', 'plain', '#')).toEqual(['not-an-ip', '192.0.2.1']);
  });
});

describe('extractCandidates — urlHost format', () => {
  test('keeps literal IPv4 and IPv6 hosts only', () => {
    const text = [
      '# URLhaus',
      'http://192.0.2.10/malware.exe',
      'https://198.51.100.20:8443/x',
      'http://[2001:db8::5]/payload',
      'http://evil.example.com/dropper',
      'not a url',
      '',
    ].join('\n');
    expect(extractCandidates(text, 'urlHost')).toEqual(['192.0.2.10', '198.51.100.20', '2001:db8::5']);
  });
});
