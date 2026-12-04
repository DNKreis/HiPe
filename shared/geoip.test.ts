import { describe, expect, test } from 'vitest';
import {
  BUILTIN_GEOIP_GROUPS,
  CONTINENTS,
  checkGeoipGroups,
  continentOf,
  type GeoipExpressionError,
  ISO_COUNTRY_CODES,
  resolveGeoipExpression,
} from './geoip.ts';
import { parseSettingFromEnv } from './settings.ts';

const available = new Set(['FR', 'BE', 'NL', 'DE', 'RU', 'CN', 'US', 'EU']);
const resolve = (expression: string, groups: Record<string, string> = {}) =>
  [...resolveGeoipExpression(expression, available, groups)].sort();
const codeOf = (fn: () => unknown) => {
  try {
    fn();
  } catch (err) {
    return (err as GeoipExpressionError).code;
  }
  return null;
};

describe('GeoIP expressions', () => {
  test('every ISO code belongs to one continent at most', () => {
    expect(ISO_COUNTRY_CODES).toHaveLength(249);
    const all = Object.values(CONTINENTS).flatMap((list) => list.split(' '));
    expect(new Set(all).size).toBe(all.length);
    expect(continentOf('FR')).toBe('europe');
    expect(continentOf('TR')).toBe('asia');
    expect(continentOf('AQ')).toBeNull();
  });

  test('unions, exclusions from left to right, ALL, any case', () => {
    expect(resolve('FR')).toEqual(['FR']);
    expect(resolve('fr+be,NL')).toEqual(['BE', 'FR', 'NL']);
    expect(resolve('ALL-RU-CN')).toEqual(['BE', 'DE', 'EU', 'FR', 'NL', 'US']);
    expect(resolve('FR-FR+FR')).toEqual(['FR']);
    expect(resolve('AQ')).toEqual([]); // valid code, no block in the data
    expect(resolve('EU')).toEqual(['EU']); // the registry code, not Europe
  });

  test('groups: built-in, custom, nested', () => {
    expect(resolve('@europe-RU')).toEqual(['BE', 'DE', 'FR', 'NL']);
    expect(resolve('@eu_members')).toEqual(['BE', 'DE', 'FR', 'NL']);
    expect(resolve('@benelux+DE', { benelux: 'BE+NL+LU' })).toEqual(['BE', 'DE', 'NL']);
    expect(resolve('@a', { a: '@b-FR', b: 'FR+BE' })).toEqual(['BE']);
  });

  test('errors carry a stable code', () => {
    expect(codeOf(() => resolve(''))).toBe('geoip.invalid_expression');
    expect(codeOf(() => resolve('FR+'))).toBe('geoip.invalid_expression');
    expect(codeOf(() => resolve('FRA'))).toBe('geoip.invalid_expression');
    expect(codeOf(() => resolve('XX'))).toBe('geoip.unknown_country');
    expect(codeOf(() => resolve('@nope'))).toBe('geoip.unknown_group');
    expect(codeOf(() => resolve('@a', { a: '@a' }))).toBe('geoip.invalid_expression');
  });

  test('custom groups are checked as a whole', () => {
    expect(checkGeoipGroups({ west: 'FR+BE', no_west: 'ALL-@west' })).toBeNull();
    expect(checkGeoipGroups({ west: 'FR+BE', bad: 'ALL-west' })).toMatch(/Invalid term/);
    expect(checkGeoipGroups({ west: 'FR+BE', not_west: 'ALL-FR' })).toBeNull();
    expect(checkGeoipGroups({ europe: 'FR' })).toMatch(/built-in/);
    expect(checkGeoipGroups({ 'West-EU': 'FR' })).toMatch(/lowercase/);
    expect(checkGeoipGroups({ loop: '@loop' })).toMatch(/nested/);
    expect(Object.keys(BUILTIN_GEOIP_GROUPS)).toEqual([
      'africa',
      'americas',
      'asia',
      'europe',
      'oceania',
      'eu_members',
    ]);
  });

  test('groups setting from the environment', () => {
    expect(parseSettingFromEnv('geoip.groups', 'west=FR+BE+NL; no_ru = ALL-RU\nus=US').data).toEqual({
      west: 'FR+BE+NL',
      no_ru: 'ALL-RU',
      us: 'US',
    });
    expect(parseSettingFromEnv('geoip.groups', 'west').success).toBe(false);
    expect(parseSettingFromEnv('geoip.groups', 'west=XX').success).toBe(false);
  });
});
