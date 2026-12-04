import { describe, expect, test } from 'vitest';
import en from './locales/en.json';
import fr from './locales/fr.json';

function keys(value: unknown, prefix = ''): string[] {
  if (value && typeof value === 'object') {
    return Object.entries(value).flatMap(([k, v]) => keys(v, prefix ? `${prefix}.${k}` : k));
  }
  return [prefix];
}

describe('translations', () => {
  test('every locale has exactly the keys of the French reference', () => {
    expect(keys(en).sort()).toEqual(keys(fr).sort());
  });

  test('placeholders match between locales', () => {
    const placeholders = (text: string) => [...text.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort();
    const flat = (value: unknown, prefix = ''): [string, string][] =>
      value && typeof value === 'object'
        ? Object.entries(value).flatMap(([k, v]) => flat(v, prefix ? `${prefix}.${k}` : k))
        : [[prefix, String(value)]];
    const english = new Map(flat(en));
    for (const [key, text] of flat(fr)) {
      expect(placeholders(english.get(key) ?? ''), key).toEqual(placeholders(text));
    }
  });
});
