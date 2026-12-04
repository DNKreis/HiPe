// GeoIP lists: country codes, built-in groups and the expressions that combine them. Shared by the API (requests,
// settings validation) and the UI (URL builder, groups editor).
//
// The data comes from the delegation files of the five Regional Internet Registries: the country a block is
// REGISTERED in, not where its hosts are. Every allocated block belongs to one country, so countries partition the
// allocated space and an expression comes down to a set of country codes.

// ISO 3166-1 alpha-2 codes, by UN M49 continent (Antarctica belongs to none).
export const CONTINENTS = {
  africa:
    'AO BF BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW IO KE KM LR LS LY MA MG ML MR MU MW MZ NA NE ' +
    'NG RE RW SC SD SH SL SN SO SS ST SZ TD TF TG TN TZ UG YT ZA ZM ZW',
  americas:
    'AG AI AR AW BB BL BM BO BQ BR BS BV BZ CA CL CO CR CU CW DM DO EC FK GD GF GL GP GS GT GY HN HT JM KN KY LC MF MQ ' +
    'MS MX NI PA PE PM PR PY SR SV SX TC TT US UY VC VE VG VI',
  asia:
    'AE AF AM AZ BD BH BN BT CN CY GE HK ID IL IN IQ IR JO JP KG KH KP KR KW KZ LA LB LK MM MN MO MV MY NP OM PH PK PS ' +
    'QA SA SG SY TH TJ TL TM TR TW UZ VN YE',
  europe:
    'AD AL AT AX BA BE BG BY CH CZ DE DK EE ES FI FO FR GB GG GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL ' +
    'NO PL PT RO RS RU SE SI SJ SK SM UA VA',
  oceania: 'AS AU CC CK CX FJ FM GU HM KI MH MP NC NF NR NU NZ PF PG PN PW SB TK TO TV UM VU WF WS',
} as const;
export type Continent = keyof typeof CONTINENTS;

const EU_MEMBERS = 'AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK';

const codes = (list: string) => list.split(' ');

export const ISO_COUNTRY_CODES: readonly string[] = [...Object.values(CONTINENTS).flatMap(codes), 'AQ'].sort();

// Codes the registries use besides ISO ones: EU (blocks registered for the European Union as a whole, RIPE NCC) and
// AP (Asia-Pacific, APNIC). They are real "countries" of the data, so "EU" never means Europe: use @europe.
export const REGISTRY_ONLY_CODES: readonly string[] = ['AP', 'EU'];

export const KNOWN_COUNTRY_CODES: ReadonlySet<string> = new Set([...ISO_COUNTRY_CODES, ...REGISTRY_ONLY_CODES]);

export function continentOf(code: string): Continent | null {
  for (const [continent, list] of Object.entries(CONTINENTS)) {
    if (codes(list).includes(code)) return continent as Continent;
  }
  return null;
}

// Groups every instance has; settings add their own (geoip.groups).
export const BUILTIN_GEOIP_GROUPS: Readonly<Record<string, string>> = {
  ...Object.fromEntries(Object.entries(CONTINENTS).map(([name, list]) => [name, codes(list).join('+')])),
  eu_members: codes(EU_MEMBERS).join('+'),
};

// Lowercase, no "-" (the exclusion operator): @eu_members-FR stays readable.
export const GEOIP_GROUP_NAME = /^[a-z0-9][a-z0-9_]{0,39}$/;
export const MAX_GEOIP_EXPRESSION_LENGTH = 1000;
const MAX_GROUP_DEPTH = 5;

export type GeoipTerm = { kind: 'all' } | { kind: 'country'; code: string } | { kind: 'group'; name: string };
export interface GeoipStep {
  op: 'add' | 'remove';
  term: GeoipTerm;
}

export class GeoipExpressionError extends Error {
  code: 'geoip.invalid_expression' | 'geoip.unknown_country' | 'geoip.unknown_group';

  constructor(code: GeoipExpressionError['code'], message: string) {
    super(message);
    this.name = 'GeoipExpressionError';
    this.code = code;
  }
}

// "FR+BE,NL-ALL…": terms joined by + or , (union) and - (exclusion), read from left to right. A term is a country
// code (any case), ALL (every country of the data) or @group.
export function parseGeoipExpression(expression: string): GeoipStep[] {
  const text = expression.trim();
  if (text === '' || text.length > MAX_GEOIP_EXPRESSION_LENGTH) {
    throw new GeoipExpressionError('geoip.invalid_expression', 'Empty or too long expression');
  }
  const parts = text.split(/([+,-])/).map((p) => p.trim());
  const steps: GeoipStep[] = [];
  for (let i = 0; i < parts.length; i += 2) {
    const op = i === 0 ? 'add' : parts[i - 1] === '-' ? 'remove' : 'add';
    const raw = parts[i];
    let term: GeoipTerm;
    if (/^all$/i.test(raw)) term = { kind: 'all' };
    else if (/^[A-Za-z]{2}$/.test(raw)) {
      const code = raw.toUpperCase();
      if (!KNOWN_COUNTRY_CODES.has(code)) {
        throw new GeoipExpressionError('geoip.unknown_country', `Unknown country code: ${code}`);
      }
      term = { kind: 'country', code };
    } else if (raw.startsWith('@') && GEOIP_GROUP_NAME.test(raw.slice(1))) term = { kind: 'group', name: raw.slice(1) };
    else {
      throw new GeoipExpressionError(
        'geoip.invalid_expression',
        `Invalid term "${raw}": expected a country code, ALL or @group`
      );
    }
    steps.push({ op, term });
  }
  return steps;
}

// The country codes an expression selects, among those of the data (`available`). groups: the custom groups (the
// built-in ones are always known).
export function resolveGeoipExpression(
  expression: string,
  available: ReadonlySet<string>,
  groups: Readonly<Record<string, string>> = {},
  depth = 0
): Set<string> {
  if (depth > MAX_GROUP_DEPTH) {
    throw new GeoipExpressionError('geoip.invalid_expression', 'Groups nested too deeply (or referring to themselves)');
  }
  const out = new Set<string>();
  for (const { op, term } of parseGeoipExpression(expression)) {
    let selected: Iterable<string>;
    if (term.kind === 'all') selected = available;
    else if (term.kind === 'country') selected = available.has(term.code) ? [term.code] : [];
    else {
      const definition = groups[term.name] ?? BUILTIN_GEOIP_GROUPS[term.name];
      if (definition === undefined) {
        throw new GeoipExpressionError('geoip.unknown_group', `Unknown group: ${term.name}`);
      }
      selected = resolveGeoipExpression(definition, available, groups, depth + 1);
    }
    for (const code of selected) {
      if (op === 'add') out.add(code);
      else out.delete(code);
    }
  }
  return out;
}

// Checks custom groups as a whole (settings): names, expressions, references, cycles. Returns the first problem.
export function checkGeoipGroups(groups: Readonly<Record<string, string>>): string | null {
  for (const [name, expression] of Object.entries(groups)) {
    if (!GEOIP_GROUP_NAME.test(name)) return `"${name}": lowercase letters, digits and _ only`;
    if (Object.hasOwn(BUILTIN_GEOIP_GROUPS, name)) return `"${name}" is a built-in group`;
    try {
      resolveGeoipExpression(expression, KNOWN_COUNTRY_CODES, groups);
    } catch (err) {
      return `${name}: ${(err as Error).message}`;
    }
  }
  return null;
}
