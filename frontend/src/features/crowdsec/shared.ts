import i18n from '../../i18n/index.ts';

// Label of a connector error code (crowdsec.errors.*); an unknown code is shown as is.
export function connectorError(code: string | null | undefined): string {
  if (!code) return '';
  const key = `crowdsec.errors.${code}`;
  return i18n.exists(key) ? i18n.t(key as 'errors.generic') : code;
}

export const DURATIONS = [
  { id: 'h1', seconds: 3600 },
  { id: 'h6', seconds: 6 * 3600 },
  { id: 'h24', seconds: 24 * 3600 },
  { id: 'd7', seconds: 7 * 24 * 3600 },
  { id: 'd30', seconds: 30 * 24 * 3600 },
] as const;
