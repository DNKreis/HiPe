import { connectorError } from '../features/crowdsec/shared.ts';
import i18n from '../i18n/index.ts';

// Error responses of the API follow RFC 9457 (application/problem+json) with a stable `code`.
export interface Problem {
  status: number;
  code: string;
  detail: string;
  errors?: { path: string; message: string }[];
  reason?: string; // e.g. the connector error code of a failed CrowdSec synchronisation
}

export function readProblem(err: unknown): Problem | null {
  const data = (err as { response?: { data?: unknown } })?.response?.data;
  if (data && typeof data === 'object' && typeof (data as Problem).code === 'string') return data as Problem;
  return null;
}

// Message for an API error, in the UI language: translated from the code ("errors.<code>" in the locales), else
// the field errors, else the API's English detail.
export function apiErrorMessage(err: unknown): string {
  const problem = readProblem(err);
  if (!problem) {
    const noAnswer =
      (err as { response?: unknown; request?: unknown })?.request && !(err as { response?: unknown }).response;
    return i18n.t(noAnswer ? 'errors.network' : 'errors.generic');
  }
  if (problem.reason) return connectorError(problem.reason);
  const key = `errors.${problem.code}`;
  if (i18n.exists(key)) return i18n.t(key as 'errors.generic');
  if (problem.errors && problem.errors.length > 0) {
    return problem.errors.map((e) => `${e.path} : ${e.message}`).join(' · ');
  }
  return problem.detail || i18n.t('errors.generic');
}
