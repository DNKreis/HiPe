// Lines of a job run, kept in memory and saved with its report (models/jobReport.model.ts). Capped: a huge run
// keeps its first lines and says how many were dropped.
const MAX_LINES = 5000;

export interface RunLog {
  write(message: string): void;
  lines(): string[];
}

export function createRunLog(): RunLog {
  const lines: string[] = [];
  let dropped = 0;
  return {
    write(message) {
      if (lines.length < MAX_LINES) lines.push(`[${new Date().toISOString()}] ${message}`);
      else dropped += 1;
    },
    lines: () => (dropped > 0 ? [...lines, `… ${dropped} more lines not kept`] : [...lines]),
  };
}
