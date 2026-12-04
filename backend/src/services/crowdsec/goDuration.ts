// The LAPI expresses durations in Go's time.Duration format: "1h59m59s", "3h0m0s", "59m58s", "1.5s", "0s".
// Returns milliseconds, or null when the string is not a valid duration.

const UNIT_MS: Record<string, number> = {
  h: 3_600_000,
  m: 60_000,
  s: 1_000,
  ms: 1,
  us: 0.001,
  µs: 0.001,
  ns: 0.000001,
};

const TOKEN = /(\d+(?:\.\d+)?)(ms|us|µs|ns|h|m|s)/y;

export function parseGoDurationMs(input: string): number | null {
  let text = input.trim();
  if (!text) return null;

  let sign = 1;
  if (text[0] === '-' || text[0] === '+') {
    if (text[0] === '-') sign = -1;
    text = text.slice(1);
  }
  if (text === '0') return 0;
  if (!text) return null;

  let total = 0;
  let pos = 0;
  while (pos < text.length) {
    TOKEN.lastIndex = pos;
    const match = TOKEN.exec(text);
    if (!match) return null;
    total += parseFloat(match[1]) * UNIT_MS[match[2]];
    pos = TOKEN.lastIndex;
  }
  return sign * Math.round(total);
}
