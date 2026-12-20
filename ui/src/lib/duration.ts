const DURATION_UNIT_SECONDS: Record<string, number> = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86_400,
  w: 7 * 86_400,
};

function parseDurationTerm(digits: string, unit: string): number | null {
  const mult = DURATION_UNIT_SECONDS[unit];
  if (!digits || mult === undefined) return null;
  const amount = Number(digits);
  const part = amount * mult;
  if (!Number.isSafeInteger(amount) || !Number.isSafeInteger(part)) return null;
  return part;
}

/**
 * Parses a Core duration string (`DurationStr::parse` in `crates/picket-api/src/duration.rs`):
 * a non-negative integer of seconds, or concatenated `<integer><unit>` terms with lowercase
 * `s`, `m`, `h`, `d`, `w` (no spaces, decimals, `ms`, or uppercase units).
 * Returns whole seconds or `null` when invalid or out of safe integer range.
 */
export function parseCoreDuration(raw: string): number | null {
  const s = raw.trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    return Number.isSafeInteger(n) ? n : null;
  }
  let total = 0;
  let digits = "";
  for (const ch of s) {
    if (ch >= "0" && ch <= "9") {
      digits += ch;
      continue;
    }
    const part = parseDurationTerm(digits, ch);
    if (part === null || !Number.isSafeInteger(total + part)) return null;
    total += part;
    digits = "";
  }
  return digits ? null : total;
}

/**
 * Formats a non-negative integer number of seconds into an exact Core `DurationStr`
 * without rounding (e.g. `330` -> `"5m30s"`, `3600` -> `"1h"`, `43200` -> `"12h"`).
 */
export function formatExactDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "";
  const whole = Math.trunc(seconds);
  if (whole === 0) return "0s";
  const units: ReadonlyArray<[string, number]> = [
    ["d", 86_400],
    ["h", 3600],
    ["m", 60],
    ["s", 1],
  ];
  let rem = whole;
  let out = "";
  for (const [unit, size] of units) {
    if (rem >= size) {
      const count = Math.floor(rem / size);
      out += `${count}${unit}`;
      rem %= size;
    }
  }
  return out;
}

/**
 * Parses a retention window input: supports the documented whole-day integer shortcut
 * (`"3"` -> `"3d"`) as well as any exact Core `DurationStr` (`"72h"`, `"1d12h"`, etc.).
 */
export function parseRetentionDuration(raw: string): { normalized: string; seconds: number } | null {
  const s = raw.trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) {
    const days = Number(s);
    const seconds = days * 86_400;
    if (!Number.isSafeInteger(days) || !Number.isSafeInteger(seconds)) return null;
    return { normalized: `${days}d`, seconds };
  }
  const seconds = parseCoreDuration(s);
  if (seconds === null) return null;
  return { normalized: s, seconds };
}
