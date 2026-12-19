export interface TimeSpan {
  from: number;
  to: number;
  hours?: number;
}

const stamp = new Intl.DateTimeFormat("en-GB", {
  day: "2-digit",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

export const queryTime = (t: number | string) => stamp.format(new Date(t)).replace(",", "");

const tick = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
export const windowTime = (t: number) => tick.format(t).replace(",", "");

export const SHORTEST_RANGE_MS = 60_000;
export const MAX_RANGE_SPAN_MS = 366 * 86_400_000;
export const PRESET_HOURS = [1, 6, 24, 48, 72] as const;
export const DEFAULT_PRESET_HOURS = 24;

export function presetRange(hours: number, end = Date.now()): TimeSpan {
  return { from: end - hours * 3_600_000, to: end, hours };
}

export function rangeLabel({ hours }: TimeSpan): string {
  if (hours === 1) return "Last hour";
  if (hours) return `Last ${hours} hours`;
  return "Custom";
}

export function tickTime(range: TimeSpan): (t: number) => string {
  return range.to - range.from < 3_600_000 ? queryTime : windowTime;
}

export function isHistoricalRange(range: TimeSpan, now = Date.now()): boolean {
  return !range.hours && now - range.to > SHORTEST_RANGE_MS;
}

function parsePresetHours(raw: string | null): number | undefined {
  if (!raw) return undefined;
  const match = /^(\d+)h$/.exec(raw.trim());
  if (!match) return undefined;
  const n = Number(match[1]);
  return (PRESET_HOURS as readonly number[]).includes(n) ? n : undefined;
}

/** Reads an explicit `TimeSpan` from URL query params, or `undefined` when none is set or valid. */
export function parseRangeSearchOptional(params: URLSearchParams, now = Date.now()): TimeSpan | undefined {
  const win = parsePresetHours(params.get("window"));
  if (win !== undefined) return presetRange(win, now);

  const rawFrom = params.get("from");
  const rawTo = params.get("to");
  if (rawFrom && rawTo) {
    const from = Date.parse(rawFrom);
    const to = Date.parse(rawTo);
    const span = to - from;
    if (
      Number.isFinite(from) &&
      Number.isFinite(to) &&
      span >= SHORTEST_RANGE_MS &&
      span <= MAX_RANGE_SPAN_MS &&
      to <= now + 60_000
    ) {
      return { from, to };
    }
  }
  return undefined;
}

/** Reads a `TimeSpan` from URL query params (`window=1h|6h|24h|48h|72h` or `from`/`to` RFC 3339). */
export function parseRangeSearch(params: URLSearchParams, now = Date.now()): TimeSpan {
  return parseRangeSearchOptional(params, now) ?? presetRange(DEFAULT_PRESET_HOURS, now);
}

/** Writes a non-default `TimeSpan` into URL query params, leaving default 24h URLs clean. */
export function writeRangeSearch(params: URLSearchParams, range: TimeSpan | undefined): void {
  if (!range) return;
  if (range.hours !== undefined) {
    if (range.hours !== DEFAULT_PRESET_HOURS) {
      params.set("window", `${range.hours}h`);
    }
    return;
  }
  params.set("from", new Date(range.from).toISOString());
  params.set("to", new Date(range.to).toISOString());
}
