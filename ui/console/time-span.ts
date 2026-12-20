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

export function parsePresetHours(raw: string | null): number | undefined {
  if (!raw) return undefined;
  const match = /^(\d+)h$/.exec(raw.trim());
  if (!match) return undefined;
  const n = Number(match[1]);
  return (PRESET_HOURS as readonly number[]).includes(n) ? n : undefined;
}

/** Reads an explicit `TimeSpan` from URL query params, or `undefined` when none is set or valid. */
export function parseRangeSearchOptional(params: URLSearchParams, now = Date.now()): TimeSpan | undefined {
  const win = parsePresetHours(params.get("window"));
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
      const matchesRecentPreset =
        win !== undefined && span === win * 3_600_000 && now - to <= SHORTEST_RANGE_MS;
      return matchesRecentPreset ? { from, to, hours: win } : { from, to };
    }
  }
  if (win !== undefined) return presetRange(win, now);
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

const LOCAL_DATETIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/;
const DST_PROBE_HOURS = [-24, -3, -2, -1, 0, 1, 2, 3, 24] as const;

export interface LocalTimeCandidate {
  ms: number;
  offsetMin: number;
  label: string;
}

export interface EndpointDraft {
  text: string;
  originalMs: number;
  edited: boolean;
  offsetMin?: number;
}

export interface ResolvedEndpoint {
  ms: number;
  candidates: LocalTimeCandidate[];
  selected?: LocalTimeCandidate;
  skipped: boolean;
}

export function formatUtcOffset(offsetMin: number): string {
  const east = -offsetMin;
  const sign = east < 0 ? "-" : "+";
  const abs = Math.abs(east);
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `UTC${sign}${hh}:${mm}`;
}

// datetime-local uses the browser's time zone, just like the query table.
export function localTime(ms: number): string {
  const date = new Date(ms);
  return new Date(ms - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 19);
}

export function resolveLocalTime(value: string): LocalTimeCandidate[] {
  const match = LOCAL_DATETIME_RE.exec(value.trim());
  if (!match) return [];
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = match[6] ? Number(match[6]) : 0;
  const ms = match[7] ? Number(match[7].padEnd(3, "0")) : 0;
  const naiveUtc = Date.UTC(year, month - 1, day, hour, minute, second, ms);
  const check = new Date(naiveUtc);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== minute ||
    check.getUTCSeconds() !== second
  ) {
    return [];
  }
  const base = new Date(year, month - 1, day, hour, minute, second, ms).getTime();
  const offsets = new Set<number>();
  for (const deltaHours of DST_PROBE_HOURS) {
    offsets.add(new Date(base + deltaHours * 3_600_000).getTimezoneOffset());
  }
  const candidates: LocalTimeCandidate[] = [];
  for (const offsetMin of offsets) {
    const candidateMs = naiveUtc + offsetMin * 60_000;
    if (new Date(candidateMs).getTimezoneOffset() === offsetMin) {
      candidates.push({ ms: candidateMs, offsetMin, label: formatUtcOffset(offsetMin) });
    }
  }
  candidates.sort((a, b) => a.ms - b.ms);
  return candidates;
}

export function createEndpointDraft(ms: number): EndpointDraft {
  return {
    text: localTime(ms),
    originalMs: ms,
    edited: false,
    offsetMin: new Date(ms).getTimezoneOffset(),
  };
}

export function resolveEndpointDraft(draft: EndpointDraft): ResolvedEndpoint {
  const candidates = resolveLocalTime(draft.text);
  const selected = candidates.find((c) => c.offsetMin === draft.offsetMin) ?? candidates[0];
  if (!draft.edited) {
    return {
      ms: draft.originalMs,
      candidates,
      selected,
      skipped: false,
    };
  }
  return {
    ms: selected ? selected.ms : Number.NaN,
    candidates,
    selected,
    skipped: candidates.length === 0 && LOCAL_DATETIME_RE.test(draft.text.trim()),
  };
}

export function editEndpointText(draft: EndpointDraft, text: string): EndpointDraft {
  if (text === draft.text) return draft;
  const candidates = resolveLocalTime(text);
  let offsetMin: number | undefined;
  if (candidates.length === 1) {
    offsetMin = candidates[0]?.offsetMin;
  } else if (candidates.some((c) => c.offsetMin === draft.offsetMin)) {
    offsetMin = draft.offsetMin;
  } else {
    offsetMin = candidates[0]?.offsetMin;
  }
  return { ...draft, text, edited: true, offsetMin };
}

export function editEndpointOffset(draft: EndpointDraft, offsetMin: number): EndpointDraft {
  const resolved = resolveEndpointDraft(draft);
  if (resolved.selected?.offsetMin === offsetMin) return draft;
  const restoredOriginal =
    draft.text === localTime(draft.originalMs) && offsetMin === new Date(draft.originalMs).getTimezoneOffset();
  return { ...draft, edited: !restoredOriginal, offsetMin };
}
