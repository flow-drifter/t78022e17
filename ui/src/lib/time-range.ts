// The one time-range model of the UI (DESIGN §6.1; #123, #130): a single contiguous interval,
// relative (it moves with "now") or absolute (pinned), kept in the URL, resolved once per page
// refresh so every panel of a page reads the same [from, to).

import { WINDOWS, type Window } from "@/api/types";

export const RELATIVE_PRESETS = ["15m", "1h", "6h", "24h", "72h", "7d", "today", "yesterday"] as const;
export type RelativePreset = (typeof RELATIVE_PRESETS)[number];

export type TimeRange =
  | { kind: "relative"; preset: RelativePreset }
  /** `from` and `to` are UTC instants (ISO 8601 with seconds), `[from, to)`. */
  | { kind: "absolute"; from: string; to: string };

/** The zone times are shown and typed in. The URL always carries UTC instants. */
export type Zone = "local" | "utc";

export const DEFAULT_RANGE: TimeRange = { kind: "relative", preset: "24h" };

const ROLLING_SECONDS: Partial<Record<RelativePreset, number>> = {
  "15m": 900,
  "1h": 3600,
  "6h": 21_600,
  "24h": 86_400,
  "72h": 259_200,
  "7d": 604_800,
};

const PRESET_LABEL: Record<RelativePreset, string> = {
  "15m": "Last 15 minutes",
  "1h": "Last hour",
  "6h": "Last 6 hours",
  "24h": "Last 24 hours",
  "72h": "Last 3 days",
  "7d": "Last 7 days",
  today: "Today",
  yesterday: "Yesterday",
};

export function presetLabel(p: RelativePreset): string {
  return PRESET_LABEL[p];
}

/** A rolling preset's length; null for a calendar preset, whose length depends on the day. */
export function presetSeconds(p: RelativePreset): number | null {
  return ROLLING_SECONDS[p] ?? null;
}

function isPreset(v: unknown): v is RelativePreset {
  return typeof v === "string" && (RELATIVE_PRESETS as readonly string[]).includes(v);
}

/** An instant from a URL value: ISO 8601 with a zone. Anything else is not a range bound. */
function instant(v: unknown): Date | null {
  if (typeof v !== "string" || v.length > 40 || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/.test(v)) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

/** An instant as the URL carries it: UTC, whole seconds. */
export function toUrlInstant(d: Date): string {
  return `${d.toISOString().slice(0, 19)}Z`;
}

export interface RangeSearch {
  range?: string;
  from?: string;
  to?: string;
}

/** A search parameter as text, or nothing when it is absent, empty or too long to be one. */
export function searchText(v: unknown, max = 512): string | undefined {
  const t = typeof v === "number" || typeof v === "boolean" ? String(v) : v;
  return typeof t === "string" && t.length > 0 && t.length <= max ? t : undefined;
}

/**
 * The range and scope every investigation page keeps in its URL (DESIGN §6.1): the range, the
 * zone a shared link was made in, and the edge. One parser, so a link from any page lands on
 * the same interval on any other; a page adds its own filters beside it.
 */
export interface InvestigationSearch extends RangeSearch {
  /** The zone the link's sender was reading in. Without it the reader's own preference applies. */
  tz?: Zone;
  edge?: string;
}

export function parseInvestigationSearch(s: Record<string, unknown>): InvestigationSearch {
  // A range is kept only when the URL names one; without it the page uses its default.
  const named = s.range !== undefined || s.window !== undefined || (s.from !== undefined && s.to !== undefined);
  const edge = searchText(s.edge, 128);
  return {
    ...(named ? rangeSearch(parseRange(s)) : {}),
    tz: s.tz === "utc" || s.tz === "local" ? s.tz : undefined,
    edge: edge === "all" ? undefined : edge,
  };
}

/**
 * The range a URL names. `from` and `to` together (in order) are an absolute range; `range` a
 * relative one; the old pages' `window` is read as `range`. Anything else gives `fallback`.
 */
export function parseRange(s: Record<string, unknown>, fallback: TimeRange = DEFAULT_RANGE): TimeRange {
  const from = instant(s.from);
  const to = instant(s.to);
  if (from && to && from.getTime() < to.getTime()) return { kind: "absolute", from: toUrlInstant(from), to: toUrlInstant(to) };
  if (isPreset(s.range)) return { kind: "relative", preset: s.range };
  if (isPreset(s.window)) return { kind: "relative", preset: s.window };
  return fallback;
}

/** The search parameters of a range: `range` or `from` and `to`, never both; the others cleared. */
export function rangeSearch(r: TimeRange): { range: string | undefined; from: string | undefined; to: string | undefined } {
  return r.kind === "relative" ? { range: r.preset, from: undefined, to: undefined } : { range: undefined, from: r.from, to: r.to };
}

/** Midnight at the start of `d`'s day in the zone. Calendar arithmetic, so a DST day is 23 or 25 hours. */
function startOfDay(d: Date, zone: Zone, dayOffset = 0): Date {
  return zone === "utc"
    ? new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + dayOffset))
    : new Date(d.getFullYear(), d.getMonth(), d.getDate() + dayOffset);
}

/** Epoch ms of the next local or UTC midnight strictly after `now` in `zone`. */
export function nextDayStart(now: number, zone: Zone = "local"): number {
  return startOfDay(new Date(now), zone, 1).getTime();
}

export interface Resolved {
  from: Date;
  to: Date;
}

/** The interval a range means at `now`. An absolute range ignores `now` and the zone. */
export function resolveRange(r: TimeRange, now: number, zone: Zone = "local"): Resolved {
  if (r.kind === "absolute") return { from: new Date(r.from), to: new Date(r.to) };
  const at = new Date(now);
  if (r.preset === "today") return { from: startOfDay(at, zone), to: at };
  if (r.preset === "yesterday") return { from: startOfDay(at, zone, -1), to: startOfDay(at, zone) };
  return { from: new Date(now - (ROLLING_SECONDS[r.preset] ?? 0) * 1000), to: at };
}

/** The same interval as an absolute range: what "copy a link to exactly this interval" shares. */
export function pinRange(r: TimeRange, now: number, zone: Zone = "local"): TimeRange {
  const { from, to } = resolveRange(r, now, zone);
  return { kind: "absolute", from: toUrlInstant(from), to: toUrlInstant(to) };
}

/** The preset window core's reads take today (API-NEEDS A-1), or null: the range needs `from`/`to`. */
export function legacyWindow(r: TimeRange): Window | null {
  return r.kind === "relative" && (WINDOWS as string[]).includes(r.preset) ? (r.preset as Window) : null;
}

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

/** `YYYY-MM-DDTHH:mm:ss` in the zone: the value of a date-time input with seconds. */
export function toInputValue(d: Date, zone: Zone): string {
  return zone === "utc"
    ? d.toISOString().slice(0, 19)
    : `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export interface TypedInstant {
  date: Date;
  /**
   * The typed wall-clock time does not exist in the zone (skipped by a daylight-saving change);
   * `date` is the instant the clock showed next. The picker says so rather than moving it silently.
   */
  adjusted: boolean;
  /**
   * The typed wall-clock time happened twice in the zone (the clocks went back); `date` is the
   * first of the two. The picker says so and points at UTC to choose the other.
   */
  ambiguous: boolean;
}

/** The instant a typed `YYYY-MM-DDTHH:mm[:ss]` means in the zone, or null when it isn't one. */
export function fromInputValue(text: string, zone: Zone): TypedInstant | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(text.trim());
  if (!m) return null;
  const y = Number(m[1] ?? 0);
  const mo = Number(m[2] ?? 0);
  const d = Number(m[3] ?? 0);
  const h = Number(m[4] ?? 0);
  const mi = Number(m[5] ?? 0);
  const s = Number(m[6] ?? 0);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null;
  const date = zone === "utc" ? new Date(Date.UTC(y, mo - 1, d, h, mi, s)) : new Date(y, mo - 1, d, h, mi, s);
  if (Number.isNaN(date.getTime())) return null;
  // A day that doesn't exist (31 February) rolls over: not what was typed.
  const back = toInputValue(date, zone);
  if (back.slice(0, 10) !== `${m[1] ?? ""}-${m[2] ?? ""}-${m[3] ?? ""}`) return null;
  // An hour later the clock shows the same time again: the hour repeated.
  const ambiguous = zone === "local" && [3_600_000, -3_600_000].some((d) => toInputValue(new Date(date.getTime() + d), zone) === back);
  return { date, adjusted: back.slice(11, 16) !== `${m[4] ?? ""}:${m[5] ?? ""}`, ambiguous };
}

/** The zone as the picker names it: `UTC`, or the browser's zone with its offset at `at`. */
export function zoneLabel(zone: Zone, at: Date = new Date()): string {
  if (zone === "utc") return "UTC";
  const offset = -at.getTimezoneOffset();
  const sign = offset < 0 ? "−" : "+";
  const hh = Math.floor(Math.abs(offset) / 60);
  const mm = Math.abs(offset) % 60;
  let name = "Browser time";
  try {
    name = Intl.DateTimeFormat().resolvedOptions().timeZone || name;
  } catch {
    // No zone name: the offset alone identifies it.
  }
  const minutes = mm ? `:${pad(mm)}` : "";
  return `${name} (UTC${sign}${hh}${minutes})`;
}

/** An instant as shown: date and time with seconds in the zone. */
export function formatInstant(d: Date, zone: Zone, opts: { date?: boolean } = {}): string {
  const v = toInputValue(d, zone);
  return opts.date === false ? v.slice(11) : `${v.slice(0, 10)} ${v.slice(11)}`;
}

/** A range in words: "Last hour", or its bounds in the zone (the date once when both share it). */
export function describeRange(r: TimeRange, zone: Zone): string {
  if (r.kind === "relative") return PRESET_LABEL[r.preset];
  const from = new Date(r.from);
  const to = new Date(r.to);
  const a = formatInstant(from, zone);
  const b = formatInstant(to, zone);
  return a.slice(0, 10) === b.slice(0, 10) ? `${a} – ${b.slice(11)}` : `${a} – ${b}`;
}

/** A duration in words for range lengths and bucket sizes: "4 min 18 s", "5 min", "2 h". */
export function spanText(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s`;
  if (s < 3600) return s % 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s / 60} min`;
  if (s < 86_400) {
    const mins = Math.round(s / 60);
    if (mins >= 1440) return `${Math.floor(mins / 1440)} d`;
    const h = Math.floor(mins / 60);
    const m = mins % 60;
    return m ? `${h} h ${m} min` : `${h} h`;
  }
  const hours = Math.round(s / 3600);
  const d = Math.floor(hours / 24);
  const h = hours % 24;
  return h ? `${d} d ${h} h` : `${d} d`;
}

export type Coverage =
  /** The whole interval is within what is retained. */
  | { state: "full" }
  /** History before `retainedFrom` is gone: the interval is answered from there. */
  | { state: "partial"; retainedFrom: Date }
  /** Nothing of the interval is retained. */
  | { state: "none"; retainedFrom: Date };

/** How much of an interval the source still holds, given its retention (null: unknown, taken as full). */
export function coverage(resolved: Resolved, retentionS: number | null, now: number): Coverage {
  if (retentionS === null) return { state: "full" };
  const retainedFrom = new Date(now - retentionS * 1000);
  if (resolved.to.getTime() <= retainedFrom.getTime()) return { state: "none", retainedFrom };
  if (resolved.from.getTime() < retainedFrom.getTime()) return { state: "partial", retainedFrom };
  return { state: "full" };
}

/** Whether a preset fits the retention: a rolling preset longer than it would be mostly empty. */
export function presetAvailable(p: RelativePreset, retentionS: number | null): boolean {
  const s = ROLLING_SECONDS[p];
  return retentionS === null || s === undefined || s <= retentionS;
}

/** The scope an investigation carries beside its range (DESIGN §6.1). */
export interface Scope {
  edge?: string;
  device?: string;
  profile?: string;
}

/** The search of a link that keeps the investigation's range and scope. */
export function contextSearch(r: TimeRange, scope: Scope = {}, zone?: Zone): { range?: string; from?: string; to?: string; tz?: Zone; edge?: string; device?: string; profile?: string } {
  // Calendar days and typed times depend on the zone: a link made in UTC says so.
  return { ...rangeSearch(r), tz: zone === "utc" ? "utc" : undefined, edge: scope.edge || undefined, device: scope.device || undefined, profile: scope.profile || undefined };
}
