// Times and time ranges in Core's forms.
import { Refusal, type Schemas } from "./routes";

export const SECOND = 1000;
export const MINUTE = 60 * SECOND;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

/** A moment as Core writes it, to the microsecond. */
export const iso = (ms: number) => new Date(ms).toISOString().replace("Z", "000Z");

/** A moment to the second, as in a certificate. */
export const plainIso = (ms: number) => new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");

/** When something happens later. The page uses its own clock and timers, a test sets them by hand. */
export interface Clock {
  now: () => number;
  after: (ms: number, run: () => void) => void;
}

export const pageClock: Clock = {
  now: () => Date.now(),
  after(ms, run) {
    setTimeout(run, ms);
  },
};

/** A clock that only moves by `advance`, which also runs what falls due. */
export function manualClock(start: number): Clock & { advance: (ms: number) => void } {
  let now = start;
  let waiting: { at: number; run: () => void }[] = [];
  return {
    now: () => now,
    after(ms, run) {
      waiting.push({ at: now + ms, run });
    },
    advance(ms) {
      const end = now + ms;
      for (;;) {
        const next = waiting.filter((w) => w.at <= end).sort((a, b) => a.at - b.at)[0];
        if (!next) break;
        waiting = waiting.filter((w) => w !== next);
        now = Math.max(now, next.at);
        next.run();
      }
      now = end;
    },
  };
}

const WINDOWS = new Map([["1h", HOUR], ["6h", 6 * HOUR], ["24h", DAY], ["72h", 3 * DAY]]);
const LONGEST = 366 * DAY;
/** The steps of a chart: at most about 300 points (apps/picket-core/src/web/range.rs). */
const STEPS_S = [30, 60, 120, 300, 600, 900, 1800, 3600];
const stepFor = (ms: number) => STEPS_S.find((s) => s * 300 * SECOND >= ms) ?? 3600;

export interface Range {
  from: number;
  to: number;
  stepS: number;
  retainedFrom: number;
  clipped: boolean;
}

function instant(name: string, value: string): number {
  const ms = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value) ? Date.parse(value) : Number.NaN;
  if (Number.isNaN(ms)) throw new Refusal(400, "bad_request", `${name}: an RFC 3339 instant with an offset`);
  return ms;
}

/**
 * The time range a request asks for: `window`, or `from` and `to`; the last 24 hours without any of them.
 * A range that begins before `retainedFrom` is cut there, and one that ends before it is refused, as Core does.
 */
export function rangeOf(q: { window?: string; from?: string; to?: string }, now: number, retainedFrom: number): Range {
  if (!q.from) {
    const span = WINDOWS.get(q.window ?? "24h");
    if (!span) throw new Refusal(400, "bad_request", "window is 1h, 6h, 24h or 72h");
    return { from: Math.max(now - span, retainedFrom), to: now, stepS: stepFor(span), retainedFrom, clipped: now - span < retainedFrom };
  }
  const from = instant("from", q.from);
  const to = q.to ? instant("to", q.to) : now;
  if (to <= from) throw new Refusal(400, "bad_request", "from must be before to");
  if (to - from > LONGEST) throw new Refusal(400, "bad_request", "a range is at most 366 days");
  if (to <= retainedFrom) {
    const at = iso(retainedFrom);
    throw new Refusal(422, "range_not_retained", `the range ends before the oldest data core keeps (${at})`, { details: { retained_from: at } });
  }
  const clipped = from < retainedFrom;
  return { from: clipped ? retainedFrom : from, to, stepS: stepFor(to - from), retainedFrom, clipped };
}

/** What Core says of the range it answered for. */
export const rangeUsed = (r: Range, stepS: number | null = null): Schemas["RangeUsed"] => ({
  from: iso(r.from),
  to: iso(r.to),
  step_s: stepS,
  retained_from: iso(r.retainedFrom),
  clipped: r.clipped,
  complete: true,
  incomplete_reason: null,
});
