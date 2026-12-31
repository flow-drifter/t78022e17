// The chart windows and explicit [from, to) ranges core takes in query parameters
// (apps/picket-core/src/metrics/query.rs `WINDOWS`, apps/picket-core/src/web/range.rs).

/** Each window's length in seconds. A Map, so a name such as `constructor` is no window. */
const WINDOWS = new Map([["1h", 3600], ["6h", 21_600], ["24h", 86_400], ["72h", 259_200]]);
const MAX_SPAN_S = 366 * 86_400;

/** The request's `window` in seconds, 24 h when it names none, or null for one core refuses. */
function windowOf(q: URLSearchParams): number | null {
  return WINDOWS.get(q.get("window") ?? "24h") ?? null;
}

/** Core's answer to a window it does not know. */
const badWindow = { status: 400, body: { error: { code: "bad_request", message: "window is 1h, 6h, 24h or 72h" } } };

export interface ResolvedRange {
  from: number;
  to: number;
  spanS: number;
  stepS: number;
  retainedFrom: number;
  clipped: boolean;
  explicit: boolean;
}

export type RangeParseResult =
  | { ok: true; range: ResolvedRange }
  | { ok: false; answer: { status: number; body: unknown } };

const bad = (message: string) => ({
  ok: false as const,
  answer: { status: 400, body: { error: { code: "bad_request", message } } },
});

/** Core's steps of a chart: at most about 300 points (web/range.rs `step_for`). */
const STEPS_S = [30, 60, 120, 300, 600, 900, 1800, 3600];
const demoStepS = (spanS: number): number => STEPS_S.find((step) => step * 300 >= spanS) ?? 3600;

function parseInstant(value: string): number | null {
  if (value.length > 64 || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) {
    return null;
  }
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

/** Parses either `window` or explicit `from`/`to` (matching `apps/picket-core/src/web/range.rs`). */
export function rangeOf(q: URLSearchParams, now: number, retentionS = 72 * 3600): RangeParseResult {
  const rawFrom = q.get("from") || null;
  const rawTo = q.get("to") || null;
  const hasWindow = q.has("window");
  const retainedFrom = now - retentionS * 1000;

  if (rawFrom === null && rawTo === null) {
    const spanS = windowOf(q);
    if (spanS === null) return { ok: false, answer: badWindow };
    const from = now - spanS * 1000;
    return {
      ok: true,
      range: { from, to: now, spanS, stepS: demoStepS(spanS), retainedFrom, clipped: false, explicit: false },
    };
  }
  if (rawFrom === null) return bad("to is only taken with from");
  if (hasWindow) return bad("send either window or from and to, not both");

  const parsedFrom = parseInstant(rawFrom);
  if (parsedFrom === null) return bad("from: an RFC 3339 instant with an offset");
  const parsedTo = rawTo !== null ? parseInstant(rawTo) : now;
  if (parsedTo === null) return bad("to: an RFC 3339 instant with an offset");
  if (parsedTo <= parsedFrom) return bad("from must be before to");

  const rawSpanS = Math.round((parsedTo - parsedFrom) / 1000);
  if (rawSpanS > MAX_SPAN_S) return bad("a range is at most 366 days");
  if (parsedTo <= retainedFrom) {
    const at = new Date(retainedFrom).toISOString();
    return {
      ok: false,
      answer: {
        status: 422,
        body: {
          error: {
            code: "range_not_retained",
            message: `the range ends before the oldest data core keeps (${at})`,
            details: { retained_from: at },
          },
        },
      },
    };
  }
  const clipped = parsedFrom < retainedFrom;
  const from = clipped ? retainedFrom : parsedFrom;
  const spanS = Math.max(1, Math.round((parsedTo - from) / 1000));
  return {
    ok: true,
    range: { from, to: parsedTo, spanS, stepS: demoStepS(spanS), retainedFrom, clipped, explicit: true },
  };
}
