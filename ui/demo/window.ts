// The chart windows core takes in a `window` query parameter (apps/picket-core/src/metrics/query.rs
// `WINDOWS`), shared by every demo endpoint that reads one.

/** Each window's length in seconds. A Map, so a name such as `constructor` is no window. */
const WINDOWS = new Map([["1h", 3600], ["6h", 21_600], ["24h", 86_400], ["72h", 259_200]]);

/** The request's `window` in seconds, 24 h when it names none, or null for one core refuses. */
export function windowOf(q: URLSearchParams): number | null {
  return WINDOWS.get(q.get("window") ?? "24h") ?? null;
}

/** Core's answer to a window it does not know. */
export const badWindow = { status: 400, body: { error: { code: "bad_request", message: "window is 1h, 6h, 24h or 72h" } } };
