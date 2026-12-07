// The demo's sign-in, in the shapes of core's cookie session (docs/decisions/0009; `SessionView`,
// `Login` and the 401 codes of the OpenAPI document). A demo starts signed in, so a page opens
// without a form. Signing out works as it does with core: every request is refused with 401
// until the next sign-in, which takes any password. One session for the whole demo, not one per
// browser: there is no cookie.
import { iso, type DemoState } from "./seed";

interface Answer {
  status: number;
  body: unknown;
}
type Inner = (s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number) => Answer;

/** Core's defaults for `web.session_idle` and `web.session_lifetime`. */
const IDLE_S = 3_600;
const LIFETIME_S = 12 * 3_600;

/** When the demo's session began; null while signed out. */
const began = new WeakMap<DemoState, number | null>();

/**
 * The demo session's view. Its `id` (core's non-secret session identifier) follows the session: the
 * same for as long as it lasts, another for the next one (a sign-in, or a renewal at the lifetime).
 */
/** Counts the demo's sessions: each new one (a sign-in, a renewal) gets the next number for its id, even within one millisecond. */
let sessions = 0;
const ids = new WeakMap<DemoState, string>();

/** A new session for `s` from now on: its id is stored, and stays until the next one. */
function newSession(s: DemoState, since: number) {
  began.set(s, since);
  ids.set(s, `demo-session-${(++sessions).toString(36)}-${since.toString(36)}`);
}

const view = (s: DemoState, since: number) => ({
  user: "admin",
  provider: "local",
  created_at: iso(since),
  expires_at: iso(since + LIFETIME_S * 1000),
  idle_timeout_s: IDLE_S,
  id: ids.get(s) ?? "",
});

/** The demo's API behind its session: `inner` answers every request a signed-in browser makes. */
export function withSession(inner: Inner): Inner {
  return (s, method, rawPath, q, body, now) => {
    if (!began.has(s)) newSession(s, s.startedAt);
    const session = (rawPath.replace(/\/$/, "") || "/") === "/session";
    if (session && method === "POST") {
      newSession(s, now);
      return { status: 200, body: view(s, now) };
    }
    if (session && method === "DELETE") {
      began.set(s, null);
      return { status: 204, body: undefined };
    }
    let since = began.get(s) ?? null;
    if (since === null) return { status: 401, body: { error: { code: "unauthenticated", message: "sign in first" } } };
    // A session of the demo doesn't end by itself: one that reached its lifetime begins again.
    if (now >= since + LIFETIME_S * 1000) {
      since = now;
      newSession(s, since);
    }
    if (session && method === "GET") return { status: 200, body: view(s, since) };
    return inner(s, method, rawPath, q, body, now);
  };
}
