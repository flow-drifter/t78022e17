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
const view = (since: number) => ({
  user: "admin",
  provider: "local",
  created_at: iso(since),
  expires_at: iso(since + LIFETIME_S * 1000),
  idle_timeout_s: IDLE_S,
  id: `demo-session-${since.toString(36)}`,
});

/** The demo's API behind its session: `inner` answers every request a signed-in browser makes. */
export function withSession(inner: Inner): Inner {
  return (s, method, rawPath, q, body, now) => {
    if (!began.has(s)) began.set(s, s.startedAt);
    const session = (rawPath.replace(/\/$/, "") || "/") === "/session";
    if (session && method === "POST") {
      began.set(s, now);
      return { status: 200, body: view(now) };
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
      began.set(s, since);
    }
    if (session && method === "GET") return { status: 200, body: view(since) };
    return inner(s, method, rawPath, q, body, now);
  };
}
