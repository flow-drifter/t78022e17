// Whether this browser is signed in, as core's answers say (DESIGN §3 "Signed out"; core.md §12,
// docs/decisions/0009). Core keeps the session and sends its token only in an HttpOnly cookie,
// so the page never sees it. A request without a valid session gets 401 with the code
// `unauthenticated` (never signed in here) or `session_expired` (signed out elsewhere, expired,
// the password changed, core restarted), and the event socket closes with 4401; the shell then
// asks for the password over the page, which stays as it is, drafts included.
import type { components } from "./schema";

export type SessionView = components["schemas"]["SessionView"];

/** The event socket's close code when its session ended (web::session::WS_SESSION_ENDED). */
export const WS_SESSION_ENDED = 4401;

export type SessionState = "ok" | "signed_out" | "expired";

let state: SessionState = "ok";
const listeners = new Set<() => void>();

export const session = {
  get: (): SessionState => state,
  subscribe(fn: () => void): () => void {
    listeners.add(fn);
    return () => void listeners.delete(fn);
  },
  set(next: SessionState) {
    if (next === state) return;
    state = next;
    for (const fn of listeners) fn();
  },
};

/** Called for every 401 core answers: the two session codes ask for a sign-in. */
export function noteUnauthenticated(code: string) {
  if (code === "session_expired") session.set("expired");
  // A page that held a session and lost it keeps saying so: once core has cleared the cookie,
  // later answers say only `unauthenticated`.
  else if (code === "unauthenticated" && state !== "expired") session.set("signed_out");
}
