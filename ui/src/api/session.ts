// Whether this browser is signed in, as core's answers say (DESIGN §3 "Signed out"; core.md §12,
// docs/decisions/0009). Core keeps the session and sends its token only in an HttpOnly cookie,
// so the page never sees it. A request without a valid session gets 401 with the code
// `unauthenticated` (never signed in here) or `session_expired` (signed out elsewhere, expired,
// the password changed, core restarted), and the event socket closes with 4401; the shell then
// asks for the password over the page, which stays as it is, drafts included.
//
// A 401 speaks for the cookie its request carried, which may not be the browser's cookie now: a
// sign-in or a password change made here gives the browser a new one (`session.renew`), and a
// request sent before that one landed can be answered `session_expired` after it (the password
// change ended every session, the one that request carried included). Each request takes a
// `SessionMark` when it is sent: a 401 for a cookie that was replaced since says nothing about the
// page's session, and one that arrives while a renewal is in flight waits for its outcome.
import type { components } from "./schema";

export type SessionView = components["schemas"]["SessionView"];

/** The event socket's close code when its session ended (web::session::WS_SESSION_ENDED). */
export const WS_SESSION_ENDED = 4401;

export type SessionState = "ok" | "signed_out" | "expired";

/** Which of this browser's session cookies a request was sent with: see `session.mark`. */
export interface SessionMark {
  readonly epoch: number;
}

let state: SessionState = "ok";
const listeners = new Set<() => void>();
/** Moves on each time a renewal gives this browser a new session cookie. */
let epoch = 0;
/** Renewals in flight (`session.renew`). */
let renewing = 0;
/** What a 401 that arrived during a renewal says, applied when the renewals settle unless one gave the browser a new cookie. */
let held: { code: string; epoch: number } | null = null;
let settledWaiters: (() => void)[] = [];

function setState(next: SessionState) {
  if (next === state) return;
  state = next;
  for (const fn of listeners) fn();
}

function apply(code: string) {
  if (code === "session_expired") setState("expired");
  // A page that held a session and lost it keeps saying so: a later answer may say only
  // `unauthenticated` (a request sent without a cookie).
  else if (code === "unauthenticated" && state !== "expired") setState("signed_out");
}

function settle() {
  const h = held;
  held = null;
  if (h && h.epoch === epoch) apply(h.code);
  const waiters = settledWaiters;
  settledWaiters = [];
  for (const w of waiters) w();
}

export const session = {
  get: (): SessionState => state,
  subscribe(fn: () => void): () => void {
    listeners.add(fn);
    return () => void listeners.delete(fn);
  },
  set: setState,
  /** Taken as a request is sent (api/http.ts): the cookie it carries is the one of this epoch. */
  mark: (): SessionMark => ({ epoch }),
  /**
   * Runs a request that gives this browser a new session cookie when it succeeds (a sign-in, a
   * password change). Until it settles, a 401 for an older cookie is held (`noteUnauthenticated`);
   * once it succeeded, such answers are about a cookie the browser no longer holds.
   */
  async renew<T>(send: () => Promise<T>): Promise<T> {
    renewing++;
    try {
      const out = await send();
      epoch++;
      return out;
    } finally {
      renewing--;
      if (renewing === 0) settle();
    }
  },
  /** Resolves once no renewal is in flight (at once when none is). */
  settled(): Promise<void> {
    if (renewing === 0) return Promise.resolve();
    return new Promise((resolve) => settledWaiters.push(resolve));
  },
  /** Tests: signed in, no renewal in flight, nothing held. */
  reset() {
    renewing = 0;
    held = null;
    settle();
    setState("ok");
  },
};

/**
 * Called for every 401 core answers: the two session codes ask for a sign-in, unless the cookie
 * the request carried (`mark`, from when it was sent) was replaced since, or a renewal that may
 * replace it is still in flight (then the answer waits for its outcome).
 */
export function noteUnauthenticated(code: string, mark?: SessionMark) {
  if (code !== "session_expired" && code !== "unauthenticated") return;
  const sent = mark?.epoch ?? epoch;
  // The browser holds a newer cookie than the one this answer is about.
  if (sent !== epoch) return;
  if (renewing > 0) {
    // `session_expired` says more than `unauthenticated`: the stronger one is kept.
    if (!held || code === "session_expired") held = { code, epoch: sent };
    return;
  }
  apply(code);
}
