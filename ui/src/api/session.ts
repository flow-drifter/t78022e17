// Whether this browser is signed in, as core's answers say (DESIGN §3 "Signed out"; core.md §12,
// docs/decisions/0009). Core keeps the session and sends its token only in an HttpOnly cookie,
// so the page never sees it. A request without a valid session gets 401 with the code
// `unauthenticated` (never signed in here) or `session_expired` (signed out elsewhere, expired,
// the password changed, core restarted), and the event socket closes with 4401; the shell then
// asks for the password over the page, which stays as it is, drafts included.
//
// A 401 speaks for the cookie its request carried, which may not be the browser's cookie now: a
// sign-in, a password change or a sign-out made here changes it (`session.changeCookie`), and a
// request sent before that change landed can be answered `session_expired` after it (the password
// change ended every session, the one that request carried included). Each request takes a
// `SessionMark` when it is sent: a 401 for a cookie that was changed since says nothing about the
// page's session, and one that arrives while a change is queued or in flight waits for its outcome.
// The changes themselves run one at a time, each with what it does to the page's state applied
// before the next one is sent, so an answer that comes late never overrides a later change's.
import type { components } from "./schema";

export type SessionView = components["schemas"]["SessionView"];

/** The event socket's close code when its session ended (web::session::WS_SESSION_ENDED). */
export const WS_SESSION_ENDED = 4401;

export type SessionState = "ok" | "signed_out" | "expired";

/** Which of this browser's session cookies a request was sent with: see `session.mark`. */
export interface SessionMark {
  readonly epoch: number;
  /** When it was sent, in this page's order of requests. */
  readonly seq: number;
}

let state: SessionState = "ok";
const listeners = new Set<() => void>();
/**
 * Which cookie this browser holds, as far as this page knows. Moves on each time it changes: a
 * cookie change made here succeeds (`session.changeCookie`), or core tells of another session than
 * the one this cookie was seen to hold (`noteSessionView`: another tab replaced the shared cookie).
 * What a request sent with the cookie before says (a 401, a session view) is then about a cookie
 * the browser no longer holds.
 */
let epoch = 0;
/** Cookie changes queued or in flight. */
let changing = 0;
/** The end of the queue of cookie changes: each is sent once the one before it settled. */
let queue: Promise<unknown> = Promise.resolve();
/** What a 401 that arrived during a cookie change says, applied when the changes settle unless one changed the cookie. */
let held: { code: string; epoch: number } | null = null;
let settledWaiters: (() => void)[] = [];

/** Times the page stopped being signed in (`ok` to another state). */
let ends = 0;
/**
 * The session core last told of for this epoch's cookie (`SessionView`), or null before any view
 * of it: the first view of a new cookie is what it holds, never evidence of a replacement.
 */
let current: SessionView | null = null;
/** When the request that told of `current` was sent (`SessionMark.seq`); earlier requests' answers about the session are older news. */
let currentSeq = -1;
/** The last `SessionMark.seq` given. */
let seq = 0;

/** Another cookie than before: what was known of the one before (its view, an answer held for it) is over. */
function nextEpoch() {
  epoch++;
  held = null;
  current = null;
}

function notify() {
  for (const fn of listeners) fn();
}

/** Returned by `changeCookie` for a change whose `when` no longer held when its turn came: nothing was sent. */
export const SKIPPED: unique symbol = Symbol("skipped");

function setState(next: SessionState) {
  if (next === state) return;
  if (state === "ok") ends++;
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
  mark: (): SessionMark => ({ epoch, seq: ++seq }),
  /**
   * Moves on whenever this browser's cookie changes (here, or in another tab as core's views show:
   * `epoch`) or the page stops being signed in; listeners hear it as they hear the state. What a
   * view showed about the session of an earlier generation (a sign-out's warning) is over in a
   * later one. Each replacement moves it once.
   */
  generation: (): number => epoch + ends,
  /** The session view core last told of for the cookie held now (`noteSessionView`), if any. */
  view: (): SessionView | null => current,
  /**
   * Runs a request that changes this browser's session cookie when it succeeds: a sign-in or a
   * password change (a new cookie), a sign-out (none). Such requests run one at a time in this
   * tab, in the order asked: `send` is called once every earlier one settled, and `changed` (what
   * the success means for the page, e.g. its state) runs before the next one is sent, so a late
   * answer never overrides a later change. Until the queue is empty, a 401 for the cookie before
   * is held (`noteUnauthenticated`); once a change succeeded, such answers are about a cookie the
   * browser no longer holds. `send` throwing (refused, no answer) changes nothing. With `when`,
   * the change is sent only if that still holds when its turn comes (a retry of something about
   * one session); otherwise nothing is sent or changed and it resolves `SKIPPED`.
   */
  changeCookie<T>(send: () => Promise<T>, changed?: (out: T) => void, when?: () => boolean): Promise<T | typeof SKIPPED> {
    changing++;
    const run = queue.then(async () => {
      try {
        if (when && !when()) return SKIPPED;
        const out = await send();
        nextEpoch();
        // Views of the cookie before (a sign-out's warning about it) are over.
        notify();
        changed?.(out);
        return out;
      } finally {
        // Never below 0: a test's `reset` may have emptied the queue under a change still out.
        changing = Math.max(0, changing - 1);
        if (changing === 0) settle();
      }
    });
    queue = run.catch(() => undefined);
    return run;
  },
  /** Resolves once no cookie change is queued or in flight (at once when none is). */
  settled(): Promise<void> {
    if (changing === 0) return Promise.resolve();
    return new Promise((resolve) => settledWaiters.push(resolve));
  },
  /** Tests: signed in, no cookie change queued, nothing held. */
  reset() {
    current = null;
    currentSeq = -1;
    changing = 0;
    queue = Promise.resolve();
    held = null;
    settle();
    setState("ok");
  },
};

/**
 * Called for every 401 core answers: the two session codes ask for a sign-in, unless the cookie
 * the request carried (`mark`, from when it was sent) was changed since, or a change that may
 * replace it is queued or in flight (then the answer waits for its outcome).
 */
export function noteUnauthenticated(code: string, mark?: SessionMark) {
  if (code !== "session_expired" && code !== "unauthenticated") return;
  const sent = mark?.epoch ?? epoch;
  // The browser holds a newer cookie than the one this answer is about.
  if (sent !== epoch) return;
  // Core told of a current session for a request sent after this one: this answer is older news
  // (were the session over since, the next answers say so).
  if (mark !== undefined && mark.seq < currentSeq) return;
  if (changing > 0) {
    // `session_expired` says more than `unauthenticated`: the stronger one is kept.
    if (!held || code === "session_expired") held = { code, epoch: sent };
    return;
  }
  apply(code);
}

/**
 * Called with each session view core answers for this browser (`GET session`, the event socket's
 * check, a sign-in), with the `mark` its request was sent with. Returns whether the view is about
 * the cookie held now: one sent with a cookie since replaced (here, or as an earlier view showed)
 * says nothing now and changes nothing, so a late answer for the session before never counts as
 * a replacement again nor takes the place of the newer view; nor does one sent before the request
 * whose view the page holds (older news of the same cookie).
 *
 * The browser's cookie is shared by its tabs, so another tab's sign-in or password change replaces
 * this one's session without a change here: core then tells of a session with another account,
 * provider or `created_at` than the one this cookie was seen to hold, and the epoch moves on, once
 * (requests sent before are about the cookie before: their 401s and views are set aside, and what
 * the page showed about that session, such as a sign-out's warning, is over). The same three mean
 * the same session as far as the page can tell: core gives `created_at` to the microsecond, so two
 * sessions that share them began in the same microsecond. The first view of a cookie (after a
 * sign-in, a password change made here, a replacement, or at startup) is what it holds. A view
 * that can't be read can't show the same session: the epoch moves on. Only an answer counts: a
 * request that got none (offline) says nothing.
 */
export function noteSessionView(view: unknown, mark?: SessionMark): boolean {
  if (mark !== undefined && (mark.epoch !== epoch || mark.seq < currentSeq)) return false;
  const sentAt = mark?.seq ?? ++seq;
  const v = (view && typeof view === "object" ? view : {}) as Partial<SessionView>;
  const readable = typeof v.user === "string" && typeof v.provider === "string" && typeof v.created_at === "string";
  const before = current;
  const same = before !== null && readable && before.user === v.user && before.provider === v.provider && before.created_at === v.created_at;
  if (before !== null && !same) nextEpoch();
  current = readable ? (v as SessionView) : null;
  currentSeq = sentAt;
  if (before !== null && !same) notify();
  return true;
}
