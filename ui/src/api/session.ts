// Whether this browser is signed in, as core's answers say (DESIGN §3 "Signed out"; core.md §12,
// docs/decisions/0009). Core keeps the session and sends its token only in an HttpOnly cookie,
// so the page never sees it. A request without a valid session gets 401 with the code
// `unauthenticated` (never signed in here) or `session_expired` (signed out elsewhere, expired,
// the password changed, core restarted), and the event socket closes with 4401; the shell then
// asks for the password over the page, which stays as it is, drafts included.
//
// A 401 speaks for the cookie its request carried, which may not be the browser's cookie now: a
// sign-in, a password change or a sign-out made here changes it (`session.changeCookie`), and so
// does another tab's (the cookie is the browser's, shared by its tabs; core's session views show
// it: `noteSessionView`). Each request takes a `SessionMark` as it is sent, its place in the order
// of this page's requests. What the page knows is kept in that order:
//
// - `cookieFrom`: the first place known to carry the cookie held now. A change made here moves it
//   to the next request; a view that shows another session than before moves it to that view's
//   request (requests sent from there on carried the new cookie).
// - The session view of the latest request that told of one (`current`, `currentSeq`): an answer
//   to an earlier request is older news.
//
// A 401 from a request sent with the cookie held now, after the latest view, and while no change
// is out, signs the page out. Any other is ambiguous (it may be about a cookie replaced since, or
// a session that ended after a later read saw it): the page asks core once more, without counting
// as activity (`confirm`), once no change is out, and that answer decides. The changes run one at a
// time, each with what it does to the page's state applied before the next one is sent, so an
// answer that comes late never overrides a later change's.
import type { components } from "./schema";

export type SessionView = components["schemas"]["SessionView"];

/** The event socket's close code when its session ended (web::session::WS_SESSION_ENDED). */
export const WS_SESSION_ENDED = 4401;

export type SessionState = "ok" | "signed_out" | "expired";

/** A request's place in this page's order of requests, taken as it is sent: see `session.mark`. */
export interface SessionMark {
  readonly seq: number;
  /** How many times the page had stopped being signed in by then. */
  readonly ends: number;
}

/**
 * What core said when asked about the session (`confirm`): a view of it, that there is none (the
 * 401's code), or nothing (no answer, another error: no evidence either way).
 */
export type Confirmation = { view: unknown } | { ended: string } | null;

/** How a confirmation came out: the session stands, it ended, or core couldn't tell. */
export type Confirmed = "ok" | "ended" | "unknown";

let state: SessionState = "ok";
const listeners = new Set<() => void>();
/** The last `SessionMark.seq` given. */
let seq = 0;
/** The first `SessionMark.seq` known to carry the cookie held now. */
let cookieFrom = 0;
/** Times the page stopped being signed in (`ok` to another state). */
let ends = 0;
/** Moves on whenever what views derive from the session changes (`version`). */
let version = 0;
/** The session view core last told of, for the cookie held now; null before any. */
let current: SessionView | null = null;
/** When the request that told of `current` was sent; an earlier request's answer is older news. */
let currentSeq = -1;
/** Cookie changes queued or in flight. */
let changing = 0;
/** The end of the queue of cookie changes: each is sent once the one before it settled. */
let queue: Promise<unknown> = Promise.resolve();
let settledWaiters: (() => void)[] = [];

/** Asks core about the session without counting as activity (set by the event stream). */
let confirmer: (() => Promise<Confirmation>) | null = null;
/** Hear each view a confirmation told of, for what shows the session (the session query). */
const viewListeners = new Set<(view: SessionView) => void>();
/** A confirmation running, and whether another was asked for while it ran. */
let confirming: Promise<Confirmed> | null = null;
let confirmAgain = false;
/** Read through a call: another `confirm` sets it while one awaits core. */
const askedAgain = () => confirmAgain;

function notify() {
  version++;
  for (const fn of listeners) fn();
}

function setState(next: SessionState) {
  if (next === state) return;
  if (state === "ok") ends++;
  state = next;
  notify();
}

function apply(code: string) {
  if (code === "session_expired") setState("expired");
  // A page that held a session and lost it keeps saying so: a later answer may say only
  // `unauthenticated` (a request sent without a cookie).
  else if (code === "unauthenticated" && state !== "expired") setState("signed_out");
}

/** The cookie held now is another, carried from request `from` on: what was known of the one before is over. */
function newCookie(from: number) {
  cookieFrom = Math.max(cookieFrom, from);
  current = null;
  notify();
}

/** Whether a request was sent with the cookie held now, after the latest view, with no change out. */
function decisive(mark: SessionMark): boolean {
  return mark.seq >= cookieFrom && mark.seq >= currentSeq && changing === 0;
}

function settle() {
  const waiters = settledWaiters;
  settledWaiters = [];
  for (const w of waiters) w();
}

/** Returned by `changeCookie` for a change whose `when` no longer held when its turn came: nothing was sent. */
export const SKIPPED: unique symbol = Symbol("skipped");

export const session = {
  get: (): SessionState => state,
  subscribe(fn: () => void): () => void {
    listeners.add(fn);
    return () => void listeners.delete(fn);
  },
  set: setState,
  /** Taken as a request is sent (api/http.ts): its place in the order of this page's requests. */
  mark: (): SessionMark => ({ seq: ++seq, ends }),
  /**
   * Whether what a request (a sign-out's) was sent with is still this browser's session: no
   * cookie was revealed since that a later request carried first (a change made here after it, a
   * replacement a later request showed), and the page didn't stop being signed in. A replacement
   * an earlier request showed doesn't count: this request carried the new cookie already.
   */
  isCurrent: (mark: SessionMark): boolean => mark.seq >= cookieFrom && mark.ends === ends,
  /**
   * Moves on whenever `isCurrent` may answer otherwise (a cookie change here, a replacement core
   * showed) or the state changes: for `useSyncExternalStore`, and for tests that something changed.
   */
  generation: (): number => version,
  /** The session view core last told of for the cookie held now, if any. */
  view: (): SessionView | null => current,
  /**
   * Runs a request that changes this browser's session cookie when it succeeds: a sign-in or a
   * password change (a new cookie), a sign-out (none). Such requests run one at a time in this
   * tab, in the order asked: `send` is called once every earlier one settled, and `changed` (what
   * the success means for the page, e.g. its state) runs before the next one is sent, so a late
   * answer never overrides a later change. While one is out, a 401 is ambiguous (`noteUnauthenticated`).
   * `send` throwing (refused, no answer) changes nothing. With `when`, the change is sent only if
   * that still holds when its turn comes (a retry of something about one session); otherwise
   * nothing is sent or changed and it resolves `SKIPPED`.
   */
  changeCookie<T>(send: () => Promise<T>, changed?: (out: T) => void, when?: () => boolean): Promise<T | typeof SKIPPED> {
    changing++;
    const run = queue.then(async () => {
      try {
        if (when && !when()) return SKIPPED;
        const out = await send();
        // Requests sent from now on carry the new cookie.
        newCookie(seq + 1);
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
  /** Sets how the page asks core about its session without counting as activity (`confirm`); null: it can't. */
  setConfirmer(fn: (() => Promise<Confirmation>) | null) {
    confirmer = fn;
  },
  /** Hears each view of the cookie held now that a confirmation told of. */
  onConfirmedView(fn: (view: SessionView) => void): () => void {
    viewListeners.add(fn);
    return () => void viewListeners.delete(fn);
  },
  /**
   * Asks core about the session once no cookie change is out, and acts on its answer: a view is
   * noted (`noteSessionView`), a 401 signs the page out if nothing changed the cookie meanwhile,
   * no answer changes nothing. Asked again while one runs, one more runs after it (the first may
   * have been sent before what asked); a confirmation's own answer never asks for another unless
   * a change made it ambiguous, at most a few times in a row.
   */
  confirm(): Promise<Confirmed> {
    if (confirming) {
      confirmAgain = true;
      return confirming;
    }
    const run = async (): Promise<Confirmed> => {
      let outcome: Confirmed = "unknown";
      for (let round = 0; round < 3; round++) {
        confirmAgain = false;
        await session.settled();
        const ask = confirmer;
        if (!ask) return "unknown";
        const mark = session.mark();
        const answer = await ask().catch((): Confirmation => null);
        if (answer === null) {
          outcome = "unknown";
        } else if ("ended" in answer) {
          if (decisive(mark)) {
            apply(answer.ended);
            outcome = "ended";
          } else {
            // A change made meanwhile: what it ended is unclear; ask again after it.
            confirmAgain = askedAgain() || mark.seq >= cookieFrom;
            outcome = "unknown";
          }
        } else if (noteSessionView(answer.view, mark)) {
          const view = current;
          if (view) for (const fn of viewListeners) fn(view);
          outcome = "ok";
        }
        if (!askedAgain()) break;
      }
      return outcome;
    };
    confirming = run().finally(() => {
      confirming = null;
    });
    return confirming;
  },
  /** Tests: signed in, no cookie change queued, nothing known, no confirmer. */
  reset() {
    current = null;
    currentSeq = -1;
    cookieFrom = seq + 1;
    changing = 0;
    queue = Promise.resolve();
    confirmer = null;
    viewListeners.clear();
    confirming = null;
    confirmAgain = false;
    settle();
    setState("ok");
  },
};

/**
 * Called for every 401 core answers, with the mark its request was sent with: the two session codes
 * sign the page out when the answer is decisive (sent with the cookie held now, after the latest
 * view of it, no change out). Otherwise it may be about a cookie replaced since or a session that
 * ended after a later read: core is asked once more (`session.confirm`), which decides. Without a
 * mark (no order known) it is taken as it is.
 */
export function noteUnauthenticated(code: string, mark?: SessionMark) {
  if (code !== "session_expired" && code !== "unauthenticated") return;
  if (mark === undefined || decisive(mark)) apply(code);
  else void session.confirm();
}

/**
 * Called with each session view core answers for this browser (`GET session`, a confirmation, a
 * sign-in), with the mark its request was sent with. Returns whether the view is the latest news:
 * one from a request sent with a cookie replaced since, or before the request whose view the page
 * holds, is older news, changes nothing, and is never taken for a replacement.
 *
 * The browser's cookie is shared by its tabs, so another tab's sign-in or password change replaces
 * this one's session without a change here: core then tells of a session with another account,
 * provider or `created_at` than the one before, and the cookie held now counts as carried from that
 * view's request on (what the page showed about the session before, such as a sign-out's warning
 * sent earlier, is over; one sent after it is about the new session and stands). The same three
 * mean the same session as far as the page can tell: core gives `created_at` to the microsecond,
 * so two sessions that share them began in the same microsecond. The first view after a change
 * made here, or at startup, is what the cookie holds. A view that can't be read can't show the
 * same session. Only an answer counts: a request that got none (offline) says nothing.
 */
export function noteSessionView(view: unknown, mark?: SessionMark): boolean {
  const sentAt = mark?.seq ?? ++seq;
  // Sent with a cookie replaced since, or before the request whose view the page holds.
  if (sentAt < cookieFrom || sentAt < currentSeq) return false;
  const v = (view && typeof view === "object" ? view : {}) as Partial<SessionView>;
  const readable = typeof v.user === "string" && typeof v.provider === "string" && typeof v.created_at === "string";
  const before = current;
  const same = before !== null && readable && before.user === v.user && before.provider === v.provider && before.created_at === v.created_at;
  if (before !== null && !same) newCookie(sentAt);
  current = readable ? (v as SessionView) : null;
  currentSeq = sentAt;
  return true;
}
