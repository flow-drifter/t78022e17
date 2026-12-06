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
/** Outstanding work belongs to the session manager that started it. */
let lifetime = 0;
/** The end of the queue of cookie changes: each is sent once the one before it settled. */
let queue: Promise<unknown> = Promise.resolve();
let settledWaiters: (() => void)[] = [];

/**
 * Who asks core about the session without counting as activity, and who hears the views it gets:
 * set by the page's event stream for as long as it is mounted (`setConfirmer`). A confirmation
 * belongs to the owner it started under: once that one is replaced (the shell unmounted, another
 * mounted), whatever it was waiting for (a cookie change, core's answer) changes nothing and is
 * told to no one.
 */
interface Owner {
  readonly ask: () => Promise<Confirmation>;
  readonly views: Set<(view: SessionView) => void>;
}
let owner: Owner | null = null;
/** A confirmation running, its owner, and whether another was asked for while it ran. */
let confirming: Promise<Confirmed> | null = null;
let confirmingFor: Owner | null = null;
let confirmAgain = false;
/** Read through a call: another `confirm` sets it while one awaits core. */
const askedAgain = () => confirmAgain;
/**
 * Checks in close succession wait for each other: the second waits this long after the first,
 * each next one twice as long up to the cap, until none was made for a while. A first check after
 * a quiet spell goes at once. So asks that come meanwhile coalesce, and a stream of 401s can't
 * become a stream of checks.
 */
const RECHECK_MIN_MS = 250;
const RECHECK_MAX_MS = 8000;
const RECHECK_QUIET_MS = 2 * RECHECK_MAX_MS;
let recheckWait = 0;
let lastCheck = -Infinity;

/** Waits until the next check may go (see `RECHECK_MIN_MS`). */
async function paced() {
  const since = Date.now() - lastCheck;
  if (since > RECHECK_QUIET_MS) recheckWait = 0;
  if (recheckWait > since) await new Promise((r) => setTimeout(r, recheckWait - since));
}

/** A check was answered (or got none): the next one waits longer. */
function checked() {
  lastCheck = Date.now();
  recheckWait = recheckWait === 0 ? RECHECK_MIN_MS : Math.min(recheckWait * 2, RECHECK_MAX_MS);
}

/**
 * What signed the page out after a 401: when that request was sent and the session it was about
 * (the view held then). A view of another session from a request sent after it shows the browser
 * holds a replacement (another tab's sign-in or password change), and the page is signed in again.
 * A deliberate state change (a sign-out, a sign-in) clears it.
 */
let lock: { seq: number; about: SessionView | null } | null = null;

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

/** A 401's code, from a request sent at `sentAt` (Infinity: order unknown), signs the page out. */
function apply(code: string, sentAt: number) {
  const was = state;
  if (code === "session_expired") setState("expired");
  // A page that held a session and lost it keeps saying so: a later answer may say only
  // `unauthenticated` (a request sent without a cookie).
  else if (code === "unauthenticated" && state !== "expired") setState("signed_out");
  if (was === "ok" && state !== "ok") lock = { seq: sentAt, about: current };
}

const sameSession = (a: Partial<SessionView>, b: Partial<SessionView>) => a.user === b.user && a.provider === b.provider && a.created_at === b.created_at;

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
  /** A deliberate change of state (a sign-out confirmed, a sign-in): nothing a later read shows undoes it. */
  set(next: SessionState) {
    lock = null;
    setState(next);
  },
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
    const started = lifetime;
    changing++;
    const run = queue.then(async () => {
      try {
        if (started !== lifetime || (when && !when())) return SKIPPED;
        const out = await send();
        if (started !== lifetime) return SKIPPED;
        // Requests sent from now on carry the new cookie.
        newCookie(seq + 1);
        changed?.(out);
        return out;
      } finally {
        if (started === lifetime) {
          changing--;
          if (changing === 0) settle();
        }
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
  /**
   * Sets how the page asks core about its session without counting as activity (`confirm`), as a
   * new owner: confirmations started under the one before change nothing from now on. null: none.
   */
  setConfirmer(fn: (() => Promise<Confirmation>) | null): () => void {
    const mine: Owner | null = fn ? { ask: fn, views: new Set() } : null;
    owner = mine;
    // Detaching ends this owner only: one set since stays.
    return () => {
      if (owner === mine) owner = null;
    };
  },
  /** Hears each view of the cookie held now that a confirmation of the current owner told of. */
  onConfirmedView(fn: (view: SessionView) => void): () => void {
    const views = owner?.views;
    views?.add(fn);
    return () => void views?.delete(fn);
  },
  /**
   * Asks core about the session once no cookie change is out, and acts on its answer: a view is
   * noted (`noteSessionView`) and told to the owner's listeners, a 401 signs the page out if
   * nothing changed the cookie meanwhile, no answer changes nothing. Asked again while one runs
   * (by the same owner), one more round runs after it; checks in close succession wait for each
   * other, longer while asks keep coming (`paced`): none is lost, and many coalesce. A round's own answer never asks for another
   * unless a change made it unclear. It stops once the page isn't signed in (nothing left to
   * decide), on reset, or when its owner was replaced.
   */
  confirm(): Promise<Confirmed> {
    if (confirming && confirmingFor === owner) {
      confirmAgain = true;
      return confirming;
    }
    const started = lifetime;
    const mine = owner;
    const stale = () => started !== lifetime || owner !== mine;
    const run = async (): Promise<Confirmed> => {
      let outcome: Confirmed = "unknown";
      for (;;) {
        confirmAgain = false;
        await paced();
        if (stale()) return "unknown";
        await session.settled();
        if (stale() || !mine || state !== "ok") return outcome;
        const mark = session.mark();
        const answer = await mine.ask().catch((): Confirmation => null);
        checked();
        if (stale()) return "unknown";
        if (answer === null) {
          outcome = "unknown";
        } else if ("ended" in answer) {
          if (decisive(mark)) {
            apply(answer.ended, mark.seq);
            outcome = "ended";
          } else {
            // A change made meanwhile: what it ended is unclear; ask again after it.
            confirmAgain = askedAgain() || mark.seq >= cookieFrom;
            outcome = "unknown";
          }
        } else if (noteSessionView(answer.view, mark)) {
          const view = current;
          if (view) for (const fn of mine.views) fn(view);
          outcome = "ok";
        }
        if (!askedAgain()) return outcome;
      }
    };
    const promise: Promise<Confirmed> = run().finally(() => {
      if (confirming === promise) {
        confirming = null;
        confirmingFor = null;
      }
    });
    confirming = promise;
    confirmingFor = mine;
    return promise;
  },
  /** Resolves once no cookie change and no check of the session is out (tests). */
  async idle(): Promise<void> {
    while (changing > 0 || confirming) {
      await session.settled();
      await confirming?.catch(() => undefined);
    }
  },
  /** Tests: signed in, no cookie change queued, nothing known, no confirmer. */
  reset() {
    lifetime++;
    current = null;
    currentSeq = -1;
    cookieFrom = seq + 1;
    changing = 0;
    queue = Promise.resolve();
    owner = null;
    lock = null;
    recheckWait = 0;
    lastCheck = -Infinity;
    confirming = null;
    confirmingFor = null;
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
  if (mark === undefined || decisive(mark)) apply(code, mark?.seq ?? Infinity);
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
  const same = before !== null && readable && sameSession(before, v);
  if (before !== null && !same) newCookie(sentAt);
  current = readable ? (v as SessionView) : null;
  currentSeq = sentAt;
  // Signed out by a 401 about one session, and a request sent after it shows another: the browser
  // holds a replacement (another tab's sign-in or password change). The same session, or one the
  // page didn't know, keeps it signed out: that 401 may be the session's end.
  if (lock && state !== "ok" && sentAt > lock.seq && lock.about && readable && !sameSession(lock.about, v)) {
    lock = null;
    setState("ok");
  }
  return true;
}
