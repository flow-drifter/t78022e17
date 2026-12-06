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
/**
 * The first `SessionMark.seq` after the latest cookie change made here: replies to requests sent
 * before it are about a cookie this tab replaced. (A replacement another tab made, which only a
 * view shows, moves `cookieFrom` but not this: an earlier request may have carried it already.)
 */
let localFrom = 0;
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
/** Who waits for the cookie changes to settle; each removes itself once it no longer waits. */
const settledWaiters = new Set<() => void>();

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
  /** This owner's pacing (`paced`): another owner's checks never delay its own. */
  recheckWait: number;
  lastCheck: number;
  /** Set once this owner is replaced, detached or reset. */
  retired: boolean;
  /**
   * What its checks wait for now, each ended at once on retirement. Each wait removes its own
   * entry as soon as it settles, so the set holds only waits still out.
   */
  readonly onRetire: Set<() => void>;
}
let owner: Owner | null = null;

/**
 * A mounted shell's way to check the session and its listeners, in the order shells attached
 * (`setConfirmer`). The newest still attached is the current one; when it detaches while an older
 * one is still mounted (an overlap of shell lifetimes in one page: a remount, React's StrictMode
 * double mount), the older one resumes under a new owner, so checks started before stay retired.
 * Each browser tab is its own runtime with its own registrations.
 */
interface Registration {
  readonly ask: () => Promise<Confirmation>;
  readonly views: Set<(view: SessionView) => void>;
}
const registrations: Registration[] = [];
let ownerFor: Registration | null = null;

function newOwner(reg: Registration): Owner {
  return { ask: reg.ask, views: reg.views, recheckWait: 0, lastCheck: -Infinity, retired: false, onRetire: new Set() };
}

/** The newest registration, as a new owner (the one before retired), or none. */
function resumeNewest() {
  const top = registrations.at(-1) ?? null;
  ownerFor = top;
  replaceOwner(top ? newOwner(top) : null);
}

function retire(o: Owner) {
  if (o.retired) return;
  o.retired = true;
  const waits = [...o.onRetire];
  o.onRetire.clear();
  for (const end of waits) end();
}

/** Another owner (or none) from now on: the one before is retired. */
function replaceOwner(next: Owner | null) {
  const before = owner;
  owner = next;
  if (before) retire(before);
}

/**
 * `p`'s outcome, or `RETIRED` as soon as `o` is retired, whichever comes first. The retirement
 * subscription ends when `p` settles; what `p` settles to after a retirement is dropped.
 */
function unlessRetired<T>(o: Owner, p: Promise<T>): Promise<T | typeof RETIRED> {
  if (o.retired) return Promise.resolve(RETIRED);
  return new Promise((resolve, reject) => {
    const end = () => resolve(RETIRED);
    o.onRetire.add(end);
    p.then(
      (v) => {
        o.onRetire.delete(end);
        resolve(v);
      },
      (e: unknown) => {
        o.onRetire.delete(end);
        reject(e instanceof Error ? e : new Error(String(e)));
      },
    );
  });
}

/** Resolves once no cookie change is out (false), or once `o` is retired (true), unsubscribing from the other. */
function settledUnlessRetired(o: Owner): Promise<boolean> {
  if (o.retired) return Promise.resolve(true);
  if (changing === 0) return Promise.resolve(false);
  return new Promise((resolve) => {
    const settled = () => {
      o.onRetire.delete(retired);
      resolve(false);
    };
    const retired = () => {
      settledWaiters.delete(settled);
      resolve(true);
    };
    settledWaiters.add(settled);
    o.onRetire.add(retired);
  });
}

/** A confirmation running, its owner, and whether another was asked for since its check went out. */
let confirming: Promise<Confirmed> | null = null;
let confirmingFor: Owner | null = null;
/** Identifies the run `confirming` is. */
let confirmingTicket: object | null = null;
let confirmAgain = false;
/** Read through a call: another `confirm` sets it while one awaits core. */
const askedAgain = () => confirmAgain;
/**
 * Checks in close succession wait for each other: the second waits this long after the first,
 * each next one twice as long up to the cap, until none was made for a while. A first check after
 * a quiet spell goes at once. So asks that come meanwhile coalesce, and a stream of 401s can't
 * become a stream of checks. Kept per owner.
 */
const RECHECK_MIN_MS = 250;
const RECHECK_MAX_MS = 8000;
const RECHECK_QUIET_MS = 2 * RECHECK_MAX_MS;

/**
 * Waits until `o`'s next check may go, or until `o` is retired: its timer is cleared then, and a
 * timer that fired unsubscribes, so nothing of a finished wait is left behind.
 */
function paced(o: Owner): Promise<void> {
  const since = Date.now() - o.lastCheck;
  if (since > RECHECK_QUIET_MS) o.recheckWait = 0;
  const wait = o.recheckWait - since;
  if (wait <= 0 || o.retired) return Promise.resolve();
  return new Promise((resolve) => {
    const retired = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      o.onRetire.delete(retired);
      resolve();
    }, wait);
    o.onRetire.add(retired);
  });
}

/** One of `o`'s checks was answered (or got none): its next one waits longer. */
function checked(o: Owner) {
  o.lastCheck = Date.now();
  o.recheckWait = o.recheckWait === 0 ? RECHECK_MIN_MS : Math.min(o.recheckWait * 2, RECHECK_MAX_MS);
}

/** Stands for core's answer when the owner was retired first. */
const RETIRED: unique symbol = Symbol("retired");

/**
 * What signed the page out after a 401: when that request was sent and the session it was about
 * (the view held then). A view of another session from a request sent after it shows the browser
 * holds a replacement (another tab's sign-in or password change), and the page is signed in again.
 * A deliberate state change (a sign-out, a sign-in) clears it.
 */
interface Lock {
  /** Last request already sent when the 401 arrived. */
  receivedThrough: number;
  /** When the 401's request was sent. */
  seq: number;
  /** What it signed the page out as. */
  state: SessionState;
  /** The session it concerned, and when the request that told of it was sent. */
  about: SessionView | null;
  aboutSeq: number;
}
let lock: Lock | null = null;
/**
 * The lock a replacement released (`unlockReplacement`), kept while late replies may still tell
 * which session its 401 concerned: if newer evidence from before that 401 shows the session the
 * page now shows, the release was premature and the lock is restored. So the outcome follows the
 * order requests were sent in, not the order their replies came. A deliberate change of state, a
 * cookie change made here, a newer lock and a reset end it.
 */
let released: Lock | null = null;

/**
 * Reads of the session still out (ordinary and the page's own checks), by when they were sent.
 * One sent between a lock's known view and its 401 may still tell which session that 401
 * concerned: until it settles, only fresh evidence releases the lock (`unlockReplacement`).
 */
const readsOut = new Set<number>();

/** Whether a read that could still tell which session `l`'s 401 concerned is out. */
function evidenceOut(l: Lock): boolean {
  for (const sent of readsOut) if (sent >= l.aboutSeq && sent <= l.seq) return true;
  return false;
}

/** Newer evidence from before `l`'s 401 tells which session that 401 concerned. Returns whether it did. */
function refine(l: Lock | null, sentAt: number, view: SessionView | null): boolean {
  if (!l || sentAt > l.seq || sentAt < l.aboutSeq) return false;
  l.about = view;
  l.aboutSeq = sentAt;
  return true;
}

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
  const receivedThrough = seq;
  const was = state;
  if (code === "session_expired") setState("expired");
  // A page that held a session and lost it keeps saying so: a later answer may say only
  // `unauthenticated` (a request sent without a cookie).
  else if (code === "unauthenticated" && state !== "expired") setState("signed_out");
  if (state === "ok") return;
  // The newest such 401 is what a later view must come after, and the session it concerned is
  // what that view must differ from. A sign-out made here (no lock) stays one.
  if (was === "ok" || (lock !== null && sentAt >= lock.seq)) {
    lock = { seq: sentAt, receivedThrough, state, about: current, aboutSeq: currentSeq };
    released = null;
  }
}

const sameSession = (a: Partial<SessionView>, b: Partial<SessionView>) => a.user === b.user && a.provider === b.provider && a.created_at === b.created_at;

/**
 * Signed out by a 401, the page is signed in again by a view of a session from a request sent
 * after that 401 (`currentSeq > lock.seq`), in one of two ways:
 *
 * - Fresh: the request was sent after the 401 arrived (`lock.receivedThrough`). The cookie the
 *   browser holds now names a live session, whichever it is (the same one, a replacement, or one
 *   the page didn't know): that settles it, whatever earlier replies still say.
 * - Sent before the 401 arrived: it may have been answered before that 401's session ended. It
 *   signs the page in only when it shows another session than the one the 401 concerned (the
 *   newest view from a request sent before the 401: `lock.about`, refined by late replies), and only
 *   once no earlier read that could still change `lock.about` is out, so the page stays signed out
 *   meanwhile rather than opening and closing again. The same session, or one the page doesn't
 *   know, keep it signed out: that 401 may be the session's end.
 *
 * No lock (a sign-out made here) keeps the page signed out.
 */
function unlockReplacement() {
  if (!lock || !current || currentSeq <= lock.seq) return;
  const fresh = currentSeq > lock.receivedThrough;
  if (!fresh && !(lock.about && !sameSession(lock.about, current) && !evidenceOut(lock))) return;
  released = fresh ? null : lock;
  lock = null;
  setState("ok");
}

/**
 * A released lock whose 401, as newer evidence from before it has just shown, concerned the session
 * the page shows (a view from a request sent after that 401): the same session, which that 401 may
 * have ended. The lock is restored, as if the replies had come in the order their requests went.
 * Only such evidence does: a later view alone never restores it.
 */
function relockIfSameSession(refined: boolean) {
  const r = released;
  if (refined && r && state === "ok" && currentSeq > r.seq && r.about && current && sameSession(r.about, current)) {
    released = null;
    lock = r;
    setState(r.state);
  }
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
  const waiters = [...settledWaiters];
  settledWaiters.clear();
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
    released = null;
    setState(next);
  },
  /** Taken as a request is sent (api/http.ts): its place in the order of this page's requests. */
  mark: (): SessionMark => ({ seq: ++seq, ends }),
  /**
   * Notes a read of the session sent with `mark` as out, until the returned function is called
   * (once it settled: answered, failed, cancelled, or no longer awaited). Its view is noted
   * (`noteSessionView`) before that; then the page decides whether a lock it held back is released.
   */
  trackRead(mark: SessionMark): () => void {
    const sent = mark.seq;
    const started = lifetime;
    readsOut.add(sent);
    return () => {
      if (started !== lifetime || !readsOut.delete(sent)) return;
      unlockReplacement();
    };
  },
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
        // Requests sent from now on carry the new cookie; what was known of 401s before is moot.
        newCookie(seq + 1);
        localFrom = seq + 1;
        released = null;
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
    return new Promise((resolve) => settledWaiters.add(resolve));
  },
  /**
   * Attaches how a shell asks core about its session without counting as activity (`confirm`), as
   * the current owner: confirmations started under the one before change nothing from now on. The
   * returned function detaches it: if it was current, the newest shell still attached resumes under
   * a new owner (`Registration`); one attached since stays current. null detaches every shell.
   */
  setConfirmer(fn: (() => Promise<Confirmation>) | null): () => void {
    if (!fn) {
      registrations.length = 0;
      resumeNewest();
      return () => undefined;
    }
    const mine: Registration = { ask: fn, views: new Set() };
    registrations.push(mine);
    resumeNewest();
    return () => {
      const at = registrations.indexOf(mine);
      if (at < 0) return;
      registrations.splice(at, 1);
      if (ownerFor === mine) resumeNewest();
    };
  },
  /** Hears each view of the cookie held now that a confirmation of the current shell's told of, for as long as that shell is attached. */
  onConfirmedView(fn: (view: SessionView) => void): () => void {
    const views = ownerFor?.views;
    views?.add(fn);
    return () => void views?.delete(fn);
  },
  /**
   * Asks core about the session once no cookie change is out, and acts on its answer: a view is
   * noted (`noteSessionView`) and told to the owner's listeners, a 401 signs the page out if
   * nothing changed the cookie meanwhile, no answer changes nothing. Asked again while one runs
   * (by the same owner) after its check went out, one more round runs after it; asks while it
   * waits to send are covered by that check. Checks in close succession wait for each other,
   * longer while asks keep coming (`paced`): none is lost, and many coalesce. Once its owner is
   * retired, a run ends at once, whatever it waits for (its pacing timer, a cookie change, core),
   * and each wait unsubscribes as it ends. A run stops being the one asks join synchronously with
   * its decision to end. A round's own answer never asks for another
   * unless a change made it unclear. It stops once the page isn't signed in (nothing left to
   * decide), on reset, or when its owner was replaced.
   */
  confirm(): Promise<Confirmed> {
    const mine = owner;
    if (!mine) return Promise.resolve("unknown");
    if (confirming && confirmingFor === mine) {
      confirmAgain = true;
      return confirming;
    }
    const started = lifetime;
    const stale = () => started !== lifetime || owner !== mine;
    const ticket = {};
    // The run gives up being the one asks join the moment it decides to end (not later, when its
    // promise settles): an ask after that decision starts a run of its own.
    const finish = (outcome: Confirmed): Confirmed => {
      if (confirmingTicket === ticket) {
        confirming = null;
        confirmingFor = null;
        confirmingTicket = null;
      }
      return outcome;
    };
    const run = async (): Promise<Confirmed> => {
      let outcome: Confirmed = "unknown";
      try {
        for (;;) {
          // Each wait ends at once if the owner is retired, and unsubscribes when it ends.
          await paced(mine);
          if (stale()) return finish("unknown");
          if (await settledUnlessRetired(mine)) return finish("unknown");
          if (stale()) return finish("unknown");
          if (state !== "ok") return finish(outcome);
          // This check covers every ask so far; one that comes after it is sent needs another round.
          confirmAgain = false;
          const mark = session.mark();
          const untrack = session.trackRead(mark);
          const asked = (async () => mine.ask())().catch((): Confirmation => null);
          const answer = await unlessRetired(mine, asked);
          // A retired owner's answer changes nothing, its pacing included; nor does its read wait.
          if (answer === RETIRED || stale()) {
            untrack();
            return finish("unknown");
          }
          try {
            checked(mine);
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
              // A listener that asks again (re-entering `confirm`) gets another round; one that
              // fails doesn't stop the others or the run.
              if (view)
                for (const fn of [...mine.views]) {
                  try {
                    fn(view);
                  } catch (e) {
                    console.error(e);
                  }
                }
              outcome = "ok";
            }
          } finally {
            // The check settled: its view is noted; then whether a held-back lock is released.
            untrack();
          }
          if (!askedAgain()) return finish(outcome);
        }
      } finally {
        finish(outcome);
      }
    };
    confirming = null;
    confirmingFor = mine;
    confirmingTicket = ticket;
    const promise = run();
    // `run` ran up to its first wait: still this run's turn unless it already finished.
    if (confirmingTicket === ticket) confirming = promise;
    return promise;
  },
  /** What checks wait for now: retirement subscriptions, cookie-change waiters, reads of the session out (tests). */
  pendingWaits(): { retire: number; settled: number; reads: number } {
    return { retire: owner?.onRetire.size ?? 0, settled: settledWaiters.size, reads: readsOut.size };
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
    localFrom = seq + 1;
    changing = 0;
    queue = Promise.resolve();
    registrations.length = 0;
    resumeNewest();
    lock = null;
    released = null;
    readsOut.clear();
    confirming = null;
    confirmingFor = null;
    confirmingTicket = null;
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
 * holds cannot replace the cached view. It may still identify the session that received a 401.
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
  // Sent with a cookie a change here replaced: about that cookie only.
  if (sentAt < localFrom) return false;
  const v = (view && typeof view === "object" ? view : {}) as Partial<SessionView>;
  const readable = typeof v.user === "string" && typeof v.provider === "string" && typeof v.created_at === "string";
  // A reply can identify the session a 401 concerned even after a later view has reached the
  // cache: the lock's, or the one a replacement released.
  const shown = readable ? (v as SessionView) : null;
  refine(lock, sentAt, shown);
  const refined = refine(released, sentAt, shown);
  if (sentAt < currentSeq) {
    unlockReplacement();
    relockIfSameSession(refined);
    return false;
  }
  const before = current;
  const same = before !== null && readable && sameSession(before, v);
  if (before !== null && !same) newCookie(sentAt);
  current = shown;
  currentSeq = sentAt;
  if (shown && released && sentAt > released.receivedThrough) released = null;
  unlockReplacement();
  relockIfSameSession(refined);
  return true;
}
