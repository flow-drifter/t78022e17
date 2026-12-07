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
  // A lock check still wanted goes with the new owner.
  if (top && lockCheckWanted && lockedThrough !== null) void session.confirm();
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
 * The last request already sent when the most recent decisive 401 arrived. A 401 names
 * no session, so no reply to a request sent before it arrived can show that the session it ended
 * is no longer the browser's: only a successful read of the session sent after it arrived signs the
 * page in again (`viewWhileLocked`), or a sign-in here (`session.set`). A sign-out made here leaves
 * no lock: nothing a read shows undoes it.
 */
let lockedThrough: number | null = null;
/**
 * One check of the session, sent after the lock's 401 arrived, is wanted to decide whether the page
 * stays signed out. Set by a readable view from a request sent before that 401 arrived (another tab
 * may have replaced the cookie); kept while the lock stands by a lock check that couldn't decide (a
 * cookie change made here was out when it was answered, or its owner was retired before it was:
 * the next owner sends it); cleared when a check goes out, and when the lock goes. A decisive 401,
 * or a check that got no readable answer, asks for none.
 */
let lockCheckWanted = false;

/**
 * Set by a cookie change made here, until a view of the session is recorded: what the browser's
 * cookie is was unknown in between (another tab may have replaced it), so the first view recorded
 * is where the cookie the page knows is carried from (`cookieFrom`). A sign-out sent in between
 * can't be tied to a session, and its Try again is retired rather than sent with another cookie.
 */
let identityUnknown = false;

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

/** A decisive 401 signs the page out. */
function apply(code: string) {
  const receivedThrough = seq;
  const was = state;
  if (code === "session_expired") setState("expired");
  // A page that held a session and lost it keeps saying so: a later answer may say only
  // `unauthenticated` (a request sent without a cookie).
  else if (code === "unauthenticated" && state !== "expired") setState("signed_out");
  if (state === "ok") return;
  // The newest such 401 is what a read must come after. A sign-out made here (no lock) stays one.
  if (was === "ok" || lockedThrough !== null) lockedThrough = receivedThrough;
}

export function isSessionView(value: unknown): value is SessionView {
  if (!value || typeof value !== "object") return false;
  const view = value as Partial<SessionView>;
  return typeof view.user === "string" && typeof view.provider === "string" &&
    typeof view.created_at === "string" && typeof view.expires_at === "string" &&
    typeof view.idle_timeout_s === "number" && Number.isInteger(view.idle_timeout_s) && view.idle_timeout_s >= 0 &&
    typeof view.id === "string" && view.id !== "";
}

/**
 * Whether two views are of the same session: core's id says so, and so do the account, provider and
 * start (any difference is another session, even two begun in the same microsecond).
 */
const sameSession = (a: Partial<SessionView>, b: Partial<SessionView>) =>
  a.id === b.id && a.user === b.user && a.provider === b.provider && a.created_at === b.created_at;

/**
 * A readable view of the session, from request `sentAt`, while a 401 holds the page signed out:
 * sent after that 401 arrived, it shows the cookie names a live session now, and the page is signed
 * in again; sent before, it can't tell (the session may have ended after core answered it), so one
 * check is arranged (`lockCheckWanted`, `session.confirm`), paced like any other.
 */
function viewWhileLocked(sentAt: number) {
  if (lockedThrough === null || state === "ok") return;
  if (sentAt > lockedThrough) {
    lockedThrough = null;
    lockCheckWanted = false;
    setState("ok");
    return;
  }
  lockCheckWanted = true;
  void session.confirm();
}

/**
 * Sends a cookie change. No answer in time to one that may have been made (`OutcomeUnknown`): the
 * cookie may be another now, so what was known of the one before is set aside and core is asked;
 * the change still fails, and the queue goes on.
 */
async function sendChange<T>(send: () => Promise<T>, started: number): Promise<T> {
  try {
    return await send();
  } catch (e) {
    if (e instanceof OutcomeUnknown && started === lifetime) {
      cookieReplacedHere();
      // Held out by a 401 (a sign-in answered too late, say): the check is the lock's, sent after
      // the deadline, so a session the change did make signs the page in.
      if (stillLocked()) lockCheckWanted = true;
      void session.confirm();
    }
    throw e;
  }
}

/** A cookie change made here (or one that may have been made): requests sent from now on carry it, and which session it names is unknown until a view says. */
function cookieReplacedHere() {
  newCookie(seq + 1);
  localFrom = seq + 1;
  identityUnknown = true;
}

/**
 * A cookie change whose answer didn't come in time (`withDeadline`): core may or may not have made
 * it. The page claims neither; it sets aside what it knew of the cookie before and asks core.
 */
export class OutcomeUnknown extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OutcomeUnknown";
  }
}

/**
 * `p`'s outcome, or `onLate()` thrown if it doesn't settle within `ms` (the whole answer: a body that
 * stalls after the headers counts). A late outcome is ignored; `abort` (if given) is called on the
 * deadline so the request stops.
 */
export function withDeadline<T>(p: Promise<T>, ms: number, onLate: () => Error, abort?: () => void): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      abort?.();
      reject(onLate());
    }, ms);
    p.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e: unknown) => {
        clearTimeout(timer);
        reject(e instanceof Error ? e : new Error(String(e)));
      },
    );
  });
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

/**
 * Waits for an owner's next check to be due: its paced turn, then no cookie change out (each wait
 * ends at once if the owner is retired, and unsubscribes as it ends). It decides nothing: the run
 * looks at the owner, the cookie changes and the lock on the same continuation as it sends or ends,
 * so nothing that happens meanwhile (a demand for the lock's check, a retirement) is missed.
 */
async function waitForTurn(mine: Owner): Promise<void> {
  await paced(mine);
  await settledUnlessRetired(mine);
}

/** Sends one check for `mine`: it covers every ask so far, and one that comes after it is sent needs another round. */
async function sendCheck(mine: Owner): Promise<{ mark: SessionMark; answer: Confirmation | typeof RETIRED; forLock: boolean }> {
  const forLock = lockCheckWanted;
  confirmAgain = false;
  lockCheckWanted = false;
  const mark = session.mark();
  const asked = (async () => mine.ask())().catch((): Confirmation => null);
  return { mark, answer: await unlessRetired(mine, asked), forLock };
}

/** Whether the page is still held signed out by a 401 (not by a sign-out made here, nor freed since). */
const stillLocked = () => lockedThrough !== null && state !== "ok";

/**
 * What a run does once its turn came: end (its owner retired or the session reset), wait again (a
 * cookie change was queued meanwhile), stop (signed out, and the lock wants no check), or send.
 */
function stepNow(stale: () => boolean): "stale" | "wait" | "idle" | "send" {
  if (stale()) return "stale";
  if (changing > 0) return "wait";
  return state !== "ok" && !lockCheckWanted ? "idle" : "send";
}

/** A check whose owner was retired (or session reset) before its answer: hands the lock's check over if that was it. */
function retiredAnswer(forLock: boolean, started: number): Confirmed {
  if (forLock && started === lifetime) handOverLockCheck();
  return "unknown";
}

/**
 * The lock's check went out under an owner retired before it was answered: while the lock stands,
 * the check is still wanted, and the owner now current sends it (a run of its own: the retired
 * run's ticket can't take it).
 */
function handOverLockCheck() {
  if (!stillLocked()) return;
  lockCheckWanted = true;
  void session.confirm();
}

/** Acts on the answer to a check of a current owner, sent with `mark`, and says how it came out. */
function judge(mine: Owner, mark: SessionMark, answer: Confirmation): Confirmed {
  checked(mine);
  if (answer === null) return "unknown";
  if ("ended" in answer) {
    if (decisive(mark)) {
      apply(answer.ended);
      return "ended";
    }
    // A change made meanwhile: what it ended is unclear; ask again after it. While a 401 holds the
    // page out, that is the lock's check, still wanted once the change settled.
    confirmAgain = askedAgain() || mark.seq >= cookieFrom;
    if (stillLocked()) lockCheckWanted = true;
    return "unknown";
  }
  if (!noteSessionView(answer.view, mark)) return "unknown";
  tellViewed(mine);
  return "ok";
}

/**
 * Tells `mine`'s listeners the view the page holds now. The listeners attached when it begins are
 * each told once, even if one of them detaches another or attaches a new one meanwhile (a new one
 * hears the next view). A listener that asks again (re-entering `confirm`) gets another round; one
 * that fails doesn't stop the others or the run.
 */
function tellViewed(mine: Owner) {
  const view = current;
  if (!view) return;
  const attached = [...mine.views];
  for (const fn of attached) {
    try {
      fn(view);
    } catch (e) {
      console.error(e);
    }
  }
}

/**
 * The warning a sign-out core answered `400` leaves (DELETE /session carried more session cookies
 * than core reads, so it ended the sessions of those it read and could not confirm the rest):
 * kept, whatever the page's session does since, until dismissed.
 */
let incompleteSignOut: string | null = null;
const incompleteListeners = new Set<() => void>();

/** The incomplete sign-out's warning (`incompleteSignOut`): set by the sign-out, cleared by Dismiss. */
export const signOutWarning = {
  get: (): string | null => incompleteSignOut,
  set(warning: string | null) {
    incompleteSignOut = warning;
    for (const fn of incompleteListeners) fn();
  },
  subscribe(fn: () => void): () => void {
    incompleteListeners.add(fn);
    return () => {
      incompleteListeners.delete(fn);
    };
  },
};

export const session = {
  get: (): SessionState => state,
  subscribe(fn: () => void): () => void {
    listeners.add(fn);
    return () => void listeners.delete(fn);
  },
  /** A deliberate change of state (a sign-out confirmed, a sign-in): nothing a later read shows undoes it. */
  set(next: SessionState) {
    lockedThrough = null;
    lockCheckWanted = false;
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
  /** Whether the page hasn't stopped being signed in since `mark` was taken (whatever cookie it holds). */
  stillSignedIn: (mark: SessionMark): boolean => mark.ends === ends,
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
        const out = await sendChange(send, started);
        if (started !== lifetime) return SKIPPED;
        // Requests sent from now on carry the new cookie; what was known of 401s before is moot.
        cookieReplacedHere();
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
    return () => {
      views?.delete(fn);
    };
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
          await waitForTurn(mine);
          // Decided here, on the continuation that sends or ends: nothing in between is missed.
          const step = stepNow(stale);
          if (step === "wait") continue;
          if (step !== "send") return finish(step === "stale" ? "unknown" : outcome);
          const { mark, answer, forLock } = await sendCheck(mine);
          // A retired owner's answer changes nothing, its pacing included.
          if (answer === RETIRED || stale()) return finish(retiredAnswer(forLock, started));
          outcome = judge(mine, mark, answer);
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
  /** What checks wait for now: retirement subscriptions and cookie-change waiters (tests). */
  pendingWaits(): { retire: number; settled: number } {
    return { retire: owner?.onRetire.size ?? 0, settled: settledWaiters.size };
  },
  /**
   * Resolves once no cookie change and no check of the session is out (tests). Either may start
   * the other while it is waited for (a settled change lets a check go; a check may queue a round
   * after a change), so once both have settled it looks again; each step waits on work actually out.
   */
  async idle(): Promise<void> {
    if (changing === 0 && !confirming) return;
    await Promise.all([session.settled(), confirming?.catch(() => undefined)]);
    return session.idle();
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
    lockedThrough = null;
    lockCheckWanted = false;
    identityUnknown = false;
    confirming = null;
    confirmingFor = null;
    confirmingTicket = null;
    confirmAgain = false;
    settle();
    incompleteSignOut = null;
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
 * holds, can't replace the view held. While a 401 holds the page signed out, a view from a request
 * sent after it arrived signs the page in again; an older one arranges a check (`viewWhileLocked`).
 *
 * The browser's cookie is shared by its tabs, so another tab's sign-in or password change replaces
 * this one's session without a change here: core then tells of a session with another account,
 * provider or `created_at` than the one before, and the cookie held now counts as carried from that
 * view's request on (what the page showed about the session before, such as a sign-out's warning
 * sent earlier, is over; one sent after it is about the new session and stands). The same three
 * mean the same session as far as the page can tell: core gives `created_at` to the microsecond,
 * so two sessions that share them began in the same microsecond. The first view after a change
 * made here, or at startup, is what the cookie holds. An unreadable view leaves the current
 * identity and the request ordering intact.
 */
export function noteSessionView(view: unknown, mark?: SessionMark): boolean {
  const sentAt = mark?.seq ?? ++seq;
  // Sent with a cookie a change here replaced: about that cookie only.
  if (sentAt < localFrom) return false;
  if (!isSessionView(view)) return false;
  if (sentAt >= currentSeq) {
    if (current !== null && !sameSession(current, view)) newCookie(sentAt);
    else if (identityUnknown) {
      // The first view since a cookie change here: the cookie the page knows is carried from this
      // request on; nothing sent before it can be tied to it (a sign-out's Try again, say).
      identityUnknown = false;
      if (sentAt > cookieFrom) {
        cookieFrom = sentAt;
        notify();
      }
    }
    current = view;
    currentSeq = sentAt;
  }
  // Signed out by a 401: a fresh view signs the page in (as the view held now), an older one asks.
  viewWhileLocked(sentAt);
  return sentAt === currentSeq;
}
