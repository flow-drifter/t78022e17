// Whether this browser is signed in, as core's answers say (docs/decisions/0009). Core keeps the
// session and sends its token only in an HttpOnly cookie, so the page never sees it. A request
// without a valid session gets 401 with the code `unauthenticated` (never signed in here) or
// `session_expired` (signed out elsewhere, expired, the password changed, core restarted), and the
// event socket closes with 4401; the shell then asks for the password over the page, which stays as
// it is, drafts included.
//
// A 401 speaks for the cookie its request carried, which may not be the browser's cookie now: a
// sign-in, a password change or a sign-out made here changes it (`session.changeCookie`), and so
// does another tab's. So each request takes a number as it is sent (`SessionMark`). A 401 from a
// request sent with the cookie held now, after the latest view of the session, signs the page out.
// Any other is unclear: the page asks core once more (`session.confirm`), without counting as
// activity, and that answer decides. Changes made here run one at a time, each applied before the
// next one is sent, and a check waits for them.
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
/** Moves on whenever what views derive from the session changes. */
let version = 0;
/** The last `SessionMark.seq` given. */
let seq = 0;
/** Times the page stopped being signed in. */
let ends = 0;
/** The first request known to carry the cookie held now. */
let cookieFrom = 0;
/**
 * The first request after the latest cookie change made here: views read before it are of a cookie
 * this tab replaced. (Another tab's replacement, which only a view shows, moves `cookieFrom` but
 * not this: an earlier request may have carried it already.)
 */
let localFrom = 0;
/** The session view core last told of, for the cookie held now, and the request that told it. */
let current: SessionView | null = null;
let currentSeq = -1;
/**
 * The last request sent when a 401 last signed the page out, or null (signed in, or signed out
 * here). Only a view read after it shows the browser holds a live session again: one read before
 * may be of the session that ended.
 */
let lockedThrough: number | null = null;

/** The cookie changes queued or in flight, and the end of their queue. */
interface Changes {
  out: number;
  last: Promise<unknown>;
}
let changes: Changes = { out: 0, last: Promise.resolve() };

/** A check running, and how many times it was asked for. */
interface Check {
  asks: number;
  outcome: Promise<Confirmed>;
}
let check: Check | null = null;
/** How the mounted shell asks core about the session (`setConfirmer`), and who hears the views it gives. */
let ask: (() => Promise<Confirmation>) | null = null;
const viewListeners = new Set<(view: SessionView) => void>();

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
  if (state === "ok") setState(code === "session_expired" ? "expired" : "signed_out");
  // A page that held a session and lost it keeps saying so, whatever a later 401 says.
  else if (lockedThrough === null) return;
  else if (code === "session_expired") setState("expired");
  lockedThrough = seq;
}

export function isSessionView(value: unknown): value is SessionView {
  if (!value || typeof value !== "object") return false;
  const view = value as Partial<SessionView>;
  return typeof view.user === "string" && typeof view.provider === "string" &&
    typeof view.created_at === "string" && typeof view.expires_at === "string" &&
    typeof view.idle_timeout_s === "number" && Number.isInteger(view.idle_timeout_s) && view.idle_timeout_s >= 0 &&
    typeof view.id === "string" && view.id !== "";
}

/** The cookie held now is another, carried from request `from` on: what was known of the one before is over. */
function newCookie(from: number) {
  cookieFrom = Math.max(cookieFrom, from);
  current = null;
  notify();
}

/** A cookie change made here, or one that may have been made: requests sent from now on carry it. */
function cookieReplacedHere() {
  localFrom = seq + 1;
  newCookie(localFrom);
}

/** Whether a request was sent with the cookie held now, after the latest view, with no change out. */
function decisive(mark: SessionMark): boolean {
  return mark.seq >= cookieFrom && mark.seq >= currentSeq && changes.out === 0;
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
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      // First, or the request's own failure on abort would be the outcome.
      reject(onLate());
      abort?.();
    }, ms);
  });
  return Promise.race([p, late]).finally(() => clearTimeout(timer));
}

/** Returned by `changeCookie` for a change whose `when` no longer held when its turn came: nothing was sent. */
export const SKIPPED: unique symbol = Symbol("skipped");

/** Acts on the answer to a check sent with `mark`: how it came out, or null when a cookie change or a later view overtook it. */
function judge(mark: SessionMark, answer: Confirmation): Confirmed | null {
  if (answer === null) return "unknown";
  if ("ended" in answer) {
    if (!decisive(mark)) return null;
    apply(answer.ended);
    return "ended";
  }
  if (!noteSessionView(answer.view, mark)) return "unknown";
  if (current) for (const fn of [...viewListeners]) fn(current);
  return "ok";
}

/** Sends `mine`'s checks, one at a time, until none is asked for after the last one went out or another shell took over. */
async function runChecks(mine: Check, from: () => Promise<Confirmation>): Promise<Confirmed> {
  for (;;) {
    while (changes.out > 0) await changes.last;
    if (check !== mine) return "unknown";
    let outcome: Confirmed | null = "unknown";
    const covered = mine.asks;
    // Signed out here: nothing to decide.
    if (state === "ok" || lockedThrough !== null) {
      const mark = session.mark();
      const answer = await from();
      if (check !== mine) return "unknown";
      outcome = judge(mark, answer);
    }
    if (outcome !== null && mine.asks === covered) {
      check = null;
      return outcome;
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
    return () => {
      listeners.delete(fn);
    };
  },
  /** A deliberate change of state (a sign-out confirmed, a sign-in): nothing a later read shows undoes it. */
  set(next: SessionState) {
    lockedThrough = null;
    setState(next);
  },
  /** Taken as a request is sent (api/http.ts): its place in the order of this page's requests. */
  mark: (): SessionMark => ({ seq: ++seq, ends }),
  /**
   * Whether the cookie a request (a sign-out's) was sent with is still this browser's, as far as
   * the page knows, and the page didn't stop being signed in.
   */
  isCurrent: (mark: SessionMark): boolean => mark.seq >= cookieFrom && mark.ends === ends,
  /** Whether the page hasn't stopped being signed in since `mark` was taken (whatever cookie it holds). */
  stillSignedIn: (mark: SessionMark): boolean => mark.ends === ends,
  /** Moves on whenever `isCurrent` may answer otherwise or the state changes, for `useSyncExternalStore`. */
  generation: (): number => version,
  /** Whether `confirm()` will ask Core about the session rather than treating an explicit sign-out as settled. */
  canConfirm: (): boolean => state === "ok" || lockedThrough !== null,
  /** The session view core last told of for the cookie held now, if any. */
  view: (): SessionView | null => current,
  /**
   * Runs a request that changes this browser's session cookie when it succeeds: a sign-in or a
   * password change (a new cookie), a sign-out (none). They run one at a time, in the order asked:
   * `changed` (what the success means for the page) runs before the next one is sent, so a late
   * answer never overrides a later change. `send` throwing (refused, no answer) changes nothing,
   * except `OutcomeUnknown`: the cookie may be another now, so core is asked. With `when`, the
   * change is sent only if that still holds when its turn comes; otherwise it resolves `SKIPPED`.
   */
  changeCookie<T>(send: () => Promise<T>, changed?: (out: T) => void, when?: () => boolean): Promise<T | typeof SKIPPED> {
    const mine = changes;
    mine.out++;
    const run = mine.last.then(async () => {
      try {
        if (changes !== mine || (when && !when())) return SKIPPED;
        const out = await send();
        if (changes !== mine) return SKIPPED;
        cookieReplacedHere();
        changed?.(out);
        return out;
      } catch (e) {
        if (e instanceof OutcomeUnknown && changes === mine) {
          cookieReplacedHere();
          void session.confirm();
        }
        throw e;
      } finally {
        mine.out--;
      }
    });
    mine.last = run.catch(() => undefined);
    return run;
  },
  /**
   * How the mounted shell asks core about the session without counting as activity (api/events.ts;
   * it never rejects). A check the shell before started changes nothing from now on. Returns its
   * removal.
   */
  setConfirmer(fn: () => Promise<Confirmation>): () => void {
    ask = fn;
    check = null;
    return () => {
      if (ask !== fn) return;
      ask = null;
      check = null;
    };
  },
  /** Hears each view of the cookie held now that a check was answered with. */
  onConfirmedView(fn: (view: SessionView) => void): () => void {
    viewListeners.add(fn);
    return () => {
      viewListeners.delete(fn);
    };
  },
  /**
   * Asks core about the session once no cookie change is out, and acts on its answer: a view is
   * noted, a 401 signs the page out, no answer changes nothing. One check runs at a time: asks
   * before its request goes out are covered by it, and asks after that by one more.
   */
  confirm(): Promise<Confirmed> {
    if (!ask) return Promise.resolve("unknown");
    if (check) {
      check.asks++;
      return check.outcome;
    }
    const mine: Check = { asks: 1, outcome: Promise.resolve("unknown") };
    check = mine;
    mine.outcome = runChecks(mine, ask);
    return mine.outcome;
  },
  /** Awaits an already-started confirmation check without scheduling a second request, or starts one. */
  confirmPending(): Promise<Confirmed> {
    return check ? check.outcome : session.confirm();
  },
  /** Tests: signed in, nothing known; a change or check still out changes nothing. */
  reset() {
    current = null;
    currentSeq = -1;
    cookieFrom = seq + 1;
    localFrom = seq + 1;
    lockedThrough = null;
    changes = { out: 0, last: Promise.resolve() };
    check = null;
    incompleteSignOut = null;
    setState("ok");
  },
};

/**
 * Called for every 401 core answers, with the mark its request was sent with: a session code signs
 * the page out when the answer is decisive, and otherwise, while signed in, has core asked. Without a mark
 * (no order known) it is taken as it is.
 */
export function noteUnauthenticated(code: string, mark?: SessionMark) {
  if (code !== "session_expired" && code !== "unauthenticated") return;
  if (mark === undefined || decisive(mark)) apply(code);
  else if (state === "ok") void session.confirm();
}

/**
 * Called with each session view core answers for this browser (`GET session`, a check, a sign-in),
 * with the mark its request was sent with. Returns whether it is the view the page holds now: one
 * of a cookie replaced here since, or read before the view held, is older news.
 *
 * A view of another session than the one held shows that another tab replaced the cookie: the
 * cookie held now then counts as carried from that view's request on. While a 401 holds the page
 * signed out, a view read after it signs the page in again; one read before can't tell, so core is
 * asked.
 */
export function noteSessionView(view: unknown, mark?: SessionMark): boolean {
  const sentAt = mark?.seq ?? ++seq;
  if (sentAt < localFrom || !isSessionView(view)) return false;
  if (sentAt >= currentSeq) {
    if (current !== null && current.id !== view.id) newCookie(sentAt);
    current = view;
    currentSeq = sentAt;
  }
  if (lockedThrough !== null) {
    if (sentAt > lockedThrough) {
      lockedThrough = null;
      setState("ok");
    } else void session.confirm();
  }
  return sentAt === currentSeq;
}
