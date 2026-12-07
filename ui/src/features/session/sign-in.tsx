import * as React from "react";
import { Dialog as DialogPrimitive } from "radix-ui";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { KeyRoundIcon, LogOutIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Popover, PopoverAnchor, PopoverContent } from "@/components/ui/popover";
import { Input } from "@/components/ui/input";
import { ApiError, errorMessage } from "@/api/errors";
import { request } from "@/api/http";
import { qk, useSession } from "@/api/queries";
import { isSessionView, noteSessionView, OutcomeUnknown, session, signOutWarning, withDeadline, type SessionMark, type SessionState } from "@/api/session";

// Signing in and out with core's cookie session (API-NEEDS A-21, docs/decisions/0009):
// POST /session {user, password}, DELETE /session, and GET /session once at startup, which tells
// whether this browser holds a session (sign-out is offered) or asks for the password at once.

export function useSessionState(): SessionState {
  return React.useSyncExternalStore((l) => session.subscribe(l), () => session.get(), () => session.get());
}

/** What a refused sign-in says: a wrong password, or core's limit on attempts with when to retry. */
export function signInError(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 401) return "That password was not accepted.";
    if ((e.status === 429 || e.status === 503) && e.retryAfter) return `${e.message} (try again in ${e.retryAfter} s)`;
  }
  return errorMessage(e);
}

/**
 * Asks for the password over the page when core says the session is missing or over
 * (DESIGN §3 "Signed out"). The page behind stays mounted, so a draft survives an expired
 * session, but hidden and inert (AppShell); after signing in, everything is read again. It
 * cannot be dismissed: nothing behind it can be read or saved until core accepts the session.
 */
export function SignInDialog() {
  const state = useSessionState();
  const queryClient = useQueryClient();
  const [password, setPassword] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  // Signed in again, however (here, or by a check after a sign-in whose answer didn't come): the
  // typed password and the last error go, so the next time the dialog opens it starts empty. An
  // attempt that fails while the dialog stays open keeps them.
  const [shownFor, setShownFor] = React.useState(state);
  if (state !== shownFor) {
    setShownFor(state);
    if (state === "ok") {
      setPassword("");
      setError(null);
    }
  }
  // Signed out: what no open page shows leaves the cache. What the page shows stays (hidden by
  // the shell): dropping it would unmount forms behind their loading states, drafts and all.
  // Signed in again (here, or because a later read showed another tab's replacement session):
  // everything is read again.
  const wasOut = React.useRef(false);
  React.useEffect(() => {
    if (state !== "ok") {
      wasOut.current = true;
      queryClient.removeQueries({ type: "inactive" });
    } else if (wasOut.current) {
      wasOut.current = false;
      // Recovery can cancel the ordinary read that just identified the replacement session.
      const view = session.view();
      if (view) queryClient.setQueryData(qk.session, view);
      void queryClient.invalidateQueries();
    }
  }, [state, queryClient]);
  if (state === "ok") return null;
  const expired = state === "expired";
  const submit = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // One account: admin (the hidden field below names it for password managers).
      // A new cookie: 401s for the one this browser held before are about a replaced cookie, and
      // the page is signed in before any later cookie change is sent (api/session.ts).
      await session.changeCookie(
        async () => {
          // The whole answer within the deadline (`signInDeadline`): a sign-in that stalls has an
          // unknown outcome, and the changes and checks queued after it go on.
          // A lost or unreadable answer is the same: core may have signed the browser in. A refusal
          // (a wrong password: 401 invalid_credentials) is core's answer, and stays one.
          const abort = new AbortController();
          let view: unknown;
          try {
            view = await withDeadline(
              request("POST", "/session", { body: { user: "admin", password }, signal: abort.signal }),
              signInDeadline.timeoutMs,
              () => new OutcomeUnknown(SIGN_IN_UNKNOWN),
              () => abort.abort(),
            );
          } catch (e) {
            if (e instanceof ApiError && e.status === 0) throw new OutcomeUnknown(SIGN_IN_UNKNOWN);
            throw e;
          }
          if (!isSessionView(view)) throw new OutcomeUnknown(SIGN_IN_UNKNOWN);
          return view;
        },
        (view) => {
          // The successful response supersedes any startup read sent with the old cookie.
          void queryClient.cancelQueries({ queryKey: qk.session, exact: true });
          queryClient.setQueryData(qk.session, view);
          noteSessionView(view);
          setPassword("");
          session.set("ok");
        },
      );
    } catch (err) {
      setError(signInError(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <DialogPrimitive.Root open>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-background/80 backdrop-blur-sm" />
        <DialogPrimitive.Content
          data-slot="sign-in"
          onEscapeKeyDown={(e) => e.preventDefault()}
          onInteractOutside={(e) => e.preventDefault()}
          className="fixed top-1/2 left-1/2 z-50 w-[min(24rem,calc(100vw-2rem))] -translate-x-1/2 -translate-y-1/2 space-y-3 rounded-lg border bg-card p-5 shadow-lg"
        >
          <DialogPrimitive.Title className="text-title font-semibold">{expired ? "Your session ended" : "Sign in to Picket"}</DialogPrimitive.Title>
          <DialogPrimitive.Description className="text-body text-muted-foreground">
            {expired
              ? "It was signed out, it expired, the admin password changed or core restarted. Sign in again to continue. This page stays as it is, with anything you have not saved. Filtering is not affected."
              : "Enter the admin password of this Picket."}
          </DialogPrimitive.Description>
          <IncompleteSignOutWarning className="space-y-2 rounded-md border border-critical/50 bg-critical-surface p-3 text-small" />
          <form onSubmit={(e) => void submit(e)} className="space-y-3" aria-label="Sign in">
            <input type="text" name="username" autoComplete="username" value="admin" readOnly hidden />
            <div className="space-y-1.5">
              <label htmlFor="sign-in-password" className="text-body font-medium">
                Admin password
              </label>
              <Input
                id="sign-in-password"
                type="password"
                autoComplete="current-password"
                autoFocus
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "sign-in-error" : undefined}
              />
              {error && (
                <p id="sign-in-error" role="alert" className="text-small text-critical-foreground">
                  {error}
                </p>
              )}
            </div>
            <Button type="submit" className="w-full" disabled={busy || password === ""}>
              {busy ? "Signing in…" : "Sign in"}
            </Button>
            <p className="text-small text-muted-foreground">Lost the password? Set a new one with picket-core passwd on core's host while core is stopped.</p>
          </form>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

/**
 * Where a sign-out stands: none asked, waiting for core, core's answer said it failed, never
 * arrived or wasn't its 204 (unconfirmed), or core refused a retry because this browser holds
 * another session now (superseded). A pending or unconfirmed one belongs to the cookie its DELETE
 * was sent with (`mark`, api/session.ts `isCurrent`): once a later request is known to carry another
 * (a sign-in or password change here, another tab's replacement that core showed) or the page
 * stopped being signed in, it is over. `sessionId` is the session the page knew its DELETE was for
 * (`SessionView.id`), when it knew one: only then can Try again name it to core. `named`: the
 * DELETE named it (a retry), so a retry of it names that one, whatever the page sees since.
 */
type SignOut =
  | { state: "idle" }
  | { state: "pending"; mark: SessionMark }
  | { state: "unconfirmed"; mark: SessionMark; sessionId: string | null; named: boolean; reason: string }
  | { state: "superseded"; mark: SessionMark };

/** Core's answer to a retried sign-out: the browser holds another session than the one it names, which core left alone. */
export class SignOutSuperseded extends Error {
  constructor() {
    super("This browser holds another sign-in now (from another tab). Nothing was signed out.");
    this.name = "SignOutSuperseded";
  }
}

/**
 * The one answer that confirms a sign-out is core's `204` (DELETE /session); any other is not a
 * confirmation. Its failure, a 401 included, is the sign-out's own outcome (`notesSession`): it
 * says nothing about the page's session, which other answers keep telling. A retry names the
 * session it is for (`sessionId`): core ends only that one, and answers `409 session_mismatch`
 * without ending anything when the browser's cookie names another (`SignOutSuperseded`).
 */
export async function signOutConfirmed(sessionId?: string): Promise<void> {
  let r: Response;
  const abort = new AbortController();
  try {
    // The whole answer within the deadline (`signOutDeadline`): a sign-out that stalls is
    // unconfirmed, and the sign-ins and changes queued after it go on. A late answer is ignored.
    r = await withDeadline(
      request<Response>("DELETE", "/session", { raw: true, notesSession: false, query: { session: sessionId }, signal: abort.signal }).then(async (res) => {
        // Read the body too: a 204 has none, anything else is drained here, so a stalled body counts.
        if (res.status !== 204) await res.text().catch(() => undefined);
        return res;
      }),
      signOutDeadline.timeoutMs,
      () => new Error("Core did not answer the sign-out in time."),
      () => abort.abort(),
    );
  } catch (e) {
    if (e instanceof ApiError && e.status === 409 && e.code === "session_mismatch") throw new SignOutSuperseded();
    // More session cookies than core reads: it ended the sessions of those it read, not any
    // beyond. Whatever this browser's session does since, that stays to be said (`signOutWarning`).
    if (e instanceof ApiError && e.status === 400) signOutWarning.set(`Sign-out was incomplete: ${e.message}. ${COOKIE_RECOVERY}`);
    throw e;
  }
  if (r.status === 204) return;
  // Something other than core's own answer (a proxy's page, say): what happened is unknown.
  throw new Error(`The answer to the sign-out was not core's confirmation (HTTP ${r.status}).`);
}

/** What to do after an incomplete sign-out (`signOutWarning`). */
const COOKIE_RECOVERY =
  "Clear this site's cookies in your browser before signing in again. That alone doesn't end sessions on core: to end any that remain, sign in and change the admin password, or restart core.";

/**
 * An incomplete sign-out's warning (`signOutWarning`), with Dismiss: in the sign-in dialog while
 * signed out, in the shell while signed in.
 */
export function IncompleteSignOutWarning({ className }: Readonly<{ className?: string }>) {
  const warning = React.useSyncExternalStore((fn) => signOutWarning.subscribe(fn), () => signOutWarning.get());
  if (warning === null) return null;
  return (
    <div role="alert" data-slot="sign-out-incomplete" className={className}>
      <p>{warning}</p>
      <Button size="sm" variant="ghost" onClick={() => signOutWarning.set(null)}>
        Dismiss
      </Button>
    </div>
  );
}

/** What a sign-in whose answer didn't come in time, was lost, or couldn't be read says. */
const SIGN_IN_UNKNOWN =
  "Core's answer to the sign-in didn't come in time or couldn't be read, so this browser may or may not be signed in. If it isn't, sign in again.";

/** How long a sign-in waits for core's whole answer before its outcome counts as unknown (policy). */
export const signInDeadline = { timeoutMs: 30_000 };

/** How long a sign-out waits for core's whole answer before it counts as unconfirmed (policy). */
export const signOutDeadline = { timeoutMs: 15_000 };

/** Re-renders whenever what `session.isCurrent` answers may change. */
function useSessionChanges(): number {
  return React.useSyncExternalStore((l) => session.subscribe(l), () => session.generation(), () => session.generation());
}

/** What Try again sends again: the failed DELETE's cookie (`mark`), and the session it named, if it named one. */
interface Retry {
  mark: SessionMark;
  named: string | null;
}

/** What a sign-out's failure becomes: core said the browser holds another session, or the sign-out is unconfirmed. */
function failedSignOut(e: unknown, mark: SessionMark, sessionId: string | null, named: boolean): SignOut {
  if (e instanceof SignOutSuperseded) return { state: "superseded", mark };
  // Core's 503 says when to try again.
  const after = e instanceof ApiError && e.status === 503 && e.retryAfter !== null ? ` Try again in ${e.retryAfter} s.` : "";
  return { state: "unconfirmed", mark, sessionId, named, reason: `${errorMessage(e)}${after}` };
}

/**
 * This browser's session in the top bar, shown while core says it holds one (GET /session): the
 * way to the password (Settings, Password; only a session checked against Picket's own password
 * has one to change) and the sign-out. The page counts as signed out only once core confirmed it
 * (DELETE /session answered 204): core ended the session and cleared the cookie. When the
 * DELETE fails, its answer is lost or it is anything but that 204, this browser may still hold
 * the session, so the page stays as it is and says so, with Try again when the page knew which
 * session the DELETE was for. A retry names that session, so core never ends another tab's that
 * replaced the cookie meanwhile (it says so instead, and the page checks its session). A sign-out
 * waits for a sign-in or password change sent before it (api/session.ts `changeCookie`); only the
 * latest attempt's outcome is shown, and only while the cookie its DELETE carried is still this
 * browser's and the page is signed in.
 */
export function SignOutButton() {
  const state = useSessionState();
  useSessionChanges();
  const current = useSession();
  const queryClient = useQueryClient();
  const [stored, setSignOut] = React.useState<SignOut>({ state: "idle" });
  const attempts = React.useRef(0);
  const button = React.useRef<HTMLButtonElement>(null);
  // Closed by Close or Escape: focus goes back to Sign out (an outside click keeps what it focused).
  const refocus = React.useRef(false);
  if (state !== "ok" || !current.data) return null;
  // About a cookie the browser no longer holds, or a session that ended: over. Saying that another
  // session replaced it lasts while the page stays signed in: that replacement is what it is about.
  const lasts = (o: Exclude<SignOut, { state: "idle" }>) => (o.state === "superseded" ? session.stillSignedIn(o.mark) : session.isCurrent(o.mark));
  const signOut: SignOut = stored.state !== "idle" && lasts(stored) ? stored : { state: "idle" };
  /**
   * Sends a sign-out. A fresh one (the button) goes with whatever cookie the browser holds when
   * its turn comes, after any change queued before it, naming no session. A retry (Try again)
   * names the session its warning's DELETE was for: once its cookie is no longer this browser's as
   * far as the page knows, a click that still reaches the button (its exit animation) does nothing,
   * and a retry queued behind a change that replaced it is skipped when its turn comes. When another
   * tab replaced the cookie unseen, core refuses it and ends nothing.
   */
  const send = (retryOf?: Retry) => {
    // A retry needs the cookie its DELETE carried to be the one the page knows now (`isCurrent`).
    // After an unnamed DELETE, that cookie's session is the page's view of it now; after a named
    // one, the session it named, and only while the view is of that one: the target never moves.
    const named = (): string | null => {
      if (retryOf === undefined || !session.isCurrent(retryOf.mark)) return null;
      const seen = session.view()?.id ?? null;
      if (retryOf.named === null) return seen;
      return seen === retryOf.named ? retryOf.named : null;
    };
    if (retryOf !== undefined && named() === null) return;
    const attempt = ++attempts.current;
    const latest = () => attempt === attempts.current;
    // What the DELETE goes with: marked again as it is sent, after any change queued before it,
    // with the session the page knows then.
    let sentWith = retryOf?.mark ?? session.mark();
    let sentFor: string | null = null;
    setSignOut({ state: "pending", mark: sentWith });
    session
      .changeCookie(
        () => {
          const id = retryOf === undefined ? undefined : (named() ?? undefined);
          sentWith = session.mark();
          // A retry's is the one it names; a fresh sign-out's, the one the page knows as it goes.
          sentFor = id ?? session.view()?.id ?? null;
          if (latest()) setSignOut({ state: "pending", mark: sentWith });
          return signOutConfirmed(id);
        },
        () => {
          // What was read belongs to the session that ended.
          queryClient.clear();
          session.set("signed_out");
        },
        retryOf === undefined ? undefined : () => named() !== null,
      )
      .then(
        () => {
          // Confirmed, or skipped (what it was for is gone): nothing more to say, Sign out enabled.
          if (latest()) setSignOut({ state: "idle" });
        },
        (e: unknown) => {
          // Another session holds the cookie now: which one, the page asks core.
          if (e instanceof SignOutSuperseded) void session.confirm();
          if (latest()) setSignOut(failedSignOut(e, sentWith, sentFor, retryOf !== undefined));
        },
      );
  };
  const pending = signOut.state === "pending";
  // Offered while the page knows the session the failed DELETE's cookie names (for a named one, while its view is of that one).
  const retryable: Retry | null =
    stored.state === "unconfirmed" && stored.sessionId !== null && (!stored.named || session.view()?.id === stored.sessionId)
      ? { mark: stored.mark, named: stored.named ? stored.sessionId : null }
      : null;
  return (
    <>
      {current.data.provider === "local" && (
        <Button asChild variant="ghost" size="icon-sm">
          <Link to="/settings" search={{ tab: "password" }} aria-label="Change password" title="Change password">
            <KeyRoundIcon />
          </Link>
        </Button>
      )}
      <Popover open={signOut.state === "unconfirmed" || signOut.state === "superseded"} onOpenChange={(open) => !open && setSignOut({ state: "idle" })}>
        <PopoverAnchor asChild>
          <Button ref={button} variant="ghost" size="icon-sm" aria-label={pending ? "Signing out…" : "Sign out"} title="Sign out" disabled={pending} aria-busy={pending || undefined} onClick={() => send()}>
            <LogOutIcon />
          </Button>
        </PopoverAnchor>
        <PopoverContent
          align="end"
          data-slot="sign-out-unconfirmed"
          className="space-y-2"
          // Anchored, not triggered: Radix has nowhere to return focus. Closed by Close or Escape, it
          // goes back to Sign out, unless a retry's outcome opened the popover again meanwhile (focus
          // stays in it); an outside click keeps the focus it gave.
          onEscapeKeyDown={() => (refocus.current = true)}
          onCloseAutoFocus={(e) => {
            e.preventDefault();
            const back = refocus.current;
            refocus.current = false;
            if (back && !document.querySelector("[data-slot=sign-out-unconfirmed][data-state=open]")) button.current?.focus();
          }}
        >
          {/* What the attempt said, kept as it was while the popover closes; Try again acts only while it is current. */}
          <SignOutNote signOut={stored} />
          <div className="flex justify-end gap-2">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                refocus.current = true;
                setSignOut({ state: "idle" });
              }}
            >
              Close
            </Button>
            {/* Bound to the session the warning's DELETE was for: a click after it went stale (its exit animation) does nothing. */}
            {retryable && (
              <Button size="sm" onClick={() => send(retryable)}>
                Try again
              </Button>
            )}
          </div>
        </PopoverContent>
      </Popover>
    </>
  );
}

/** What the sign-out popover says. */
function SignOutNote({ signOut }: Readonly<{ signOut: SignOut }>) {
  if (signOut.state === "superseded")
    return (
      <div role="alert" className="space-y-1">
        <p className="text-body font-medium">Not signed out</p>
        <p className="text-small text-muted-foreground">
          This browser holds another sign-in now, from another tab, and core left it as it is. Sign out again to end that one.
        </p>
      </div>
    );
  const known = signOut.state === "unconfirmed" && signOut.sessionId !== null;
  return (
    <div role="alert" className="space-y-1">
      <p className="text-body font-medium">Sign-out not confirmed</p>
      <p className="text-small text-muted-foreground">
        {signOut.state === "unconfirmed" ? `${signOut.reason} ` : ""}
        {known
          ? "Core did not confirm that this browser's session ended, so it may still be signed in. Try again, or close this browser before leaving it."
          : "Core did not confirm that this browser's session ended, so it may still be signed in. Sign out again, or close this browser before leaving it."}
      </p>
    </div>
  );
}
