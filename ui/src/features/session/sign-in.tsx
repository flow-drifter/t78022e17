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
import { isSessionView, noteSessionView, session, SKIPPED, type SessionMark, type SessionState } from "@/api/session";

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
          const view = await request("POST", "/session", { body: { user: "admin", password } });
          if (!isSessionView(view)) throw new Error("Core returned an unreadable session. Try signing in again.");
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
 * Where a sign-out stands: none asked, waiting for core, or core's answer said it failed, never
 * arrived or wasn't its 204. A pending or unconfirmed one belongs to the cookie its DELETE was sent
 * with (`mark`, api/session.ts `isCurrent`): once a later request is known to carry another (a
 * sign-in or password change here, another tab's replacement that core showed) or the page stopped
 * being signed in, it is over. A replacement core showed for an earlier request doesn't end it:
 * its DELETE carried the new cookie already.
 */
type SignOut = { state: "idle" } | { state: "pending"; mark: SessionMark } | { state: "unconfirmed"; mark: SessionMark; reason: string };

/**
 * The one answer that confirms a sign-out is core's `204` (DELETE /session); any other is not a
 * confirmation. Its failure, a 401 included, is the sign-out's own outcome (`notesSession`): it
 * says nothing about the page's session, which other answers keep telling.
 */
export async function signOutConfirmed(): Promise<void> {
  const r = await request<Response>("DELETE", "/session", { raw: true, notesSession: false });
  if (r.status === 204) return;
  // Something other than core's own answer (a proxy's page, say): what happened is unknown.
  void r.body?.cancel().catch(() => undefined);
  throw new Error(`The answer to the sign-out was not core's confirmation (HTTP ${r.status}).`);
}

/** Re-renders whenever what `session.isCurrent` answers may change. */
function useSessionChanges(): number {
  return React.useSyncExternalStore((l) => session.subscribe(l), () => session.generation(), () => session.generation());
}

/**
 * This browser's session in the top bar, shown while core says it holds one (GET /session): the
 * way to the password (Settings, Password; only a session checked against Picket's own password
 * has one to change) and the sign-out. The page counts as signed out only once core confirmed it
 * (DELETE /session answered 204): core ended the session and cleared the cookie. When the
 * DELETE fails, its answer is lost or it is anything but that 204, this browser may still hold
 * the session, so the page stays as it is and says so, with Try again. A sign-out waits for a
 * sign-in or password change sent before it (api/session.ts `changeCookie`); only the latest
 * attempt's outcome is shown, and only while the cookie its DELETE carried is still this
 * browser's and the page is signed in: after the session was replaced or ended, nothing of it is
 * shown or retried.
 */
export function SignOutButton() {
  const state = useSessionState();
  useSessionChanges();
  const current = useSession();
  const queryClient = useQueryClient();
  const [stored, setSignOut] = React.useState<SignOut>({ state: "idle" });
  const attempts = React.useRef(0);
  if (state !== "ok" || !current.data) return null;
  // About a cookie the browser no longer holds, or a session that ended: over.
  const signOut: SignOut = stored.state !== "idle" && session.isCurrent(stored.mark) ? stored : { state: "idle" };
  /**
   * Sends a sign-out. A fresh one (the button) goes with whatever cookie the browser holds when
   * its turn comes, after any change queued before it. A retry (Try again) is about the cookie
   * its warning's DELETE carried (`retryOf`): once that is no longer this browser's (a change here
   * or in another tab that a later request showed, the session ended), a click that still reaches
   * the button (its exit animation) does nothing, and a retry queued behind a change that replaced
   * it is skipped when its turn comes: nothing is sent and nothing it showed changes.
   */
  const send = (retryOf?: SessionMark) => {
    if (retryOf !== undefined && !session.isCurrent(retryOf)) return;
    const attempt = ++attempts.current;
    const latest = () => attempt === attempts.current;
    // What the DELETE goes with: marked again as it is sent, after any change queued before it.
    let sentWith = retryOf ?? session.mark();
    setSignOut({ state: "pending", mark: sentWith });
    session
      .changeCookie(
        () => {
          sentWith = session.mark();
          if (latest()) setSignOut({ state: "pending", mark: sentWith });
          return signOutConfirmed();
        },
        () => {
          // What was read belongs to the session that ended.
          queryClient.clear();
          session.set("signed_out");
        },
        retryOf === undefined ? undefined : () => session.isCurrent(retryOf),
      )
      .then(
        (out) => {
          if (out !== SKIPPED && latest()) setSignOut({ state: "idle" });
        },
        (e: unknown) => {
          if (latest()) setSignOut({ state: "unconfirmed", mark: sentWith, reason: errorMessage(e) });
        },
      );
  };
  const pending = signOut.state === "pending";
  return (
    <>
      {current.data.provider === "local" && (
        <Button asChild variant="ghost" size="icon-sm">
          <Link to="/settings" search={{ tab: "password" }} aria-label="Change password" title="Change password">
            <KeyRoundIcon />
          </Link>
        </Button>
      )}
      <Popover open={signOut.state === "unconfirmed"} onOpenChange={(open) => !open && setSignOut({ state: "idle" })}>
        <PopoverAnchor asChild>
          <Button variant="ghost" size="icon-sm" aria-label={pending ? "Signing out…" : "Sign out"} title="Sign out" disabled={pending} aria-busy={pending || undefined} onClick={() => send()}>
            <LogOutIcon />
          </Button>
        </PopoverAnchor>
        <PopoverContent align="end" data-slot="sign-out-unconfirmed" className="space-y-2">
          <div role="alert" className="space-y-1">
            <p className="text-body font-medium">Sign-out not confirmed</p>
            <p className="text-small text-muted-foreground">
              {signOut.state === "unconfirmed" ? `${signOut.reason} ` : ""}
              Core did not confirm that this browser's session ended, so it may still be signed in. Try again, or close this browser before leaving it.
            </p>
          </div>
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => setSignOut({ state: "idle" })}>
              Close
            </Button>
            {/* Bound to the cookie the warning's DELETE carried: a click after it went stale (its exit animation) does nothing. */}
            <Button size="sm" onClick={() => stored.state === "unconfirmed" && send(stored.mark)}>
              Try again
            </Button>
          </div>
        </PopoverContent>
      </Popover>
    </>
  );
}
