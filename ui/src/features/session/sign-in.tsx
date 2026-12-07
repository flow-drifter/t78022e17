import * as React from "react";
import { Dialog as DialogPrimitive } from "radix-ui";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { KeyRoundIcon, LogOutIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ApiError, errorMessage } from "@/api/errors";
import { request } from "@/api/http";
import { useSession } from "@/api/queries";
import { session, type SessionState, type SessionView } from "@/api/session";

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
  React.useEffect(() => {
    if (state !== "ok") queryClient.removeQueries({ type: "inactive" });
  }, [state, queryClient]);
  if (state === "ok") return null;
  const expired = state === "expired";
  const submit = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // One account: admin (the hidden field below names it for password managers).
      await request<SessionView>("POST", "/session", { body: { user: "admin", password } });
      setPassword("");
      session.set("ok");
      void queryClient.invalidateQueries();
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

/** What a refused or failed sign-out says: core did not confirm revocation, so the session may still be active. */
export function signOutError(e: unknown): string {
  const prefix = "Sign-out was not confirmed; this browser may still be signed in:";
  if (e instanceof ApiError) {
    if (e.status === 503 && e.retryAfter) {
      return `${prefix} ${e.message} (try again in ${e.retryAfter} s)`;
    }
    if (e.status === 400) {
      return `${prefix} ${e.message}. Clear this site's cookies or try again.`;
    }
    return `${prefix} ${e.message}`;
  }
  return `${prefix} ${errorMessage(e)}`;
}

/**
 * Signs out with `DELETE /session`. Clears cached data and transitions to `signed_out` ONLY after
 * core confirms revocation; on refusal (400 cookie overflow, 503 policy update) or network error,
 * retains the signed-in state and exposes the failure so the user can retry.
 */
export function useSignOut() {
  const state = useSessionState();
  const queryClient = useQueryClient();
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const inFlight = React.useRef(false);
  const lifecycle = React.useRef(0);

  React.useEffect(
    () =>
      session.subscribe(() => {
        lifecycle.current += 1;
        setError(null);
      }),
    [],
  );

  const signOut = React.useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    const attemptLifecycle = lifecycle.current;
    setBusy(true);
    try {
      await request("DELETE", "/session");
      if (lifecycle.current !== attemptLifecycle && session.get() === "ok") return;
      setError(null);
      // What was read belongs to the session that ended.
      queryClient.clear();
      session.set("signed_out");
    } catch (err) {
      // Discard failures if the session lifecycle changed while DELETE /session was pending.
      if (lifecycle.current === attemptLifecycle && session.get() === "ok") {
        setError(signOutError(err));
      }
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }, [queryClient]);

  const dismiss = React.useCallback(() => setError(null), []);
  return { busy, error: state === "ok" ? error : null, signOut, dismiss };
}

/**
 * This browser's session in the top bar, shown while core says it holds one (GET /session): the
 * way to the password (Settings, Password; only a session checked against Picket's own password
 * has one to change) and the sign-out.
 */
export function SignOutButton({
  busy,
  onSignOut,
}: {
  busy?: boolean;
  onSignOut?: () => void | Promise<void>;
} = {}) {
  const state = useSessionState();
  const current = useSession();
  const fallback = useSignOut();
  const handleSignOut = onSignOut ?? fallback.signOut;
  const isBusy = busy ?? fallback.busy;
  if (state !== "ok" || !current.data) return null;
  return (
    <>
      {current.data.provider === "local" && (
        <Button asChild variant="ghost" size="icon-sm">
          <Link to="/settings" search={{ tab: "password" }} aria-label="Change password" title="Change password">
            <KeyRoundIcon />
          </Link>
        </Button>
      )}
      <Button
        variant="ghost"
        size="icon-sm"
        aria-label="Sign out"
        title="Sign out"
        disabled={isBusy}
        onClick={() => void handleSignOut()}
      >
        <LogOutIcon />
      </Button>
    </>
  );
}
