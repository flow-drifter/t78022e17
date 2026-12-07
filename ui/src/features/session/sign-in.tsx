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

interface ActiveSignOut {
  controller: AbortController;
  onInterrupt: () => void;
}

/** Tracks the active `DELETE /session` request so a new sign-in can abort it before `POST /session` runs. */
let activeSignOut: ActiveSignOut | null = null;

function abortPendingSignOut() {
  const pending = activeSignOut;
  if (!pending) return;
  activeSignOut = null;
  pending.onInterrupt();
  pending.controller.abort();
}

function SignOutWarningBanner({
  warning,
  onDismiss,
}: Readonly<{
  warning: string;
  onDismiss?: () => void;
}>) {
  return (
    <div
      role="alert"
      data-slot="sign-out-error"
      className="space-y-2 rounded-md border border-critical/50 bg-critical-surface p-3 text-small"
    >
      <p>{warning}</p>
      {onDismiss && (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="ghost" onClick={onDismiss}>
            Dismiss
          </Button>
        </div>
      )}
    </div>
  );
}

/**
 * Asks for the password over the page when core says the session is missing or over
 * (DESIGN §3 "Signed out"). The page behind stays mounted, so a draft survives an expired
 * session, but hidden and inert (AppShell); after signing in, everything is read again. It
 * cannot be dismissed: nothing behind it can be read or saved until core accepts the session.
 */
export function SignInDialog({
  signOutWarning,
  onDismissSignOutWarning,
}: Readonly<{
  signOutWarning?: string | null;
  onDismissSignOutWarning?: () => void;
}> = {}) {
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
    // Cancel any in-flight DELETE /session before sending POST /session so a delayed
    // Set-Cookie: Max-Age=0 response cannot clear the replacement session cookie.
    abortPendingSignOut();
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
          {signOutWarning && (
            <SignOutWarningBanner
              warning={signOutWarning}
              onDismiss={onDismissSignOutWarning}
            />
          )}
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

const COOKIE_RECOVERY_GUIDANCE =
  "Clear excessive site cookies in your browser before signing in again; clearing browser cookies alone does not revoke sessions on core, so also sign in and change the admin password (or restart core) to end every remaining session.";

/** What a refused or failed sign-out says: core did not confirm revocation, so the session may still be active. */
export function signOutError(e: unknown): string {
  const prefix = "Sign-out was not confirmed; this browser may still be signed in:";
  if (e instanceof ApiError) {
    if (e.status === 503 && e.retryAfter) {
      return `${prefix} ${e.message} (try again in ${e.retryAfter} s)`;
    }
    if (e.status === 400) {
      return `${prefix} ${e.message}. ${COOKIE_RECOVERY_GUIDANCE}`;
    }
    return `${prefix} ${e.message}`;
  }
  return `${prefix} ${errorMessage(e)}`;
}

type SignOutFailureKind = "transient" | "unacknowledged" | "unresolved";

interface SignOutFailure {
  message: string;
  /**
   * - `"transient"`: HTTP refusal (e.g. 503) while still signed in; cleared by a `204` retry or
   *   session end.
   * - `"unacknowledged"`: transport error while still signed in (no HTTP status received); cleared
   *   by a same-session `204` retry, or escalated to `"unresolved"` if the session ends first.
   * - `"unresolved"`: 400 partial revocation, transport loss after session end, or interrupted
   *   sign-out; persists independently of session usability until explicit dismissal.
   */
  kind: SignOutFailureKind;
}

function unacknowledgedSignOutError(err: unknown): string {
  return `Sign-out response was lost before core confirmed revocation (${errorMessage(err)}); earlier sessions may still be active. ${COOKIE_RECOVERY_GUIDANCE}`;
}

function recordInterruptedSignOut(cur: SignOutFailure | null): SignOutFailure {
  if (cur?.kind === "unresolved") return cur;
  return {
    message: `Previous sign-out was interrupted before core confirmed revocation; earlier sessions may still be active. ${COOKIE_RECOVERY_GUIDANCE}`,
    kind: "unresolved",
  };
}

function nextFailureOnSessionChange(
  cur: SignOutFailure | null,
  nextState: SessionState,
): SignOutFailure | null {
  if (!cur) return null;
  if (cur.kind === "unresolved") return cur;
  if (cur.kind === "unacknowledged" && nextState !== "ok") {
    return {
      message: `${cur.message} The session ended before core confirmed sign-out; earlier sessions may still be active. ${COOKIE_RECOVERY_GUIDANCE}`,
      kind: "unresolved",
    };
  }
  return null;
}

function clearSignOutSuccessFailure(cur: SignOutFailure | null): SignOutFailure | null {
  return cur?.kind === "unresolved" ? cur : null;
}

function isTransportSignOutError(err: unknown): boolean {
  return !(err instanceof ApiError) || err.status === 0;
}

function classifySignOutFailure(
  err: unknown,
  attemptLifecycle: number,
  currentLifecycle: number,
  currentState: SessionState,
): SignOutFailure | null {
  const sameActiveSession = currentLifecycle === attemptLifecycle && currentState === "ok";
  if (err instanceof ApiError && err.status === 400) {
    return { message: signOutError(err), kind: "unresolved" };
  }
  if (isTransportSignOutError(err)) {
    return sameActiveSession
      ? { message: signOutError(err), kind: "unacknowledged" }
      : { message: unacknowledgedSignOutError(err), kind: "unresolved" };
  }
  return sameActiveSession ? { message: signOutError(err), kind: "transient" } : null;
}

function mergeSignOutFailure(cur: SignOutFailure | null, next: SignOutFailure, err: unknown): SignOutFailure {
  if (cur?.kind === "unresolved" && next.kind !== "unresolved") {
    return { message: `${cur.message} Latest retry failed: ${errorMessage(err)}`, kind: "unresolved" };
  }
  return next;
}

function releaseActiveSignOut(controller: AbortController | null) {
  if (controller && activeSignOut?.controller === controller) {
    activeSignOut = null;
  }
}

function isSignOutInFlight(controller: AbortController | null): boolean {
  return controller !== null && !controller.signal.aborted;
}

function shouldApplySignOutSuccess(
  controller: AbortController,
  attemptLifecycle: number,
  currentLifecycle: number,
): boolean {
  if (controller.signal.aborted) return false;
  return currentLifecycle === attemptLifecycle || session.get() !== "ok";
}

async function runSignOutAttempt(params: {
  controller: AbortController;
  attemptLifecycle: number;
  lifecycle: React.RefObject<number>;
  queryClient: ReturnType<typeof useQueryClient>;
  setFailure: React.Dispatch<React.SetStateAction<SignOutFailure | null>>;
}) {
  const { controller, attemptLifecycle, lifecycle, queryClient, setFailure } = params;
  try {
    await request("DELETE", "/session", { signal: controller.signal });
    if (!shouldApplySignOutSuccess(controller, attemptLifecycle, lifecycle.current)) return;
    setFailure(clearSignOutSuccessFailure);
    // What was read belongs to the session that ended.
    queryClient.clear();
    session.set("signed_out");
  } catch (err) {
    if (controller.signal.aborted) return;
    const next = classifySignOutFailure(err, attemptLifecycle, lifecycle.current, session.get());
    if (next) setFailure((cur) => mergeSignOutFailure(cur, next, err));
  }
}

function signOutMessages(state: SessionState, failure: SignOutFailure | null) {
  if (!failure) return { error: null, incompleteWarning: null };
  if (state === "ok") return { error: failure.message, incompleteWarning: null };
  return {
    error: null,
    incompleteWarning: failure.kind === "unresolved" ? failure.message : null,
  };
}

/**
 * Signs out with `DELETE /session`. Clears cached data and transitions to `signed_out` ONLY after
 * core confirms revocation; on refusal (400 partial revocation on cookie overflow, 503 policy
 * update) or network error, exposes the failure so the user can retry. Tracks unresolved sign-out
 * warnings (400 partial revocation, transport loss when the session ends, or a pending sign-out
 * interrupted by a new sign-in) independently of whether the current browser session is usable
 * until explicit dismissal.
 */
export function useSignOut() {
  const state = useSessionState();
  const queryClient = useQueryClient();
  const [busy, setBusy] = React.useState(false);
  const [failure, setFailure] = React.useState<SignOutFailure | null>(null);
  const pendingController = React.useRef<AbortController | null>(null);
  const lifecycle = React.useRef(0);

  React.useEffect(
    () =>
      session.subscribe(() => {
        lifecycle.current += 1;
        const nextState = session.get();
        setFailure((cur) => nextFailureOnSessionChange(cur, nextState));
        if (nextState === "ok" && pendingController.current?.signal.aborted) {
          pendingController.current = null;
          setBusy(false);
        }
      }),
    [],
  );

  React.useEffect(
    () => () => releaseActiveSignOut(pendingController.current),
    [],
  );

  const signOut = React.useCallback(async () => {
    if (isSignOutInFlight(pendingController.current)) return;
    const controller = new AbortController();
    pendingController.current = controller;
    activeSignOut = {
      controller,
      onInterrupt: () => setFailure(recordInterruptedSignOut),
    };
    const attemptLifecycle = lifecycle.current;
    setBusy(true);
    try {
      await runSignOutAttempt({ controller, attemptLifecycle, lifecycle, queryClient, setFailure });
    } finally {
      releaseActiveSignOut(controller);
      if (pendingController.current === controller) {
        pendingController.current = null;
        setBusy(false);
      }
    }
  }, [queryClient]);

  const dismiss = React.useCallback(() => setFailure(null), []);
  const { error, incompleteWarning } = signOutMessages(state, failure);
  return { busy, error, incompleteWarning, signOut, dismiss };
}

/**
 * This browser's session in the top bar, shown while core says it holds one (GET /session): the
 * way to the password (Settings, Password; only a session checked against Picket's own password
 * has one to change) and the sign-out.
 */
export function SignOutButton({
  busy,
  onSignOut,
}: Readonly<{
  busy?: boolean;
  onSignOut?: () => void | Promise<void>;
}> = {}) {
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
