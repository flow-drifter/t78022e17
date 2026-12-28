import { useEffect, useEffectEvent, useRef, useState, type RefObject } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { ArrowLeft } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { request } from "@/api/http";
import { qk } from "@/api/queries/keys";
import {
  OutcomeUnknown,
  SKIPPED,
  isSessionView,
  noteSessionView,
  session,
  withDeadline,
  type Confirmed,
  type SessionView,
} from "@/api/session";
import type { AccountView } from "@/api/types";
import {
  PASSWORD_CONTROL_HINT,
  hasControlCharacter,
  validateNewPassword,
} from "@/lib/password";
import { offlineCommand } from "@/lib/recovery";
import { isComposingKey } from "../../console/keyboard";
import { Note } from "../../console/primitives";
import { SignedOutFrame } from "../../console/shell";
import { Field } from "./field";
import { CommandBlock, InstallationSelector } from "./offline-command";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

const SIGN_IN_TIMEOUT_MS = 15_000;
const PASSWORD_CHANGE_TIMEOUT_MS = 15_000;
const SESSION_PROBE_TIMEOUT_MS = 10_000;
const SIGN_IN_UNKNOWN = "Sign-in did not get a clear answer. Checking whether you are signed in.";
const PASSWORD_UNKNOWN = "The password may or may not have changed. Checking your session status.";

function isRemotePlainHttp(): boolean {
  if (typeof window === "undefined" || window.location.protocol !== "http:") return false;
  const host = window.location.hostname;
  return host !== "localhost" && host !== "127.0.0.1" && host !== "::1" && host !== "[::1]";
}

function isLostAnswer(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 0 || err.status === 504);
}

function RemotePlainHttpWarning() {
  if (!isRemotePlainHttp()) return null;
  return (
    <Note severity="warning" title="Unencrypted connection">
      <p>This console is served over plain HTTP. Use HTTPS before entering credentials on a shared network.</p>
    </Note>
  );
}

export function OfflineRecoveryGuidance() {
  return (
    <details className="password-help">
      <summary>Forgot the password?</summary>
      <p>Stop Picket Core, run the command for your installation on its host, then start Core again.</p>
      <CommandBlock caption="Systemd" label="Copy password reset command" value={offlineCommand(false, "passwd")} />
      <CommandBlock caption="Docker" label="Copy Docker command template" value={offlineCommand(true, "passwd")} />
    </details>
  );
}

export async function submitPasswordChange(current: string, nextPassword: string): Promise<boolean> {
  const result = await session.changeCookie(async () => {
    const abort = new AbortController();
    const call = (async () => {
      try {
        const res = await request<Response>("POST", "/account/password", {
          body: { current, new: nextPassword },
          raw: true,
          signal: abort.signal,
        });
        if (res.status !== 204) {
          await res.text().catch(() => undefined);
          throw new OutcomeUnknown("Password change returned an unexpected response. Checking your session status.");
        }
      } catch (err) {
        if (isLostAnswer(err)) {
          throw new OutcomeUnknown(PASSWORD_UNKNOWN);
        }
        throw err;
      }
    })();
    await withDeadline(
      call,
      PASSWORD_CHANGE_TIMEOUT_MS,
      () => new OutcomeUnknown("Password change did not answer in time. Checking your session status."),
      () => abort.abort(),
    );
  });
  return result !== SKIPPED;
}

export async function refreshAfterPasswordChange(qc: QueryClient): Promise<void> {
  await Promise.all([
    qc.cancelQueries({ queryKey: qk.session, exact: true }),
    qc.cancelQueries({ queryKey: qk.account, exact: true }),
  ]);
  await Promise.all([
    qc.refetchQueries({ queryKey: qk.session, exact: true }),
    qc.refetchQueries({ queryKey: qk.account, exact: true }),
  ]);
}

export interface PasswordErrorOutcome {
  readonly title: string;
  readonly message: string;
}

export async function reconcilePasswordOutcome(qc: QueryClient, err: unknown): Promise<PasswordErrorOutcome> {
  if (err instanceof OutcomeUnknown) {
    const confirmed = await session.confirmPending();
    if (confirmed === "ok") {
      void qc.refetchQueries({ queryKey: qk.account, exact: true });
      return {
        title: "Password change unconfirmed",
        message: `${err.message} Your session is still active; check account details before retrying.`,
      };
    }
    if (confirmed === "unknown") {
      return {
        title: "Password change unconfirmed",
        message: `${err.message} Core could not be reached to confirm; refresh or check your session before retrying.`,
      };
    }
    return { title: "Password change unconfirmed", message: err.message };
  }
  if (err instanceof ApiError && err.status === 409 && err.code === "conflict") {
    const confirmed = await session.confirm();
    if (confirmed === "ok") {
      void qc.refetchQueries({ queryKey: qk.account, exact: true });
    }
    return {
      title: "Password not changed",
      message: "The password was changed somewhere else at the same moment. Yours was not applied.",
    };
  }
  return { title: "Password not changed", message: mapWriteError(err).message };
}

export function IncompleteSignOutBanner() {
  const { incompleteSignOut, dismissIncompleteSignOut } = useLiveSession();
  if (!incompleteSignOut) return null;
  return (
    <div role="alert">
      <Note
        severity="warning"
        title="Incomplete sign-out"
        action={
          <button type="button" className="text-link" onClick={dismissIncompleteSignOut}>
            Dismiss
          </button>
        }
      >
        <p>{incompleteSignOut}</p>
      </Note>
    </div>
  );
}

function signOutRetryLabel(pending: boolean, sessionId: string | null): string {
  if (pending) return "Signing out…";
  return sessionId ? "Try again" : "Check session";
}

export function SignOutFailureBanner() {
  const { signOutFailure, signOutPending, retrySignOut, dismissSignOutFailure } = useLiveSession();
  if (!signOutFailure) return null;
  return (
    <div role="alert">
      <Note severity="warning" title="Sign-out not confirmed">
        <p>{signOutFailure.message}</p>
        <div className="live-banner-actions">
          <button
            type="button"
            className="action primary"
            disabled={signOutPending}
            onClick={() => void retrySignOut()}
          >
            {signOutRetryLabel(signOutPending, signOutFailure.sessionId)}
          </button>
          <button
            type="button"
            className="action secondary"
            disabled={signOutPending}
            onClick={dismissSignOutFailure}
          >
            Dismiss
          </button>
        </div>
      </Note>
    </div>
  );
}

async function sendSignInRequest(password: string): Promise<SessionView> {
  const abort = new AbortController();
  const run = (async () => {
    let res: Response;
    try {
      res = await request<Response>("POST", "/session", {
        body: { user: "admin", password },
        notesSession: false,
        raw: true,
        signal: abort.signal,
      });
    } catch (err) {
      if (isLostAnswer(err)) {
        throw new OutcomeUnknown(SIGN_IN_UNKNOWN);
      }
      throw err;
    }
    if (res.status !== 200) {
      await res.text().catch(() => undefined);
      throw new OutcomeUnknown("Sign-in returned an unexpected response. Checking whether you are signed in.");
    }
    const parsed: unknown = await res.json().catch(() => null);
    if (!isSessionView(parsed)) {
      throw new OutcomeUnknown("Sign-in returned an unexpected response. Checking whether you are signed in.");
    }
    return parsed;
  })();
  return withDeadline(
    run,
    SIGN_IN_TIMEOUT_MS,
    () => new OutcomeUnknown("Sign-in did not answer in time. Checking whether you are signed in."),
    () => abort.abort(),
  );
}

function adoptConfirmedSignIn(qc: QueryClient, view: SessionView) {
  session.set("ok");
  qc.setQueryData(qk.session, view);
}

async function probeSessionAfterUnknownSignIn(qc: QueryClient): Promise<Confirmed> {
  if (session.canConfirm()) {
    return session.confirmPending();
  }
  const abort = new AbortController();
  const mark = session.mark();
  try {
    const res = await withDeadline(
      request<Response>("GET", "/session", {
        query: { activity: false },
        notesSession: false,
        raw: true,
        signal: abort.signal,
      }),
      SESSION_PROBE_TIMEOUT_MS,
      () => new OutcomeUnknown("Session check timed out."),
      () => abort.abort(),
    );
    if (res.status !== 200) return "unknown";
    const view: unknown = await res.json().catch(() => null);
    if (!isSessionView(view) || !noteSessionView(view, mark)) return "unknown";
    adoptConfirmedSignIn(qc, view);
    return "ok";
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) return "ended";
    return "unknown";
  }
}

function HiddenUsernameField() {
  return (
    <input
      type="text"
      name="username"
      autoComplete="username"
      value="admin"
      readOnly
      className="sr"
      tabIndex={-1}
      aria-hidden="true"
    />
  );
}

function signInErrorMessage(err: unknown): string {
  if (err instanceof ApiError && err.status === 401) return "The password is wrong.";
  return mapWriteError(err).message;
}

function PasswordRecovery({ onBack }: Readonly<{ onBack: () => void }>) {
  const [container, setContainer] = useState(false);
  const intro = useRef<HTMLParagraphElement>(null);
  const goBack = useEffectEvent(onBack);
  useEffect(() => {
    const paragraph = intro.current;
    if (!paragraph) return;
    paragraph.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented && !isComposingKey(event)) goBack();
    };
    paragraph.ownerDocument.addEventListener("keydown", onKey);
    return () => paragraph.ownerDocument.removeEventListener("keydown", onKey);
  }, []);

  return (
    <SignedOutFrame title="Reset password">
      <div className="password-recovery">
        <p ref={intro} tabIndex={-1}>You’ll need terminal access to the Picket Core host.</p>
        <InstallationSelector container={container} onSelectContainer={setContainer} />
        <ol>
          <li>Stop Picket Core on the machine where it runs.</li>
          <li>
            Run this command there and enter a new password when prompted.
            {container && (
              <p>
                Replace <code>&lt;data-dir&gt;</code> with the full path to Core’s data folder on the host and{" "}
                <code>&lt;version&gt;</code> with your Core image tag.
              </p>
            )}
            <CommandBlock
              label={container ? "Copy Docker command template" : "Copy password reset command"}
              value={offlineCommand(container, "passwd")}
            />
          </li>
          <li>Start Picket Core again, then sign in with the new password.</li>
        </ol>
        <button type="button" className="text-link" onClick={onBack}>
          <ArrowLeft /> Back to sign in
        </button>
      </div>
    </SignedOutFrame>
  );
}

export function SignInScreen() {
  const [recovering, setRecovering] = useState(false);
  return recovering
    ? <PasswordRecovery onBack={() => setRecovering(false)} />
    : <SignInForm onRecover={() => setRecovering(true)} />;
}

function SignInForm({ onRecover }: Readonly<{ onRecover: () => void }>) {
  const qc = useQueryClient();
  const { sessionState } = useLiveSession();
  const passwordRef = useRef<HTMLInputElement>(null);
  const [password, setPassword] = useState("");
  const [errorState, setErrorState] = useState<{ title: string; message: string } | null>(null);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    const focusPassword = () => {
      passwordRef.current?.focus();
    };
    focusPassword();
    queueMicrotask(() => {
      if (passwordRef.current?.isConnected && document.activeElement !== passwordRef.current) {
        focusPassword();
      }
    });
  }, [sessionState]);

  const expired = sessionState === "expired";

  async function onSubmit(e: React.SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (pending) return;
    if (password.length === 0) {
      setErrorState({ title: "Sign-in failed", message: "Enter the administrator password." });
      return;
    }
    setPending(true);
    setErrorState(null);
    try {
      const view = await session.changeCookie(
        () => sendSignInRequest(password),
        (nextView) => {
          if (noteSessionView(nextView)) {
            adoptConfirmedSignIn(qc, nextView);
          } else {
            void probeSessionAfterUnknownSignIn(qc);
          }
        },
      );
      if (view !== SKIPPED) setPassword("");
    } catch (err) {
      if (err instanceof OutcomeUnknown) {
        const confirmed = await probeSessionAfterUnknownSignIn(qc);
        if (confirmed === "ok") {
          setPassword("");
          return;
        }
        if (confirmed === "ended") {
          setErrorState({
            title: "Sign-in failed",
            message: `${err.message} No active session was found; try again.`,
          });
          return;
        }
        setErrorState({
          title: "Sign-in not confirmed",
          message: `${err.message} Core could not be reached to confirm whether sign-in succeeded. Refresh or try again.`,
        });
        return;
      }
      setErrorState({ title: "Sign-in failed", message: signInErrorMessage(err) });
    } finally {
      setPending(false);
    }
  }

  return (
    <SignedOutFrame title={expired ? "Session expired" : "Sign in to Picket"}>
      <p>
        {expired
          ? "Your session ended. Sign in with the administrator password to continue."
          : "Enter the administrator password to continue."}
      </p>
      <RemotePlainHttpWarning />
      <IncompleteSignOutBanner />
      <form onSubmit={(e) => void onSubmit(e)} noValidate>
        <HiddenUsernameField />
        <div className="field">
          <div className="sign-in-label">
            <label htmlFor="sign-in-password">Password</label>
            <button type="button" className="text-link" disabled={pending} onClick={onRecover}>
              Forgot password?
            </button>
          </div>
          <input
            id="sign-in-password"
            ref={passwordRef}
            type="password"
            name="password"
            autoComplete="current-password"
            value={password}
            disabled={pending}
            onChange={(e) => {
              setPassword(e.target.value);
              if (errorState) setErrorState(null);
            }}
          />
        </div>
        {errorState && (
          <div role="alert">
            <Note severity="warning" title={errorState.title}>
              <p>{errorState.message}</p>
            </Note>
          </div>
        )}
        <button type="submit" className="primary full" disabled={pending}>
          {pending ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </SignedOutFrame>
  );
}

function validateFirstRunPasswords(current: string, nextPassword: string, confirm: string): string | null {
  if (!current) return "Enter the current initial password.";
  const problem = validateNewPassword(nextPassword);
  if (problem) return problem;
  if (nextPassword !== confirm) return "The new passwords don't match.";
  return null;
}

function FirstRunPasswordField({
  inputRef,
  label,
  autoComplete,
  value,
  disabled,
  rejectControlPaste,
  onPasteRejected,
  onChange,
}: Readonly<{
  inputRef?: RefObject<HTMLInputElement | null>;
  label: string;
  autoComplete: string;
  value: string;
  disabled: boolean;
  rejectControlPaste?: boolean;
  onPasteRejected?: () => void;
  onChange: (value: string) => void;
}>) {
  return (
    <Field label={label}>
      <input
        ref={inputRef}
        type="password"
        autoComplete={autoComplete}
        value={value}
        disabled={disabled}
        onPaste={
          rejectControlPaste
            ? (e) => {
                if (!hasControlCharacter(e.clipboardData.getData("text/plain"))) return;
                e.preventDefault();
                onPasteRejected?.();
              }
            : undefined
        }
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  );
}

function postChangeRefreshError(
  accountQuery: { isError: boolean; error: unknown },
  sessionQuery: { isError: boolean; error: unknown },
): { title: string; error: unknown } | null {
  if (accountQuery.isError && sessionQuery.isError) {
    return { title: "Could not refresh account and session details", error: accountQuery.error };
  }
  if (accountQuery.isError) {
    return { title: "Could not refresh account details", error: accountQuery.error };
  }
  if (sessionQuery.isError) {
    return { title: "Could not refresh session details", error: sessionQuery.error };
  }
  return null;
}

function FirstRunRefreshFrame({
  refreshing,
  readError,
  signOutPending,
  onRetry,
  onSignOut,
}: Readonly<{
  refreshing: boolean;
  readError: { title: string; error: unknown } | null;
  signOutPending: boolean;
  onRetry: () => void;
  onSignOut: () => void;
}>) {
  const retryRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    retryRef.current?.focus();
  }, []);

  return (
    <SignedOutFrame title="Password changed">
      <p>Your administrator password was changed and this session was renewed.</p>
      <IncompleteSignOutBanner />
      <SignOutFailureBanner />
      {readError && !refreshing ? (
        <div role="alert">
          <Note severity="warning" title={readError.title}>
            <p>{errorMessage(readError.error)}</p>
          </Note>
        </div>
      ) : (
        <p>Refreshing account details…</p>
      )}
      <div className="signed-out-actions">
        <button
          ref={retryRef}
          type="button"
          className="primary full"
          disabled={refreshing}
          onClick={onRetry}
        >
          {refreshing ? "Refreshing…" : "Retry"}
        </button>
        <button
          type="button"
          className="text-link"
          disabled={refreshing || signOutPending}
          onClick={onSignOut}
        >
          Log out
        </button>
      </div>
    </SignedOutFrame>
  );
}

export function FirstRunSetup({ onSkip }: Readonly<{ onSkip: () => void }>) {
  const qc = useQueryClient();
  const { account, accountQuery, sessionView, sessionQuery, notify, signOut, signOutPending } = useLiveSession();
  const currentRef = useRef<HTMLInputElement>(null);
  const notifiedChangedRef = useRef(false);
  const [current, setCurrent] = useState("");
  const [nextPassword, setNextPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [pasteError, setPasteError] = useState("");
  const [errorState, setErrorState] = useState<PasswordErrorOutcome | null>(null);
  const [pending, setPending] = useState(false);
  const [passwordChanged, setPasswordChanged] = useState(false);

  useEffect(() => {
    if (!passwordChanged) currentRef.current?.focus();
  }, [passwordChanged]);

  useEffect(() => {
    if (passwordChanged && account && !account.initial_password && !notifiedChangedRef.current) {
      notifiedChangedRef.current = true;
      notify("Password changed");
    }
  }, [passwordChanged, account, notify]);

  async function retryPostChangeRefresh() {
    const tasks: Promise<unknown>[] = [];
    if (accountQuery.isError || account?.initial_password) {
      tasks.push(accountQuery.refetch());
    }
    if (sessionQuery.isError || !sessionView) {
      tasks.push(sessionQuery.refetch());
    }
    await Promise.all(tasks);
  }

  async function onSubmit(e: React.SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (pending || pasteError) return;
    const problem = validateFirstRunPasswords(current, nextPassword, confirm);
    if (problem) {
      setErrorState({ title: "Password not changed", message: problem });
      return;
    }
    setPending(true);
    setErrorState(null);
    try {
      const ran = await submitPasswordChange(current, nextPassword);
      if (!ran) return;
      setCurrent("");
      setNextPassword("");
      setConfirm("");
      setPasswordChanged(true);
      await refreshAfterPasswordChange(qc);
      const updated = qc.getQueryData<AccountView>(qk.account);
      if (updated && !updated.initial_password && !notifiedChangedRef.current) {
        notifiedChangedRef.current = true;
        notify("Password changed");
      }
    } catch (err) {
      setErrorState(await reconcilePasswordOutcome(qc, err));
    } finally {
      setPending(false);
    }
  }

  if (passwordChanged) {
    return (
      <FirstRunRefreshFrame
        refreshing={accountQuery.isFetching || sessionQuery.isFetching}
        readError={postChangeRefreshError(accountQuery, sessionQuery)}
        signOutPending={signOutPending}
        onRetry={() => void retryPostChangeRefresh()}
        onSignOut={() => void signOut()}
      />
    );
  }

  return (
    <SignedOutFrame title="Set administrator password">
      <p>
        This instance still uses the initial password from setup. Set a new password now; Core will remove the
        initial-password file and renew this session.
      </p>
      <RemotePlainHttpWarning />
      <IncompleteSignOutBanner />
      <SignOutFailureBanner />
      <form onSubmit={(e) => void onSubmit(e)} noValidate>
        <HiddenUsernameField />
        <FirstRunPasswordField
          inputRef={currentRef}
          label="Current password"
          autoComplete="current-password"
          value={current}
          disabled={pending}
          onChange={(v) => {
            setCurrent(v);
            if (errorState) setErrorState(null);
          }}
        />
        <FirstRunPasswordField
          label="New password"
          autoComplete="new-password"
          value={nextPassword}
          disabled={pending}
          rejectControlPaste
          onPasteRejected={() => setPasteError("new")}
          onChange={(v) => {
            if (pasteError === "new") setPasteError("");
            setNextPassword(v);
            if (errorState) setErrorState(null);
          }}
        />
        <FirstRunPasswordField
          label="Confirm new password"
          autoComplete="new-password"
          value={confirm}
          disabled={pending}
          rejectControlPaste
          onPasteRejected={() => setPasteError("confirm")}
          onChange={(v) => {
            if (pasteError === "confirm") setPasteError("");
            setConfirm(v);
            if (errorState) setErrorState(null);
          }}
        />
        {pasteError && (
          <div role="alert">
            <Note severity="warning" title="Password not pasted">
              <p>{PASSWORD_CONTROL_HINT}</p>
            </Note>
          </div>
        )}
        {errorState && (
          <div role="alert">
            <Note severity="warning" title={errorState.title}>
              <p>{errorState.message}</p>
            </Note>
          </div>
        )}
        <div className="signed-out-actions">
          <button type="submit" className="primary full" disabled={pending || Boolean(pasteError)}>
            {pending ? "Saving…" : "Change password"}
          </button>
          <button type="button" className="secondary full" disabled={pending} onClick={onSkip}>
            Continue for now
          </button>
          <button
            type="button"
            className="text-link"
            disabled={pending || signOutPending}
            onClick={() => void signOut()}
          >
            Log out
          </button>
        </div>
      </form>
    </SignedOutFrame>
  );
}
