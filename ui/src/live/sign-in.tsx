import { useEffect, useRef, useState, type RefObject } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { ApiError } from "@/api/errors";
import { request } from "@/api/http";
import { qk } from "@/api/queries/keys";
import {
  OutcomeUnknown,
  SKIPPED,
  isSessionView,
  noteSessionView,
  session,
  withDeadline,
  type SessionView,
} from "@/api/session";
import {
  PASSWORD_CONTROL_HINT,
  hasControlCharacter,
  validateNewPassword,
} from "@/lib/password";
import { Note } from "../../console/primitives";
import { SignedOutFrame } from "../../console/shell";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

const SIGN_IN_TIMEOUT_MS = 15_000;
const PASSWORD_CHANGE_TIMEOUT_MS = 15_000;

function isRemotePlainHttp(): boolean {
  if (typeof window === "undefined" || window.location.protocol !== "http:") return false;
  const host = window.location.hostname;
  return host !== "localhost" && host !== "127.0.0.1" && host !== "::1" && host !== "[::1]";
}

export async function submitPasswordChange(current: string, nextPassword: string): Promise<boolean> {
  const result = await session.changeCookie(async () => {
    const abort = new AbortController();
    const call = request<Response>("POST", "/account/password", {
      body: { current, new: nextPassword },
      raw: true,
      signal: abort.signal,
    });
    const res = await withDeadline(
      call,
      PASSWORD_CHANGE_TIMEOUT_MS,
      () => new OutcomeUnknown("Password change did not answer in time. Checking your session status."),
      () => abort.abort(),
    );
    if (res.status !== 204) {
      throw new OutcomeUnknown("Password change returned an unexpected response. Checking your session status.");
    }
  });
  return result !== SKIPPED;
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
    const res = await request<Response>("POST", "/session", {
      body: { user: "admin", password },
      notesSession: false,
      raw: true,
      signal: abort.signal,
    });
    if (res.status !== 200) {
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
  void qc.invalidateQueries({ predicate: (q) => q.queryKey[0] !== qk.session[0] });
}

async function probeSessionAfterUnknownSignIn(qc: QueryClient): Promise<boolean> {
  try {
    const res = await request<Response>("GET", "/session", {
      query: { activity: false },
      notesSession: false,
      raw: true,
    });
    if (res.status !== 200) return false;
    const view: unknown = await res.json().catch(() => null);
    if (!isSessionView(view) || !noteSessionView(view)) return false;
    adoptConfirmedSignIn(qc, view);
    return true;
  } catch {
    return false;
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

export function SignInScreen() {
  const qc = useQueryClient();
  const { sessionState } = useLiveSession();
  const passwordRef = useRef<HTMLInputElement>(null);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  useEffect(() => {
    passwordRef.current?.focus();
  }, []);

  const expired = sessionState === "expired";
  const plainHttp = isRemotePlainHttp();

  async function onSubmit(e: React.SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (pending) return;
    if (password.length === 0) {
      setError("Enter the administrator password.");
      return;
    }
    setPending(true);
    setError("");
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
      if (err instanceof OutcomeUnknown && (await probeSessionAfterUnknownSignIn(qc))) {
        setPassword("");
        return;
      }
      setError(signInErrorMessage(err));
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
      {plainHttp && (
        <Note severity="warning" title="Unencrypted connection">
          <p>This console is served over plain HTTP. Use HTTPS before entering credentials on a shared network.</p>
        </Note>
      )}
      <IncompleteSignOutBanner />
      <form onSubmit={(e) => void onSubmit(e)} noValidate>
        <HiddenUsernameField />
        <label className="field">
          <span>Password</span>
          <input
            ref={passwordRef}
            type="password"
            name="password"
            autoComplete="current-password"
            value={password}
            disabled={pending}
            onChange={(e) => {
              setPassword(e.target.value);
              if (error) setError("");
            }}
          />
        </label>
        {error && (
          <div role="alert">
            <Note severity="warning" title="Sign-in failed">
              <p>{error}</p>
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
    <label className="field">
      <span>{label}</span>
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
    </label>
  );
}

export function FirstRunSetup({ onSkip }: Readonly<{ onSkip: () => void }>) {
  const qc = useQueryClient();
  const { notify, signOut, signOutPending } = useLiveSession();
  const currentRef = useRef<HTMLInputElement>(null);
  const [current, setCurrent] = useState("");
  const [nextPassword, setNextPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [pasteError, setPasteError] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  useEffect(() => {
    currentRef.current?.focus();
  }, []);

  async function onSubmit(e: React.SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (pending || pasteError) return;
    const problem = validateFirstRunPasswords(current, nextPassword, confirm);
    if (problem) {
      setError(problem);
      return;
    }
    setPending(true);
    setError("");
    try {
      const ran = await submitPasswordChange(current, nextPassword);
      if (!ran) return;
      setCurrent("");
      setNextPassword("");
      setConfirm("");
      await Promise.all([
        qc.refetchQueries({ queryKey: qk.session, exact: true }),
        qc.refetchQueries({ queryKey: qk.account, exact: true }),
      ]);
      notify("Password changed");
    } catch (err) {
      setError(mapWriteError(err).message);
    } finally {
      setPending(false);
    }
  }

  return (
    <SignedOutFrame title="Set administrator password">
      <p>
        This instance still uses the initial password from setup. Set a new password now; Core will remove the
        initial-password file and renew this session.
      </p>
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
            if (error) setError("");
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
            if (error) setError("");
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
            if (error) setError("");
          }}
        />
        {pasteError && (
          <div role="alert">
            <Note severity="warning" title="Password not pasted">
              <p>{PASSWORD_CONTROL_HINT}</p>
            </Note>
          </div>
        )}
        {error && (
          <div role="alert">
            <Note severity="warning" title="Password not changed">
              <p>{error}</p>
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
