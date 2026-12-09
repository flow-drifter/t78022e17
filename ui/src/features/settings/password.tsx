// Settings → Password (journey 10; decision 0009): this browser's session, and changing the
// administrator's password. Core checks the current password like a sign-in, ends every other
// session and gives this browser a new one, so the page stays signed in.
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk, useSession, useSessionDetails } from "@/api/queries";
import { OutcomeUnknown, session as sessionState, withDeadline } from "@/api/session";
import { Field } from "@/components/patterns/field";
import { OutcomeNote, useOutcome, type Outcome } from "@/components/patterns/outcome";
import { Facts, Panel } from "@/components/patterns/page";
import { ErrorState } from "@/components/patterns/states";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { formatSeconds, formatTime } from "@/lib/format";

const MIN_LENGTH = 12;
const MAX_BYTES = 1024;

/** How long a password change waits for core's whole answer before its outcome counts as unknown (policy). */
export const passwordChange = { timeoutMs: 30_000 };

const PASSWORD_UNKNOWN =
  "The password may or may not have changed. This browser's sign-in is being checked. If it ended, sign in with the password that works.";

async function postPasswordChange(current: string, next: string, signal: AbortSignal): Promise<void> {
  const sent = client.POST("/api/ui/v1/account/password", { body: { current, new: next }, signal });
  try {
    await unwrap(sent);
  } catch (error) {
    if (error instanceof ApiError && (error.status === 0 || error.status === 504)) throw new OutcomeUnknown(PASSWORD_UNKNOWN);
    throw error;
  }
  // A proxy can return a successful HTTP page without confirming the change. Core confirms with 204.
  if ((await sent).response.status !== 204) throw new OutcomeUnknown(PASSWORD_UNKNOWN);
}

/** Core's refusal of a password change in words (POST account/password). */
export function passwordRefusal(e: unknown): string {
  if (e instanceof OutcomeUnknown) return e.message;
  if (!(e instanceof ApiError)) return errorMessage(e);
  const wait = e.retryAfter ? ` Try again in ${formatSeconds(e.retryAfter)}.` : " Try again shortly.";
  switch (e.status) {
    case 401:
      return "This browser's sign-in has ended, so nothing was changed. Sign in, then change the password.";
    case 403:
      return "The current password is wrong. Nothing was changed. Wrong attempts count toward the limit on failed sign-ins.";
    case 409:
      // Core's middleware gives `409 dataset_replaced` to any change (web/protect.rs).
      if (e.code === "conflict") return "The password was changed somewhere else at the same moment. Yours was not applied.";
      return errorMessage(e);
    case 413:
      return "The request was too large for core. Nothing was changed. A password can be at most 1,024 bytes.";
    case 422:
      return `Core refused the new password: ${e.message}. Nothing was changed.`;
    case 429:
      return `Too many failed sign-ins or password checks from this address. Nothing was changed.${wait}`;
    case 503:
      if (e.code === "busy") return `Core is checking too many passwords at once. Nothing was changed.${wait}`;
      return e.retryAfter === null ? e.message : `${e.message} · Retry after ${formatSeconds(e.retryAfter)}`;
    default:
      return errorMessage(e);
  }
}

function passwordOutcome(outcome: Outcome | null): Outcome | null {
  if (outcome?.state === "running") return null;
  if (outcome?.state !== "failed") return outcome;
  return {
    ...outcome,
    text: outcome.error instanceof OutcomeUnknown ? "Password change unconfirmed" : outcome.text,
    error: new Error(passwordRefusal(outcome.error), { cause: outcome.error }),
  };
}

function SessionFacts() {
  const { query: s, view } = useSessionDetails();
  let details;
  if (view) {
    details = (
      <Facts
        items={[
          ["Account", view.user],
          ["Signed in", formatTime(view.created_at)],
          ["Ends at the latest", formatTime(view.expires_at)],
          ["Ends after inactivity of", formatSeconds(view.idle_timeout_s)],
        ]}
      />
    );
  } else if (s.isError) {
    details = <ErrorState error={s.error} onRetry={() => void s.refetch()} />;
  } else {
    details = <Skeleton className="h-16 w-full" />;
  }
  return (
    <Panel
      title="This browser's sign-in"
      description="It ends after its inactivity time without a request from any open tab, at its latest end however active, at sign-out, when the password changes and when picket-core restarts. The times are set under Access."
    >
      {details}
    </Panel>
  );
}

export function PasswordTab() {
  const qc = useQueryClient();
  const s = useSession();
  const [current, setCurrent] = React.useState("");
  const [next, setNext] = React.useState("");
  const [repeat, setRepeat] = React.useState("");
  const [tried, setTried] = React.useState(false);
  const { outcome, run, clear, busy } = useOutcome();
  const bytes = new TextEncoder().encode(next).length;
  const problems = {
    current: current === "" ? "Enter the current password." : null,
    next: next.length < MIN_LENGTH ? `Use at least ${MIN_LENGTH} characters.` : bytes > MAX_BYTES ? "Use at most 1,024 bytes." : null,
    repeat: repeat !== next ? "The two new passwords differ." : null,
  };
  const show = (p: string | null, typed: string) => (tried || typed !== "" ? p : null);
  // Another way of signing in (not built yet) has no password in core to change: core would refuse.
  const local = s.data ? s.data.provider === "local" : null;
  const submit = async (e: React.SubmitEvent) => {
    e.preventDefault();
    setTried(true);
    if (problems.current || problems.next || problems.repeat) return;
    await run(
      { doing: "Changing the password…", done: "Password changed. Every other browser was signed out; this one has a new sign-in.", failed: "The password was not changed" },
      async () => {
        // Core ends every session, this browser's too, and answers with this browser's new one.
        // Until that answer lands, a check of the ended one (the event socket's, a read in
        // flight) waits for it, so the page stays signed in; a sign-out asked meanwhile is sent
        // after it (api/session.ts).
        await sessionState.changeCookie(() => {
          const abort = new AbortController();
          return withDeadline(
            postPasswordChange(current, next, abort.signal),
            passwordChange.timeoutMs,
            () => new OutcomeUnknown(PASSWORD_UNKNOWN),
            () => abort.abort(),
          );
        });
        setCurrent("");
        setNext("");
        setRepeat("");
        setTried(false);
      },
    );
    // A conflicting change may have given this browser a replacement session. Read the current
    // cookie: a read still out (the startup one, say) was sent with the cookie before, so it is
    // cancelled rather than reused (invalidating alone would wait for it when nothing is cached yet).
    void qc.cancelQueries({ queryKey: qk.session, exact: true }).then(() => qc.refetchQueries({ queryKey: qk.session, exact: true }));
  };
  return (
    <div className="space-y-4">
      <SessionFacts />
      <Panel
        title="Administrator password"
        description="Picket has one account, admin. Changing its password signs out every other browser; this one stays signed in. If the password is lost, set a new one with picket-core passwd on the machine core runs on, while core is stopped."
      >
        {local === false ? (
          <p className="text-body" role="status">
            This sign-in was not checked against a password stored in Picket ({s.data?.provider}), so there is no password to change here.
          </p>
        ) : (
          <form className="max-w-md space-y-4" noValidate onSubmit={(e) => void submit(e)} aria-label="Change the administrator password">
            {/* Password managers file the new password under this account. */}
            <input type="text" name="username" autoComplete="username" value="admin" readOnly hidden />
            <Field label="Current password" error={show(problems.current, tried ? "x" : "")} required>
              {(c) => <Input {...c} type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />}
            </Field>
            <Field label="New password" help={`At least ${MIN_LENGTH} characters. A long phrase is better than a short mix of symbols.`} error={show(problems.next, next)} required>
              {(c) => <Input {...c} type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />}
            </Field>
            <Field label="Repeat the new password" error={show(problems.repeat, repeat)} required>
              {(c) => <Input {...c} type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />}
            </Field>
            <Button type="submit" disabled={busy}>
              {busy ? "Changing the password…" : "Change password"}
            </Button>
            <OutcomeNote outcome={passwordOutcome(outcome)} onDismiss={clear} />
          </form>
        )}
      </Panel>
    </div>
  );
}
