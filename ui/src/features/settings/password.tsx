// Settings → Password (journey 10; decision 0009): this browser's session, and changing the
// administrator's password. Core checks the current password like a sign-in, ends every other
// session and gives this browser a new one, so the page stays signed in.
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk, useSession } from "@/api/queries";
import { session as sessionState } from "@/api/session";
import { Field } from "@/components/patterns/field";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Facts, Panel } from "@/components/patterns/page";
import { ErrorState } from "@/components/patterns/states";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { formatSeconds, formatTime } from "@/lib/format";

const MIN_LENGTH = 12;
const MAX_BYTES = 1024;

/** Core's refusal of a password change in words (POST account/password). */
export function passwordRefusal(e: unknown): string {
  if (!(e instanceof ApiError)) return errorMessage(e);
  const wait = e.retryAfter ? ` Try again in ${formatSeconds(e.retryAfter)}.` : " Try again shortly.";
  switch (e.status) {
    case 401:
      return "This browser's sign-in has ended, so nothing was changed. Sign in, then change the password.";
    case 403:
      return "The current password is wrong. Nothing was changed. Wrong attempts count toward the limit on failed sign-ins.";
    case 409:
      return "The password was changed somewhere else at the same moment. Yours was not applied, and that change ended every sign-in, this one too: sign in with the password that was set there.";
    case 413:
      return "The request was too large for core. Nothing was changed. A password can be at most 1,024 bytes.";
    case 422:
      return `Core refused the new password: ${e.message}. Nothing was changed.`;
    case 429:
      return `Too many failed sign-ins or password checks from this address. Nothing was changed.${wait}`;
    case 503:
      return `Core is checking too many passwords at once. Nothing was changed.${wait}`;
    default:
      return errorMessage(e);
  }
}

function SessionFacts() {
  const s = useSession();
  return (
    <Panel
      title="This browser's sign-in"
      description="It ends after its inactivity time without a request from any open tab, at its latest end however active, at sign-out, when the password changes and when picket-core restarts. The times are set under Access."
    >
      {s.data ? (
        <Facts
          items={[
            ["Account", s.data.user],
            ["Signed in", formatTime(s.data.created_at)],
            ["Ends at the latest", formatTime(s.data.expires_at)],
            ["Ends after inactivity of", formatSeconds(s.data.idle_timeout_s)],
          ]}
        />
      ) : s.isPending ? (
        <Skeleton className="h-16 w-full" />
      ) : (
        <ErrorState error={s.error} onRetry={() => void s.refetch()} />
      )}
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
    let refusal: unknown = null;
    await run(
      { doing: "Changing the password…", done: "Password changed. Every other browser was signed out; this one has a new sign-in.", failed: "The password was not changed" },
      async () => {
        try {
          // Core ends every session, this browser's too, and answers with this browser's new one.
          // Until that answer lands, a check of the ended one (the event socket's, a read in
          // flight) waits for it, so the page stays signed in; a sign-out asked meanwhile is sent
          // after it (api/session.ts).
          await sessionState.changeCookie(() => unwrap(client.POST("/api/ui/v1/account/password", { body: { current, new: next } })));
        } catch (err) {
          refusal = err;
          throw new Error(passwordRefusal(err), { cause: err });
        }
        setCurrent("");
        setNext("");
        setRepeat("");
        setTried(false);
      },
    );
    // The new session's times; and after a change made elsewhere (409) every session has ended:
    // asking for the session again is answered 401, which opens the sign-in (api/session.ts).
    if (refusal instanceof ApiError && refusal.status === 409) sessionState.set("expired");
    void qc.invalidateQueries({ queryKey: qk.session });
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
            <OutcomeNote outcome={outcome?.state === "running" ? null : outcome} onDismiss={clear} />
          </form>
        )}
      </Panel>
    </div>
  );
}
