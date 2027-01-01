import type { Alert, ProviderCheckView } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { HeaderLink, Note } from "../../console/primitives";
import type { Go } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { archiveRefusalLabel } from "./provider-checks";

/** Why the last check failed, in words. Nothing while the history read is older than the status. */
export function lastFailure(check: ProviderCheckView | undefined, lastCheck: string | null | undefined): string | null {
  if (!check || check.ok || (lastCheck && Date.parse(check.t) < Date.parse(lastCheck))) return null;
  return check.error ?? archiveRefusalLabel(check.archive_refusal);
}

/** The open alert about failing checks: the feed's own, else its provider's. Core can raise either for the only feed of a provider. */
export function failedCheckAlert(open: readonly Alert[] | undefined, provider: string | null | undefined, feed?: string): Alert | undefined {
  return (
    open?.find((a) => feed !== undefined && a.kind === "feed_down" && a.feed === feed) ??
    open?.find((a) => a.kind === "feed_provider_down" && a.feed_provider === provider) ??
    (feed === undefined ? open?.find((a) => a.kind === "feed_down" && a.feed_provider === provider) : undefined)
  );
}

/** What failed, what is in use meanwhile, and when a check last worked. */
export function FailedCheckNote({
  failed,
  error,
  lastOk,
  kept,
  alert,
  go,
}: Readonly<{
  failed: string | null | undefined;
  error: string | null | undefined;
  lastOk: string | null | undefined;
  kept: string | undefined;
  alert: Alert | undefined;
  go: Go;
}>) {
  return (
    <Note
      severity="critical"
      title={<>Check failed{failed && <> · {relativeTime(failed, undefined, { inline: true })}</>}</>}
      action={alert && <HeaderLink link={go.link("alerts", String(alert.id))} label="View alert" />}
    >
      {error && <p>{escapeControl(error)}</p>}
      <p>
        {kept} {lastOk ? <>A check last worked {relativeTime(lastOk, undefined, { inline: true })}.</> : "No check has worked yet."}
      </p>
    </Note>
  );
}
