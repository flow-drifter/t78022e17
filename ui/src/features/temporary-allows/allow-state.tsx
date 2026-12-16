// A temporary allow's state in words, the same in a device's Temporary allows and wherever an allow
// is listed beside something else (a device's and a profile's activity).
import { Badge } from "@/components/ui/badge";
import type { Tone } from "@/components/patterns/status";
import type { AllowView } from "@/api/types";
import { formatTime } from "@/lib/format";
import { ALLOW_STATE } from "@/lib/terms";

/**
 * An allow's state as core gives it (`AllowState`, as of the edge's last report): active, revoked
 * (the edge confirmed the revoke; its end is not logged yet), ended or expired. A revoke that the
 * edge has not confirmed is its own state here: the allow is still in force until the edge applies
 * it (core sets `revoke_pending` only on an allow still active).
 */
export function allowStatus(a: { state: AllowView["state"]; revoke_pending?: boolean }): { tone: Tone; label: string; help: string } {
  if (a.revoke_pending) return { tone: "attention", label: "Revoke requested", help: "Still in force: the edge has not confirmed the revoke yet. An offline edge applies it when it reconnects." };
  const t = ALLOW_STATE[a.state];
  return { tone: a.state === "active" ? "ok" : a.state === "revoked" ? "info" : "neutral", label: t?.label ?? a.state, help: t?.help ?? "" };
}

/** The state as a badge, for a line that lists an allow among other things. */
export function AllowStateBadge({ allow }: { allow: Pick<AllowView, "state" | "revoke_acked_at"> & { revoke_pending?: boolean; revoke_requested_at?: string | null } }) {
  const s = allowStatus(allow);
  const when = allow.revoke_pending
    ? allow.revoke_requested_at
      ? ` Requested ${formatTime(allow.revoke_requested_at)}.`
      : ""
    : allow.state === "revoked" && allow.revoke_acked_at
      ? ` Confirmed ${formatTime(allow.revoke_acked_at)}.`
      : "";
  return (
    <Badge variant={s.tone === "ok" ? "success" : s.tone === "attention" || s.tone === "info" ? "warning" : "secondary"} title={`${s.help}${when}`}>
      {s.label}
    </Badge>
  );
}
