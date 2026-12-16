// A temporary allow's state in words.
import type { Tone } from "@/components/patterns/status";
import type { AllowView } from "@/api/types";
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
