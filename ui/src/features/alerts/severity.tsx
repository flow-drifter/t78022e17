import { StatusBadge, type Tone } from "@/components/patterns/status";
import { ALERT_STATE, SEVERITY, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";

const SEVERITY_TONE: Record<string, Tone> = { critical: "critical", warning: "attention", info: "info" };

/** An alert's severity as icon and word. */
export function SeverityBadge({ severity }: { severity: string }) {
  return <StatusBadge tone={SEVERITY_TONE[severity] ?? "neutral"}>{escapeControl(term(SEVERITY, severity).label)}</StatusBadge>;
}

/** Whether an alert is open or resolved. */
export function AlertStateBadge({ state }: { state: string }) {
  return <StatusBadge tone={state === "open" ? "attention" : "ok"}>{escapeControl(term(ALERT_STATE, state).label)}</StatusBadge>;
}
