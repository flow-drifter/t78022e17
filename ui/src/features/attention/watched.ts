// Conditions on their way to an alert (#127, #130): core sees them, and their alert opens only
// once they have held for the kind's delay. The attention list names them, so "nothing needs you"
// is never said above something that will alert in a minute.
import type { EdgeView } from "@/api/types";
import { delayLabel } from "@/features/settings/alert-delays";
import { formatSeconds, parseTime } from "@/lib/format";
import { escapeControl } from "@/lib/text";

/** A condition core sees that has not opened its alert yet: it must hold for the delay first. */
export interface Watched {
  key: string;
  text: string;
}

/** An open alert, as far as a condition is matched with it. */
export interface OpenAlertRef {
  kind: string;
  edge?: string | null;
  dedupe_key?: string | null;
}

/**
 * The alert kind of a condition an edge reports. Edges name a condition without a prefix
 * (`upstream_down`, `redirect_missing`: picket_api::session::condition_kind); core raises each as
 * the alert `edge_<kind>` (edges/status.rs `condition_alert`), and the delays are stored and
 * stated by alert kind.
 */
export const conditionAlertKind = (condition: string) => `edge_${condition}`;

/** A condition on its way to an alert as core states it (`GET /attention` `watched`, API-NEEDS A-20, A-51). */
export interface CoreWatched {
  key: string;
  alert_kind: string;
  edge: string;
  condition_key?: string | null;
  since: string;
  alert_after_s: number;
  alert_at: string;
}

/**
 * Core's watched conditions in the words `watchedConditions` uses, with the time core counts from
 * (its own start included, A-51), so no caveat about a restart is needed.
 */
export function watchedFromCore(list: CoreWatched[], edges: Pick<EdgeView, "id" | "name" | "status">[], now: number): Watched[] {
  return list.map((w) => {
    const e = edges.find((x) => x.id === w.edge);
    const name = escapeControl(e?.name || w.edge);
    const began = parseTime(w.since)?.getTime();
    const held = began === undefined ? "" : ` for ${formatSeconds(Math.max(0, Math.floor((now - began) / 1000)))}`;
    const which = w.condition_key ? ` (${escapeControl(w.condition_key)})` : "";
    const what =
      w.alert_kind === "edge_offline" ? (e?.status?.last_seen ? `Edge ${name} has been offline` : `Edge ${name} has not connected`) : `Edge ${name}: ${delayLabel(w.alert_kind).toLowerCase()}${which}`;
    const at = parseTime(w.alert_at)?.getTime();
    const opens = at !== undefined && at > now ? `; the alert opens in ${formatSeconds(Math.ceil((at - now) / 1000))}` : `; the alert opens after ${formatSeconds(w.alert_after_s)}`;
    return { key: w.key, text: `${what}${held}${opens}` };
  });
}

/** The empty attention list's words while conditions are being watched: never "nothing needs you". */
export function watchedWords(watched: Watched[]): string | undefined {
  if (watched.length === 0) return undefined;
  return `No alert is open and nothing waits for you; ${watched.length === 1 ? "1 condition is being watched" : `${watched.length} conditions are being watched`}.`;
}
