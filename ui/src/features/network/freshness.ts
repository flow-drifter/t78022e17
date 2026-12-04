import * as React from "react";
import { useQueryClient, type Query, type QueryClient } from "@tanstack/react-query";
import { invalidateFresh } from "@/api/events";
import { qk } from "@/api/queries";
import type { EdgeStatusView } from "@/api/types";
import { inventoryOf } from "./inventory";

/**
 * Core counts an edge, and its interface report, as current for 90 s after it last heard from it
 * (edges/mod.rs `OFFLINE_AFTER`, decision record 0032).
 */
export const CURRENT_FOR_MS = 90_000;

/**
 * Asks core again for every listener draft's check that names the edge; with `answeredBefore`,
 * only those whose answer is older than that time or still on its way (core may have judged it on
 * an older report). A check being read now is read once more after it lands (`invalidateFresh`):
 * that read may have been sent before the change.
 */
function recheck(qc: QueryClient, edge: string, answeredBefore?: number) {
  const older = (q: Query) => answeredBefore === undefined || q.state.fetchStatus === "fetching" || (q.state.dataUpdatedAt > 0 && q.state.dataUpdatedAt < answeredBefore);
  invalidateFresh(qc, { queryKey: ["listener-check"], predicate: (q) => ((q.queryKey[3] as string[] | undefined)?.includes(edge) ?? true) && older(q) });
}

/** Reads an edge's status again, and every listener draft's check that names the edge. */
function readAgain(qc: QueryClient, edge: string) {
  void qc.invalidateQueries({ queryKey: qk.edgeStatus(edge) });
  invalidateFresh(qc, { queryKey: ["edge-interface-check", edge] });
  recheck(qc, edge);
}

/**
 * Reads these edges' statuses again once core would no longer count one as current: its last word
 * plus 90 s. Core sends an event for a heartbeat and for a session's end, not for that moment, so
 * a page left open would otherwise keep calling a report current (and a draft's check keep core's
 * answer from before).
 *
 * The moment is reckoned on the browser's clock, which can differ from core's. So each last word
 * is read again at most twice: at its moment by the browser's clock, and, if core still called it
 * current then, 91 s after the page first saw it, when core cannot (it heard from the edge no later
 * than it answered). A last word the browser's clock already calls past is read only then. Never a
 * loop, and one edge's reads do not keep a later edge's moment from being waited for.
 */
export function useReadAgainWhenSilent(statuses: (EdgeStatusView | undefined)[]) {
  const qc = useQueryClient();
  // When the page first saw each last word, and those read again once already.
  const seen = React.useRef(new Map<string, number>());
  const once = React.useRef(new Set<string>());
  const done = React.useRef(new Set<string>());
  // Moves when a timer fired, so the next moment is waited for whatever the statuses then say.
  const [round, setRound] = React.useState(0);
  // Each online edge's last word, as "edge\tlast_seen" lines: what the timer depends on.
  const words = statuses
    .flatMap((s) => (s?.online && s.last_seen ? [s.edge + "\t" + s.last_seen] : []))
    .sort((a, b) => a.localeCompare(b))
    .join("\n");
  React.useEffect(() => {
    const now = Date.now();
    const due = words
      .split("\n")
      .filter((w) => w !== "" && !done.current.has(w))
      .map((w) => {
        if (!seen.current.has(w)) seen.current.set(w, now);
        // A second more than core's own threshold, so core agrees by the time it is asked.
        const latest = (seen.current.get(w) ?? now) + CURRENT_FOR_MS + 1_000;
        const byClock = Date.parse(w.slice(w.indexOf("\t") + 1)) + CURRENT_FOR_MS + 1_000;
        const early = !once.current.has(w) && Number.isFinite(byClock) && byClock >= (seen.current.get(w) ?? now) && byClock < latest;
        return { key: w, edge: w.slice(0, w.indexOf("\t")), at: early ? byClock : latest, last: !early };
      });
    if (due.length === 0) return;
    const next = Math.min(...due.map((d) => d.at));
    const t = setTimeout(
      () => {
        for (const d of due.filter((x) => x.at === next)) {
          (d.last ? done : once).current.add(d.key);
          readAgain(qc, d.edge);
        }
        setRound((r) => r + 1);
      },
      Math.max(0, next - Date.now()),
    );
    return () => clearTimeout(t);
  }, [words, qc, round]);
}

/** What of an edge's interface report a listener check depends on: not when it was heard, which every heartbeat moves. */
export function inventorySignature(status: EdgeStatusView | undefined): string {
  const inv = inventoryOf(status);
  if (inv.state === "never" || inv.state === "unread") return inv.state;
  return JSON.stringify([inv.state, inv.truncated ?? false, (inv.items ?? []).map((i) => [i.name, i.addresses])]);
}

/**
 * Asks core again for a listener draft's check on an edge whose interface report changed while the
 * form is open: core's answer is read again on a session's start or end (api/events.ts), not on a
 * heartbeat, and a heartbeat can carry a changed report. A heartbeat with the same report asks
 * nothing. The first report read is compared with nothing; a check core answered before that read
 * (the form asks while the statuses are still on their way) is asked again, as it may be of an
 * older report.
 */
export function useRecheckOnInventoryChange(edges: string[], statuses: Map<string, EdgeStatusView>) {
  const qc = useQueryClient();
  const seen = React.useRef(new Map<string, string>());
  // "edge\tsignature" lines; a signature is JSON, so it holds no raw line break or tab.
  const text = edges.map((e) => e + "\t" + inventorySignature(statuses.get(e))).join("\n");
  React.useEffect(() => {
    for (const line of text.split("\n")) {
      if (line === "") continue;
      const edge = line.slice(0, line.indexOf("\t"));
      const sig = line.slice(line.indexOf("\t") + 1);
      // A status not read yet is no report: its first reading is the one later ones compare with.
      if (sig === "unread") continue;
      const before = seen.current.get(edge);
      seen.current.set(edge, sig);
      if (before === undefined) recheck(qc, edge, qc.getQueryState(qk.edgeStatus(edge))?.dataUpdatedAt ?? 0);
      else if (before !== sig) recheck(qc, edge);
    }
  }, [text, qc]);
}
