import * as React from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { qk } from "@/api/queries";

/**
 * Core counts an edge, and its interface report, as current for 90 s after it last heard from it
 * (edges/mod.rs `OFFLINE_AFTER`, decision record 0032).
 */
export const CURRENT_FOR_MS = 90_000;

export interface EdgeFreshnessInput {
  edge: string;
  online: boolean;
  last_seen?: string | null;
}

/** Reads an edge's status again, and optionally refreshes the gateway list too. */
function readAgain(qc: QueryClient, edge: string, refreshList: boolean) {
  void qc.invalidateQueries({ queryKey: qk.edgeStatus(edge) });
  if (refreshList) {
    void qc.invalidateQueries({ queryKey: qk.edges, exact: true });
  }
}

/**
 * Reads these edges' statuses again once core would no longer count one as current: its last word
 * plus 90 s. Core sends an event for a heartbeat and for a session's end, not for that moment, so
 * a page left open would otherwise keep calling a report current.
 *
 * The moment is reckoned on the browser's clock, which can differ from core's. So each last word
 * is read again at most twice: at its moment by the browser's clock, and, if core still called it
 * current then, 91 s after the page first saw it, when core cannot (it heard from the edge no later
 * than it answered). A last word the browser's clock already calls past is read only then. Never a
 * loop, and one edge's reads do not keep a later edge's moment from being waited for.
 */
export function useReadAgainWhenSilent(
  statuses: (EdgeFreshnessInput | undefined)[],
  opts?: Readonly<{ refreshList?: boolean }>,
) {
  const qc = useQueryClient();
  const refreshList = Boolean(opts?.refreshList);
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
          readAgain(qc, d.edge, refreshList);
        }
        setRound((r) => r + 1);
      },
      Math.max(0, next - Date.now()),
    );
    return () => clearTimeout(t);
  }, [words, qc, round, refreshList]);
}
