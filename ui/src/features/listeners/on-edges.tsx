import * as React from "react";
import { Link } from "@tanstack/react-router";
import { StatusText, type Tone } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import type { EdgeView, ListenerDef } from "@/api/types";
import { useReadAgainWhenSilent } from "@/features/network/freshness";
import { useFollow, useFollowClock } from "@/features/rollout/follow";
import { configRollout, rolloutSettled, useEdgeStatuses } from "@/features/rollout/rollout";
import { listenerOnEdge, type FitLine, type ListenerOnEdge, type OnEdgeState } from "./checks";

export const STATE_WORD: Record<OnEdgeState, string> = {
  serving: "Opened",
  failed: "Failed to open",
  refused: "Refused by the edge",
  pending: "Not applied yet",
  unreported: "Not reported yet",
};

const STATE_TONE: Record<OnEdgeState, Tone> = { serving: "ok", failed: "critical", refused: "critical", pending: "info", unreported: "attention" };

/** The tone and words of one edge's state, with "offline" said where the edge has not applied it. */
export function stateOf(r: ListenerOnEdge): { tone: Tone; word: string } {
  return r.offline && r.state === "pending" ? { tone: "attention", word: "Offline, not applied yet" } : { tone: STATE_TONE[r.state], word: STATE_WORD[r.state] };
}

/**
 * Reads what every edge reports, polled while a followed save is on its way. `of` gives one
 * listener's state on each edge it is assigned to. `shown`: the edges whose rows the page shows
 * (default every edge), read again when core stops counting their report current.
 */
export function useOnEdges(followKey: string, shown?: string[]): { of: (listener: ListenerDef) => ListenerOnEdge[]; edges: EdgeView[] | undefined } {
  const follow = useFollow(followKey);
  const [settled, setSettled] = React.useState(false);
  const clock = useFollowClock(follow, settled);
  const s = useEdgeStatuses(clock.interval);
  // Core's check of a saved listener follows the edge's report: read again when core stops counting it current.
  useReadAgainWhenSilent([...s.statuses.values()].filter((st) => shown === undefined || shown.includes(st.edge)));
  const rollout = configRollout(s, follow, clock.late);
  const now = rolloutSettled(rollout);
  if (now !== settled) setSettled(now);
  const of = (listener: ListenerDef) =>
    (listener.edges ?? []).map((id): ListenerOnEdge => {
      const edge = (s.edges ?? []).find((e) => e.id === id);
      if (!edge) return { edge: id, name: id, state: "unreported", detail: s.edges ? "No edge has this id any more." : "Reading the edges…", offline: false, fit: null };
      return listenerOnEdge(listener, edge, s.statuses.get(id), rollout.find((r) => r.edge === id));
    });
  return { of, edges: s.edges };
}

/** One listener's state on each edge it is assigned to. */
export function useListenerOnEdges(listener: ListenerDef | undefined, followKey: string): { rows: ListenerOnEdge[]; edges: EdgeView[] | undefined } {
  const on = useOnEdges(followKey, listener?.edges ?? []);
  return { rows: listener ? on.of(listener) : [], edges: on.edges };
}

/**
 * One line per edge: whether the edge opened the listener, and if not, why, in the edge's own
 * words. Text and icon, never colour alone; "not reported" is said, never shown as working.
 */
export function ListenerOnEdges({ rows, label = "This listener on each edge", none = "Not assigned to any edge, so no edge answers on it. Choose its edges below." }: { rows: ListenerOnEdge[]; label?: string; none?: string }) {
  if (rows.length === 0) return <p className="text-body text-muted-foreground">{none}</p>;
  return (
    <ul aria-label={label} aria-live="polite" className="divide-y rounded-md border text-body">
      {rows.map((r) => (
        <li key={r.edge} data-edge={r.edge} data-state={r.state} className="space-y-0.5 px-3 py-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
            <Link to="/edges/$edgeId" params={{ edgeId: r.edge }} className="font-medium underline underline-offset-2">
              <SafeText>{r.name}</SafeText>
            </Link>
            <StatusText tone={stateOf(r).tone}>{stateOf(r).word}</StatusText>
          </div>
          <p className="text-small text-muted-foreground">
            <SafeText>{r.detail}</SafeText>
          </p>
          <FitNote fit={r.fit} />
        </li>
      ))}
    </ul>
  );
}

/**
 * Core's check of a saved listener against the interfaces an edge reports, under its state: what
 * it names that the edge lacks, or why that is not known. Nothing when it fits or needs nothing.
 */
export function FitNote({ fit, className }: Readonly<{ fit: FitLine | null; className?: string }>) {
  if (!fit) return null;
  return (
    <p data-fit={fit.tone} className={className ?? "text-small"}>
      <StatusText tone={fit.tone === "problem" ? "attention" : "neutral"}>
        <SafeText>{fit.text}</SafeText>
      </StatusText>
    </p>
  );
}
