import * as React from "react";
import { CheckIcon, CircleDashedIcon, CircleHelpIcon, LoaderCircleIcon, XIcon, type LucideIcon } from "lucide-react";
import { ROLLOUT_STAGE } from "@/lib/terms";
import { cn } from "@/lib/utils";
import { StatusText, type Tone } from "./status";

export type StageId = "saved" | "built" | "published" | "applied";

/**
 * A stage's state. `unknown` is what could not be confirmed: an edge that has not reported is
 * never shown as failed, and a later stage is never inferred from an earlier one.
 */
export type StageState = "done" | "active" | "waiting" | "failed" | "unknown" | "skipped";

export interface Stage {
  id: StageId;
  state: StageState;
  /** The stage in words: "Built 2 min ago", "Applied on 2 of 3 edges". */
  detail?: React.ReactNode;
}

const STATE_ICON: Record<StageState, LucideIcon> = {
  done: CheckIcon,
  active: LoaderCircleIcon,
  waiting: CircleDashedIcon,
  failed: XIcon,
  unknown: CircleHelpIcon,
  skipped: CircleDashedIcon,
};

const STATE_WORD: Record<StageState, string> = {
  done: "done",
  active: "in progress",
  waiting: "waiting",
  failed: "failed",
  unknown: "not confirmed",
  skipped: "not needed",
};

const STATE_CLASS: Record<StageState, string> = {
  done: "border-ok bg-ok-surface text-ok-foreground",
  active: "border-info bg-info-surface text-info-foreground",
  waiting: "border-border bg-card text-muted-foreground",
  failed: "border-critical bg-critical-surface text-critical-foreground",
  unknown: "border-attention bg-attention-surface text-attention-foreground",
  skipped: "border-dashed border-border bg-card text-muted-foreground",
};

/**
 * Saved → Built → Published → Applied (DESIGN §6.4; terminology §4): where a change or a bundle
 * is on its way to the edges. A list with a state in words per stage, so it reads without the
 * icons or the colours.
 */
export function RolloutChain({ stages, label = "Delivery to edges", className }: { stages: Stage[]; label?: string; className?: string }) {
  const shown = stages.filter((s) => s.state !== "skipped");
  return (
    <ol aria-label={label} data-slot="rollout" className={cn("flex flex-col gap-2 sm:flex-row sm:items-stretch sm:gap-0", className)}>
      {shown.map((s, i) => {
        const Icon = STATE_ICON[s.state];
        return (
          <li key={s.id} data-stage={s.id} data-state={s.state} className="flex min-w-0 flex-1 items-start gap-2 sm:flex-col sm:gap-1.5">
            <div className="flex items-center sm:w-full">
              <span className={cn("flex size-6 shrink-0 items-center justify-center rounded-full border", STATE_CLASS[s.state])}>
                <Icon className={cn("size-3.5", s.state === "active" && "animate-spin motion-reduce:animate-none")} aria-hidden />
              </span>
              {i < shown.length - 1 && <span aria-hidden className={cn("mx-1.5 hidden h-px flex-1 sm:block", s.state === "done" ? "bg-ok" : "bg-border")} />}
            </div>
            <div className="min-w-0 sm:pr-3">
              <div className="text-body font-medium">
                {ROLLOUT_STAGE[s.id]?.label ?? s.id}
                <span className="sr-only">: {STATE_WORD[s.state]}</span>
              </div>
              {s.detail && <div className="text-small break-words text-muted-foreground">{s.detail}</div>}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

export type EdgeRolloutState = "applied" | "pending" | "failed" | "unconfirmed";

export interface EdgeRollout {
  edge: string;
  name: string;
  state: EdgeRolloutState;
  /** Why it is not on the published version: "Offline, last seen 3 h ago". */
  reason?: React.ReactNode;
  link?: React.ReactNode;
  /** The edge is not connected: it cannot apply anything until it is, and is not "in progress". */
  offline?: boolean;
  /** Core held the target configuration back and did not publish it to this edge. */
  held?: boolean;
  /** Core affirmatively published the target (or a causal successor) to this edge, independent of edge confirmation. */
  published?: boolean;
}

const EDGE_TONE: Record<EdgeRolloutState, Tone> = { applied: "ok", pending: "info", failed: "critical", unconfirmed: "attention" };
const EDGE_WORD: Record<EdgeRolloutState, string> = { applied: "Applied", pending: "Not applied yet", failed: "Failed to apply", unconfirmed: "Not confirmed" };

function edgeStatusTone(e: EdgeRollout): Tone {
  if (e.held) return "critical";
  if (e.offline && e.state !== "applied") return "attention";
  return EDGE_TONE[e.state];
}

function edgeStatusLabel(e: EdgeRollout): string {
  if (e.held) return "Held by core";
  if (e.offline && e.state === "pending") return "Offline, not applied yet";
  return EDGE_WORD[e.state];
}

/**
 * One line per edge: whether it runs the published version, and if not, why. On one edge's own
 * page the lines are the things published to it (its configuration, each bundle): `label` names
 * the list and `empty` says what an empty one means there.
 */
export function EdgeRolloutList({
  edges,
  label = "Edges",
  empty = "No edges are configured, so nothing is applied anywhere yet.",
  className,
}: {
  edges: EdgeRollout[];
  /** The list's accessible name. */
  label?: string;
  /** What to say when there is nothing to list. */
  empty?: string;
  className?: string;
}) {
  if (edges.length === 0) return <p className={cn("text-small text-muted-foreground", className)}>{empty}</p>;
  return (
    <ul className={cn("divide-y rounded-md border text-body", className)} aria-label={label}>
      {edges.map((e) => (
        <li key={e.edge} data-edge={e.edge} data-state={e.state} data-offline={e.offline ? "" : undefined} className="flex flex-wrap items-center gap-x-3 gap-y-0.5 px-3 py-1.5">
          <span className="min-w-0 font-medium break-words">{e.link ?? e.name}</span>
          <StatusText tone={edgeStatusTone(e)}>{edgeStatusLabel(e)}</StatusText>
          {e.reason && <span className="text-small text-muted-foreground">{e.reason}</span>}
        </li>
      ))}
    </ul>
  );
}

/** The "Applied" stage from the edges: done only when every edge confirmed, never inferred. */
export function appliedStage(edges: EdgeRollout[]): Stage {
  const total = edges.length;
  const applied = edges.filter((e) => e.state === "applied").length;
  if (total === 0) return { id: "applied", state: "waiting", detail: "No edges configured" };
  const detail = `On ${applied} of ${total} ${total === 1 ? "edge" : "edges"}`;
  if (applied === total) return { id: "applied", state: "done", detail };
  if (edges.some((e) => e.state === "failed" && !e.held)) return { id: "applied", state: "failed", detail };
  const pending = edges.filter((e) => e.state === "pending");
  // An edge that is connected and has not confirmed is in progress. Offline edges are waited
  // for, which can take days: that is said, not spun.
  if (pending.some((e) => !e.offline)) return { id: "applied", state: "active", detail };
  if (pending.length > 0 && pending.length + applied === total) {
    return { id: "applied", state: "waiting", detail: `${detail}; waiting for ${pending.length} offline ${pending.length === 1 ? "edge" : "edges"}` };
  }
  const held = edges.filter((e) => e.held);
  if (held.length > 0 && held.length + pending.length + applied === total) {
    return { id: "applied", state: "waiting", detail: `${detail}; held by core on ${held.length} ${held.length === 1 ? "edge" : "edges"}` };
  }
  return { id: "applied", state: "unknown", detail };
}
