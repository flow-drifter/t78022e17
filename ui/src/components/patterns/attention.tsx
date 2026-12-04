import * as React from "react";
import { ArrowRightIcon } from "lucide-react";
import type { AlertArea } from "@/lib/terms";
import { ALERT_AREA } from "@/lib/terms";
import { cn } from "@/lib/utils";
import { TimeAgo } from "@/components/patterns/time";
import { TONE_ICON, TONE_SURFACE, TONE_TEXT, type Tone } from "./status";

/**
 * Something that needs a person (DESIGN §6.5; #123). It always says what happened, its effect
 * (whether protection continues, who is affected), what happens next without action, and what
 * the person can do.
 */
export interface AttentionItem {
  /** Stable across refreshes: one item per cause, so repeats group instead of piling up. */
  id: string;
  area: AlertArea;
  tone: Extract<Tone, "attention" | "critical" | "info">;
  title: string;
  /** Who or what is affected, and whether existing protection continues. */
  effect: string;
  /** What Picket does by itself next, and when, if anything. */
  next?: string;
  since?: string | null;
  /** How many occurrences this item groups, when more than one. */
  count?: number;
  /** Where to go to act: rendered as the item's link. */
  action?: { label: string; link: (children: React.ReactNode, className: string) => React.ReactNode };
}

/** An attention item on the page it concerns (an object's summary band) or in a list. */
export function AttentionCallout({ item, actions, className }: { item: Omit<AttentionItem, "id" | "area" | "action"> & Partial<Pick<AttentionItem, "action">>; actions?: React.ReactNode; className?: string }) {
  const Icon = TONE_ICON[item.tone];
  return (
    <div role="status" data-slot="attention" data-tone={item.tone} className={cn("flex gap-3 rounded-lg border p-3 text-body", TONE_SURFACE[item.tone], className)}>
      <Icon className="mt-0.5 size-4 shrink-0" aria-hidden />
      <div className="min-w-0 flex-1 space-y-1">
        <div className="font-semibold">
          {item.title}
          {item.count && item.count > 1 ? <span className="font-normal"> · {item.count} times</span> : null}
        </div>
        <p className="text-foreground">{item.effect}</p>
        {item.next && <p className="text-small text-foreground/80">{item.next}</p>}
        {(actions || item.action) && (
          <div className="flex flex-wrap items-center gap-2 pt-1">
            {actions}
            {item.action?.link(
              <>
                {item.action.label} <ArrowRightIcon className="size-3.5" aria-hidden />
              </>,
              "inline-flex items-center gap-1 font-medium underline underline-offset-2",
            )}
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * The attention list (Overview, the top bar's panel). `state` says how complete it is: an empty
 * list is "nothing needs you" only when every source was read; otherwise it says what is not
 * known (#130: loading or failed sources must not read as healthy). `empty` replaces "Nothing
 * needs your attention." when that would not be true either: something is on its way to an alert.
 */
export function AttentionList({
  items,
  state,
  empty,
  className,
}: {
  items: AttentionItem[];
  state: { complete: boolean; loading: boolean; unknown: string[] };
  empty?: string;
  className?: string;
}) {
  return (
    <div className={cn("space-y-2", className)} data-slot="attention-list">
      {state.unknown.length > 0 && (
        <p role="status" className="rounded-md border border-dashed px-3 py-2 text-small text-muted-foreground">
          Could not check: {state.unknown.join(", ")}. Items from there may be missing.
        </p>
      )}
      {items.length === 0 ? (
        <p className="rounded-md border border-dashed px-3 py-6 text-center text-body text-muted-foreground">
          {state.loading ? "Checking…" : state.complete ? (empty ?? "Nothing needs your attention.") : "Nothing found in what could be checked."}
        </p>
      ) : (
        <ul className="divide-y rounded-lg border bg-card">
          {items.map((it) => {
            const Icon = TONE_ICON[it.tone];
            const body = (
              <>
                <Icon className={cn("mt-0.5 size-4 shrink-0", TONE_TEXT[it.tone])} aria-hidden />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-baseline gap-x-2">
                    <span className="font-medium">{it.title}</span>
                    {it.count && it.count > 1 ? <span className="text-small text-muted-foreground">{it.count} times</span> : null}
                    <span className="text-caption text-muted-foreground">{ALERT_AREA[it.area].label}</span>
                    {it.since && <TimeAgo value={it.since} className="text-caption text-muted-foreground" />}
                  </div>
                  <p className="text-small text-muted-foreground">
                    {it.effect}
                    {it.next ? ` ${it.next}` : ""}
                  </p>
                </div>
                {it.action && <span className="shrink-0 self-center text-small font-medium text-primary">{it.action.label}</span>}
              </>
            );
            return (
              <li key={it.id} data-attention={it.id} data-tone={it.tone}>
                {it.action ? it.action.link(body, "flex gap-3 px-3 py-2.5 text-body hover:bg-accent") : <div className="flex gap-3 px-3 py-2.5 text-body">{body}</div>}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
