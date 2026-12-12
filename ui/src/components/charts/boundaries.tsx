import { formatSeconds } from "@/lib/format";

/**
 * A value that gives a chart its meaning (DESIGN §6.7; #123): where an alert condition starts, a
 * configured or physical limit, or a user-defined target. They are three different things and
 * are drawn and worded differently. Core supplies them (API-NEEDS A-2); a plotted crossing is
 * never called an alert.
 */
export interface Boundary {
  kind: "alert_boundary" | "limit" | "target";
  /** What it is: "Low memory alert", "Firewall set size". */
  label: string;
  value: number;
  /** The unhealthy side of an alert boundary. */
  direction?: "above" | "below";
  /** How long the condition must last before the alert is raised (0: at once). */
  delayS?: number;
  /** The alert kind an alert boundary belongs to, to link the open alert when there is one. */
  alertKind?: string;
}

export const BOUNDARY_DASH: Record<Boundary["kind"], string | undefined> = {
  alert_boundary: "6 4",
  limit: undefined,
  target: "2 3",
};

const KIND_WORD: Record<Boundary["kind"], string> = {
  alert_boundary: "Alert boundary",
  limit: "Limit",
  target: "Target",
};

/** A boundary in words: what a screen reader and the legend under the chart say. */
export function boundaryText(b: Boundary, format: (v: number) => string): string {
  const head = `${KIND_WORD[b.kind]}: ${b.label}`;
  if (b.kind !== "alert_boundary") return `${head}, ${format(b.value)}`;
  const side = b.direction ? ` ${b.direction} ${format(b.value)}` : ` at ${format(b.value)}`;
  const delay = b.delayS === undefined ? "" : b.delayS === 0 ? ", alerts at once" : `, alerts after ${formatSeconds(b.delayS)}`;
  return `${head}${side}${delay}`;
}

/** The boundaries of a chart as text under it, with the note that they are today's settings. */
export function BoundaryLegend({ boundaries, format }: { boundaries: Boundary[]; format: (v: number) => string }) {
  if (boundaries.length === 0) return null;
  return (
    <ul className="mt-1.5 space-y-0.5 text-caption text-muted-foreground" data-slot="chart-boundaries" aria-label="Reference values">
      {boundaries.map((b) => (
        <li key={`${b.kind}:${b.label}`} className="flex items-center gap-1.5">
          <svg width="18" height="6" aria-hidden className="shrink-0">
            <line x1="0" y1="3" x2="18" y2="3" stroke="var(--chart-boundary)" strokeWidth="1.5" strokeDasharray={BOUNDARY_DASH[b.kind]} />
          </svg>
          <span>{boundaryText(b, format)}</span>
        </li>
      ))}
      <li>Reference values are from the current settings, even where the chart shows the past.</li>
    </ul>
  );
}
