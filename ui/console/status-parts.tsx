import { createContext, useContext, useMemo, useState, type ReactNode } from "react";
import { ChevronDown, type LucideIcon } from "lucide-react";
import type { Chart, ChartLine } from "../src/api/types";
import { formatBytes, formatSeconds } from "../src/lib/format";
import { escapeControl } from "../src/lib/text";
import {
  buildQueueDepthHistory,
  type BackgroundQueuesSummary,
  type QueueDepthPoint,
  type QueueHealthRow,
} from "../src/features/status/queues";
import { latestLineValueInIntervals, type CoreResourceSummary, type StepInterval } from "../src/features/status/metrics";
import { describeDelayTiming, type DiskAlertSummary } from "../src/features/status/catalogue";
import { ChartFilters } from "./chart-filters";
import { ChartBars, type ChartPart, type ChartPoint } from "./charts";
import { State, type FactRow } from "./primitives";
import { fmt } from "./routes";
import { useListPage } from "./table";
import { relativeTime, timestamp } from "./time";
import { rangeLabel, tickTime, type TimeSpan } from "./time-span";

export const QUEUE_LANE_KEYS = [
  { id: "Light lane", colour: "blue", bar: "blue-fill" },
  { id: "Heavy lane", colour: "violet", bar: "violet" },
] as const;

const OpenedRows = createContext<Set<string> | null>(null);

/** Keeps the rows a person opened open when data replaces a row's placeholder, which is another element. */
export function StateRows({ children }: Readonly<{ children: ReactNode }>) {
  const [opened] = useState(() => new Set<string>());
  return <OpenedRows value={opened}>{children}</OpenedRows>;
}

/** One part of an object's status in its panel: its state in a line, its facts on request. Open where something is wrong. */
export function StateRow({ title, state, open, children }: Readonly<{ title: string; state: ReactNode; open: boolean; children: ReactNode }>) {
  const opened = useContext(OpenedRows);
  return (
    <details
      className="state-row"
      open={open}
      ref={(row) => {
        // Not through `open`, which must still change when something goes wrong later.
        if (row && opened?.has(title)) row.open = true;
      }}
    >
      <summary
        onClick={(e) => {
          // The click comes before the row opens or closes.
          if (e.currentTarget.closest("details")?.open) opened?.delete(title);
          else opened?.add(title);
        }}
      >
        <span>{title}</span>
        {state}
      </summary>
      {children}
    </details>
  );
}

export function StatusRow({
  icon: Icon,
  title,
  summary,
  defaultOpen,
  children,
}: Readonly<{
  icon: LucideIcon;
  title: string;
  summary: ReactNode;
  defaultOpen?: boolean;
  children: ReactNode;
}>) {
  return (
    <details
      name="diagnostics"
      open={defaultOpen}
      onToggle={(e) => {
        // Another section closes at the same time, which can pull this heading out of sight.
        if (!e.currentTarget.open) return;
        e.currentTarget.scrollIntoView({ block: "nearest" });
        e.currentTarget.querySelector("summary")?.scrollIntoView({ block: "nearest" });
      }}
    >
      <summary>
        <Icon size={17} />
        <strong>{title}</strong>
        <span>{summary}</span>
        <ChevronDown size={15} />
      </summary>
      <div className="diagnostics">{children}</div>
    </details>
  );
}

export function rangeSpanSuffix(range: TimeSpan): string {
  return range.hours ? `${range.hours}h` : "range";
}

export function formatLostCount(lost: number): string {
  if (lost > 0 && lost < 1) return "<1";
  return fmt(Math.round(lost));
}

export function deliveryLineKey(line: ChartLine): string {
  return `${line.name}:${line.edge ?? "core"}:${line.labels.reason ?? ""}`;
}

export function deliveryLineLabel(line: ChartLine, edgeLabel: string): string {
  const reason = (line.labels.reason ?? "dropped").replaceAll("_", " ");
  if (line.name === "log_dropped") {
    return line.edge ? `Core ingest (${edgeLabel}) · ${reason}` : `Core ingest · ${reason}`;
  }
  return `${edgeLabel} · ${reason}`;
}

export function queueTone(row: QueueHealthRow): "red" | "amber" | "gray" | "green" {
  if (row.tone === "critical") return "red";
  if (row.tone === "warning") return "amber";
  if (row.waitingReason !== null) return "gray";
  return "green";
}

function queueCountsText(row: QueueHealthRow): string[] {
  const parts: string[] = [];
  if (row.state !== "sampling" && row.state !== "unavailable") {
    parts.push(`${fmt(row.ready)} ready`);
    if (row.delayed > 0) parts.push(`${fmt(row.delayed)} delayed`);
    if (row.inFlight > 0) parts.push(`${fmt(row.inFlight)} running`);
    if (row.oldestReadyS !== null && row.oldestReadyS > 0) {
      parts.push(`oldest ${formatSeconds(row.oldestReadyS)}`);
    }
  }
  if (row.droppedTotal > 0) parts.push(`${fmt(row.droppedTotal)} dropped`);
  if (!row.sampledAt && row.state === "sampling") {
    parts.push("first sample pending");
  }
  return parts;
}

export function QueueCountsSummary({ row }: Readonly<{ row: QueueHealthRow }>) {
  const parts = queueCountsText(row);
  if (!parts.length && !row.sampledAt) return <>—</>;
  return (
    <>
      {parts.join(" · ")}
      {row.sampledAt && (
        <>
          {parts.length > 0 ? " · " : ""}sampled {relativeTime(row.sampledAt)}
        </>
      )}
    </>
  );
}

function buildQueueLanePoint(p: QueueDepthPoint, selected: readonly string[]): ChartPoint {
  if (!selected.length) {
    const parts: ChartPart[] =
      p.total === null
        ? []
        : [
            ["blue-fill", p.light ?? 0, "Light lane"],
            ["violet", p.heavy ?? 0, "Heavy lane"],
          ];
    return { time: p.time, end: p.end, total: p.total, parts };
  }
  const showLight = selected.includes("Light lane");
  const showHeavy = selected.includes("Heavy lane");
  const missing = (showLight && p.light === null) || (showHeavy && p.heavy === null);
  if (missing) {
    return { time: p.time, end: p.end, total: null, parts: [] };
  }
  const lightVal = showLight ? (p.light ?? 0) : 0;
  const heavyVal = showHeavy ? (p.heavy ?? 0) : 0;
  const parts: ChartPart[] = [];
  if (showLight) parts.push(["blue-fill", lightVal, "Light lane"]);
  if (showHeavy) parts.push(["violet", heavyVal, "Heavy lane"]);
  return { time: p.time, end: p.end, total: lightVal + heavyVal, parts };
}

export function QueueDepthHistory({
  chart,
  intervals,
  range,
  headingPrefix = "Highest sampled",
}: Readonly<{
  chart: Chart | undefined;
  intervals: readonly StepInterval[];
  range: TimeSpan;
  headingPrefix?: string;
}>) {
  const [selected, setSelected] = useState<string[]>([]);
  const history = useMemo(
    () => (chart ? buildQueueDepthHistory(chart, intervals) : null),
    [chart, intervals],
  );
  const tick = tickTime(range);
  if (!history) return <p>No queue readings in this time range.</p>;

  const points = history.points.map((p) => buildQueueLanePoint(p, selected));
  const first = points[0];
  const last = points.at(-1);
  const complete = points.flatMap((p) => (p.total === null ? [] : [p.total]));
  if (!first || !last || !complete.length) return <p>No queue readings in this time range.</p>;

  return (
    <>
      <div className="section-title">
        <strong>
          {headingPrefix} · {fmt(Math.max(...complete))} active
        </strong>
        <small>{rangeLabel(range)}</small>
      </div>
      <ChartFilters
        label="Filter queue lanes"
        className="decision-figures resource-key"
        items={QUEUE_LANE_KEYS}
        selected={selected}
        onChange={setSelected}
      >
        {(name) => (
          <>
            <i className="chart-key" />
            {name}
          </>
        )}
      </ChartFilters>
      {complete.length !== points.length && (
        <p className="amber">
          {last.total === null ? "Stale data" : "Incomplete data"} · Stripes mark missing readings.
        </p>
      )}
      <ChartBars
        empty="No active jobs"
        summary={`Core active jobs (${rangeLabel(range)})`}
        unit="Active jobs"
        points={points}
      />
      <div className="ticks">
        <span>{timestamp(first.time, tick(first.time), { inline: true })}</span>
        <span>{timestamp(last.end ?? range.to, tick(last.end ?? range.to), { inline: true })}</span>
      </div>
    </>
  );
}

export function QueueRowsList({ rows }: Readonly<{ rows: QueueHealthRow[] }>) {
  const { items, pager } = useListPage(rows, "queues", 6);
  if (!rows.length) return null;
  return (
    <div className="status-queues">
      {items.map((row) => (
        <div className="status-queue-row" key={row.id}>
          <div>
            <strong>{escapeControl(row.name)}</strong>
            <div>
              <small>
                <QueueCountsSummary row={row} />
              </small>
            </div>
          </div>
          <State tone={queueTone(row)} attention={row.needsIntervention}>
            {row.statusLabel}
          </State>
          {row.statusHelp && <small className="status-queue-help">{row.statusHelp}</small>}
        </div>
      ))}
      {pager}
    </div>
  );
}

export function buildQueueFacts(
  queueSummary: BackgroundQueuesSummary,
  opts: { historical?: boolean; loading?: ReactNode } = {},
): FactRow[] {
  const suffix = opts.historical ? " (current)" : "";
  // Until the queues are read, a count would read as an empty queue.
  const known = (value: string) => opts.loading ?? value;
  const rows: FactRow[] = [
    { label: `Light lane waiting${suffix}`, value: known(fmt(queueSummary.lightWaiting)) },
    { label: `Light lane running${suffix}`, value: known(fmt(queueSummary.lightInFlight)) },
    { label: `Heavy lane waiting${suffix}`, value: known(fmt(queueSummary.heavyWaiting)) },
    { label: `Heavy worker${suffix}`, value: known(queueSummary.heavyRunning ? "Running" : "Idle") },
  ];
  if (queueSummary.droppedUnavailable) {
    rows.push({ label: "Dropped in range", value: "Unavailable" });
  } else if (queueSummary.droppedTotal > 0) {
    const detail = queueSummary.droppedByReason.map(([, label, count]) => `${label} (${fmt(count)})`).join(", ");
    rows.push({ label: "Dropped in range", value: detail });
  }
  return rows;
}

export function buildStorageFacts(
  coreResources: CoreResourceSummary | null,
  diskAlert: DiskAlertSummary,
  chart: Chart | undefined,
  intervals: readonly StepInterval[],
  /** What to show for the metrics or the threshold until they are read. */
  opts: { historical?: boolean; metricsPending?: ReactNode; thresholdPending?: ReactNode } = {},
): FactRow[] {
  const suffix = opts.historical ? " (at range end)" : "";
  const diskDelayNote = opts.thresholdPending ?? (diskAlert.delay ? describeDelayTiming(diskAlert.delay) : null);
  const reading = (bytes: number | null | undefined) => opts.metricsPending ?? formatBytes(bytes);
  let thresholdText: ReactNode;
  if (opts.thresholdPending) {
    thresholdText = opts.thresholdPending;
  } else if (diskAlert.freeThresholdBytes !== null) {
    thresholdText = `${formatBytes(diskAlert.freeThresholdBytes)} free`;
  } else {
    thresholdText = "Unavailable";
  }

  // Core always reports these three.
  const pendingRows = ["core", "metrics", "logs"].map((db) => ({
    key: `db:${db}`,
    label: `Database · ${db}${suffix}`,
    value: opts.metricsPending,
  }));
  const dbRows: FactRow[] = opts.metricsPending ? pendingRows : (chart?.series ?? [])
    .filter((s) => s.name === "db_bytes")
    .map((s) => {
      const dbName = escapeControl(s.labels.db ?? "Unknown");
      return {
        key: `db:${s.labels.db ?? "unknown"}`,
        label: `Database · ${dbName}${suffix}`,
        value: formatBytes(latestLineValueInIntervals(s, intervals)),
      };
    });

  return [
    { label: `Free space${suffix}`, value: reading(coreResources?.diskFreeBytes) },
    { label: `Disk capacity${suffix}`, value: reading(coreResources?.diskSizeBytes) },
    { label: `Core data directory${suffix}`, value: reading(coreResources?.diskUsedBytes) },
    { label: "Low-disk alert threshold", value: thresholdText },
    ...(diskDelayNote ? [{ label: "Low-disk alert timing", value: diskDelayNote }] : []),
    ...dbRows,
  ];
}
