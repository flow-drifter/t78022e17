import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { useMemo, useState, type ReactNode } from "react";
import { ChevronDown, Cpu, HardDrive, ListChecks, ScrollText, TriangleExclamationPoint, type LucideIcon } from "lucide-react";
import type { Chart } from "../src/api/schema";
import { formatBytes, formatSeconds } from "../src/lib/format";
import { describeDelayTiming, diskAlertSummary, type DiskAlertSummary } from "../src/features/status/catalogue";
import {
  buildCoreResources,
  chartIntervals,
  latestLineValueInIntervals,
  type CoreResourceSummary,
} from "../src/features/status/metrics";
import {
  buildQueueDepthHistory,
  summarizeBackgroundQueues,
  type BackgroundQueuesSummary,
  type QueueHealthRow,
} from "../src/features/status/queues";
import { fmt, rangeLabel, tickTime, type Data, type Go, type Session, type TimeSpan } from "./model";
import { delivery } from "./delivery";
import { CorePerformance } from "./performance";
import { AlertLink, ChartBars, FactList, Note, SettingLabel, State, type FactRow } from "./shared";
import { ChartFilters } from "./chart-filters";
import { useListPage } from "./table";

function StatusRow({
  icon: Icon,
  title,
  summary,
  children,
}: Readonly<{
  icon: LucideIcon;
  title: string;
  summary: ReactNode;
  children: ReactNode;
}>) {
  return (
    <details name="diagnostics">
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

function size(bytes?: number | null) {
  if (bytes == null) return "—";
  if (bytes >= 2 ** 30) return (bytes / 2 ** 30).toFixed(1) + " GiB";
  return `${Math.round(bytes / 2 ** 20)} MiB`;
}

const laneKeys = [
  { id: "Light lane (active)", colour: "blue", bar: "blue-fill" },
  { id: "Heavy lane (waiting)", colour: "violet", bar: "violet" },
] as const;

function queueTone(row: QueueHealthRow): "red" | "amber" | "gray" | "green" {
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

function QueueCountsSummary({ row }: Readonly<{ row: QueueHealthRow }>) {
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

function rangeSpanSuffix(range: TimeSpan): string {
  return range.hours ? `${range.hours}h` : "range";
}

// Lane depths already cover the scheduler (light = active admitted work, heavy = waiting jobs).
// Adding individual sub-queues would count work twice.
function JobHistory({
  chart,
  intervals,
  range,
}: Readonly<{
  chart: Chart;
  intervals: { time: number; end: number }[];
  range: TimeSpan;
}>) {
  const [selected, setSelected] = useState<string[]>([]);
  const history = useMemo(() => buildQueueDepthHistory(chart, intervals), [chart, intervals]);
  const tick = tickTime(range);
  const points = history.points.map((p) => {
    if (!selected.length) {
      return {
        time: p.time,
        end: p.end,
        total: p.total,
        parts:
          p.total === null
            ? []
            : [
                ["blue-fill", p.light ?? 0, "Light lane (active)"] as [string, number, string],
                ["violet", p.heavy ?? 0, "Heavy lane (waiting)"] as [string, number, string],
              ],
      };
    }
    const showLight = selected.includes("Light lane (active)");
    const showHeavy = selected.includes("Heavy lane (waiting)");
    const light = showLight ? p.light : 0;
    const heavy = showHeavy ? p.heavy : 0;
    const missing = (showLight && p.light === null) || (showHeavy && p.heavy === null);
    const total = missing ? null : (light ?? 0) + (heavy ?? 0);
    return {
      time: p.time,
      end: p.end,
      total,
      parts:
        total === null
          ? []
          : [
              ...(showLight ? [["blue-fill", p.light ?? 0, "Light lane (active)"] as [string, number, string]] : []),
              ...(showHeavy ? [["violet", p.heavy ?? 0, "Heavy lane (waiting)"] as [string, number, string]] : []),
            ],
    };
  });
  const first = points[0];
  const last = points.at(-1);
  const complete = points.flatMap((p) => (p.total === null ? [] : [p.total]));
  if (!first || !last || !complete.length) return <p>No queue readings in this time range.</p>;
  return (
    <>
      <div className="section-title">
        <strong>Peak · {fmt(Math.max(...complete))} active/waiting</strong>
        <small>{rangeLabel(range)}</small>
      </div>
      <ChartFilters
        label="Filter queue lanes"
        className="decision-figures resource-key"
        items={laneKeys}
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
        empty="No queued jobs"
        summary={`Core queue depth (${rangeLabel(range)})`}
        unit="Queue depth"
        points={points}
      />
      <div className="ticks">
        <span>{timestamp(first.time, tick(first.time))}</span>
        <span>{timestamp(last.end, tick(last.end))}</span>
      </div>
    </>
  );
}

function QueueRowsList({ rows }: Readonly<{ rows: QueueHealthRow[] }>) {
  const { items, pager } = useListPage(rows, "queues", 6);
  if (!rows.length) return null;
  return (
    <div className="status-queues">
      {items.map((row) => (
        <div className="status-queue-row" key={row.id}>
          <div>
            <strong>{row.name}</strong>
            <div>
              <small>
                <QueueCountsSummary row={row} />
              </small>
            </div>
          </div>
          <State tone={queueTone(row)} attention={row.needsIntervention}>
            {row.statusLabel}
          </State>
        </div>
      ))}
      {pager}
    </div>
  );
}

function DeliveryStatusRow({
  deliveryResult,
  data,
  range,
}: Readonly<{
  deliveryResult: ReturnType<typeof delivery>;
  data: Data;
  range: TimeSpan;
}>) {
  const { points, lines, last, gap, lost } = deliveryResult;
  const suffix = rangeSpanSuffix(range);
  const windowText = rangeLabel(range);
  const tick = tickTime(range);

  let summary: ReactNode = `No losses in ${suffix}`;
  if (gap) {
    summary = <span className="amber">{gap}</span>;
  } else if (lost) {
    summary = (
      <b>
        <TriangleExclamationPoint size={14} />
        {fmt(lost)} lost in {suffix}
      </b>
    );
  }

  return (
    <StatusRow icon={ScrollText} title="Query log delivery" summary={summary}>
      {gap && (
        <p>
          {last ? (
            <>Last complete interval ended {timestamp(last.end)}. Stripes mark missing readings.</>
          ) : (
            "No complete readings in this time range."
          )}
        </p>
      )}
      <FactList
        rows={lines.map(({ line, total }) => ({
          label:
            (data.edges.find((e) => e.id === line.edge)?.name ?? line.edge ?? "Core") +
            " · " +
            (line.labels.reason ?? "dropped").replaceAll("_", " "),
          value: total === null ? "—" : fmt(total),
        }))}
      />
      {last && lost !== 0 && (
        <>
          <ChartBars
            summary={`Lost query records (${windowText})`}
            unit="Records lost"
            points={points.map((p) => ({ ...p, parts: p.total === null ? [] : [["gold", p.total, "Lost"]] }))}
          />
          <div className="ticks">
            <span>{timestamp(required(points[0], "first point").time, tick(required(points[0], "first point").time))}</span>
            <span>{timestamp(required(points.at(-1), "last point").end, tick(required(points.at(-1), "last point").end))}</span>
          </div>
        </>
      )}
    </StatusRow>
  );
}

function BackgroundJobsStatusRow({
  queueSummary,
  chart,
  intervals,
  range,
  data,
  go,
}: Readonly<{
  queueSummary: BackgroundQueuesSummary;
  chart: Chart;
  intervals: { time: number; end: number }[];
  range: TimeSpan;
  data: Data;
  go?: Go;
}>) {
  const needsAttention = queueSummary.attentionRows.length > 0 || queueSummary.relatedAlerts.length > 0;
  const rows: FactRow[] = [
    { label: "Light lane waiting", value: fmt(queueSummary.lightWaiting) },
    { label: "Light lane running", value: fmt(queueSummary.lightInFlight) },
    { label: "Heavy lane waiting", value: fmt(queueSummary.heavyWaiting) },
    { label: "Heavy worker", value: queueSummary.heavyRunning ? "Running" : "Idle" },
  ];
  if (queueSummary.droppedUnavailable) {
    rows.push({ label: "Dropped in range", value: "Unavailable" });
  } else if (queueSummary.droppedTotal > 0) {
    const detail = queueSummary.droppedByReason.map(([, label, count]) => `${label} (${fmt(count)})`).join(", ");
    rows.push({ label: "Dropped in range", value: detail });
  }

  const summary: ReactNode = needsAttention ? (
    <State attention tone={queueSummary.tone === "critical" ? "red" : "amber"}>
      {fmt(queueSummary.waitingNow)} waiting · Needs attention
    </State>
  ) : (
    `${fmt(queueSummary.waitingNow)} waiting`
  );

  return (
    <StatusRow icon={ListChecks} title="Background jobs" summary={summary}>
      <FactList rows={rows} />
      {needsAttention && (
        <div className="status-alerts">
          {queueSummary.relatedAlerts.map((alert) => {
            const full = data.alerts.find((a) => a.id === alert.id);
            return (
              <Note
                key={String(alert.id)}
                severity={alert.severity === "critical" ? "critical" : "warning"}
                title={alert.title ?? alert.name ?? alert.kind}
                action={full && go ? <AlertLink alert={full} go={go} /> : undefined}
              >
                <p>Sustained background queue issue reported by Core.</p>
              </Note>
            );
          })}
          {queueSummary.attentionRows
            .filter((row) => row.alerts.length === 0)
            .map((row) => (
              <Note
                key={row.id}
                severity={row.tone === "critical" ? "critical" : "warning"}
                title={`${row.name} · ${row.statusLabel}`}
              >
                <p>{row.interventionReasons.join(" · ")}</p>
              </Note>
            ))}
        </div>
      )}
      <JobHistory chart={chart} intervals={intervals} range={range} />
      <QueueRowsList rows={queueSummary.rows} />
    </StatusRow>
  );
}

function StorageStatusRow({
  coreResources,
  diskAlert,
  chart,
  intervals,
  data,
  go,
}: Readonly<{
  coreResources: CoreResourceSummary;
  diskAlert: DiskAlertSummary;
  chart: Chart;
  intervals: { time: number; end: number }[];
  data: Data;
  go?: Go;
}>) {
  const evidenceAlert = data.alerts.find((a) => a.kind === "alert_evidence_full" && a.state === "open");
  const diskDelayNote = diskAlert.delay ? describeDelayTiming(diskAlert.delay) : null;
  const thresholdText =
    diskAlert.freeThresholdBytes !== null ? `${size(diskAlert.freeThresholdBytes)} free` : "Unavailable";
  const summary: ReactNode = diskAlert.openAlert ? (
    <State attention tone={diskAlert.openAlert.severity === "critical" ? "red" : "amber"}>
      {size(coreResources.diskFreeBytes)} free · Low disk
    </State>
  ) : (
    size(coreResources.diskFreeBytes) + " free"
  );

  const rows: FactRow[] = [
    { label: "Free space", value: size(coreResources.diskFreeBytes) },
    { label: "Disk capacity", value: size(coreResources.diskSizeBytes) },
    { label: "Core data directory", value: size(coreResources.diskUsedBytes) },
    { label: "Low-disk alert threshold", value: thresholdText },
    ...(diskDelayNote ? [{ label: "Low-disk alert timing", value: diskDelayNote }] : []),
    ...chart.series
      .filter((s) => s.name === "db_bytes")
      .map((s) => ({
        label: "Database · " + (s.labels.db ?? "Unknown"),
        value: size(latestLineValueInIntervals(s, intervals)),
      })),
  ];

  return (
    <StatusRow icon={HardDrive} title="Storage" summary={summary}>
      {diskAlert.openAlert && (
        <div className="status-alerts">
          <Note
            severity={diskAlert.openAlert.severity === "critical" ? "critical" : "warning"}
            title={diskAlert.openAlert.title ?? diskAlert.openAlert.name ?? "Core disk space low"}
            action={
              go ? (
                <AlertLink
                  alert={data.alerts.find((a) => a.id === diskAlert.openAlert?.id)}
                  go={go}
                />
              ) : undefined
            }
          >
            <p>Free space on Core’s data filesystem crossed the low-disk alert threshold.</p>
          </Note>
        </div>
      )}
      {evidenceAlert && (
        <div className="status-alerts">
          <Note
            severity={evidenceAlert.severity === "critical" ? "critical" : "warning"}
            title={evidenceAlert.name}
            action={go ? <AlertLink alert={evidenceAlert} go={go} /> : undefined}
          >
            <p>Alert evidence storage reached its configured limit.</p>
          </Note>
        </div>
      )}
      <FactList rows={rows} />
    </StatusRow>
  );
}

// Keep the high-volume metrics request local to this page.
export function SystemStatus({
  demo,
  data,
  range,
  go,
}: Readonly<{
  demo: Session;
  data: Data;
  range: TimeSpan;
  go?: Go;
}>) {
  const { core, jobs, chart, queues, alertKinds } = useMemo(
    () => demo.systemStatus(range),
    [demo, range],
  );
  const intervals = useMemo(
    () => chartIntervals(chart, range, { completedOnly: true, now: Math.min(Date.now(), range.to) }),
    [chart, range],
  );
  const deliveryResult = useMemo(
    () => delivery(chart, Date.now(), intervals),
    [chart, intervals],
  );
  const coreResources = useMemo(
    () => buildCoreResources(chart, intervals),
    [chart, intervals],
  );
  const diskAlert = useMemo(
    () => diskAlertSummary(alertKinds, data.alerts, coreResources.diskSizeBytes),
    [alertKinds, data.alerts, coreResources.diskSizeBytes],
  );
  const queueSummary = useMemo(
    () => summarizeBackgroundQueues(queues, jobs, data.alerts),
    [queues, jobs, data.alerts],
  );

  const coreFacts: FactRow[] = [
    ...(core.started_at ? [{ label: "Started", value: relativeTime(core.started_at) }] : []),
    ...(coreResources.cpuCount !== null ? [{ label: "Processor cores", value: fmt(coreResources.cpuCount) }] : []),
    ...(coreResources.containerMemLimitBytes !== null
      ? [{ label: "Container memory limit", value: formatBytes(coreResources.containerMemLimitBytes) }]
      : []),
  ];

  return (
    <div className="system-status">
      <div>
        <StatusRow icon={Cpu} title="Picket Core" summary={"v" + core.version}>
          <FactList rows={coreFacts} />
          <div className="section-title">
            <strong>
              <SettingLabel
                label="Resource usage"
                help="Select Picket Core or Other to isolate its share across all three charts. CPU is a share of all cores. Core memory is resident memory and disk usage estimates the size of Core’s data directory. Grey bars show totals without a breakdown."
              />
            </strong>
            <small>{rangeLabel(range)}</small>
          </div>
          <CorePerformance summary={coreResources} diskAlert={diskAlert} range={range} />
        </StatusRow>
        <DeliveryStatusRow deliveryResult={deliveryResult} data={data} range={range} />
        <BackgroundJobsStatusRow
          queueSummary={queueSummary}
          chart={chart}
          intervals={intervals}
          range={range}
          data={data}
          go={go}
        />
        <StorageStatusRow
          coreResources={coreResources}
          diskAlert={diskAlert}
          chart={chart}
          intervals={intervals}
          data={data}
          go={go}
        />
      </div>
    </div>
  );
}
