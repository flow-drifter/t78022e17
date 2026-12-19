import { useMemo, useState, type ReactNode } from "react";
import {
  ArrowUpRight,
  Bell,
  ChevronDown,
  Cpu,
  HardDrive,
  ListChecks,
  ScrollText,
  TriangleExclamationPoint,
  type LucideIcon,
} from "lucide-react";
import { useAlertKinds, useOpenAlerts } from "@/api/queries/alerts";
import { useJobs } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useMetricsRange, useQueues } from "@/api/queries/metrics";
import type { Alert, Chart, EdgeView } from "@/api/types";
import {
  delayRowsFromCatalogue,
  describeDelayTiming,
  diskAlertSummary,
  type CatalogueDelayRow,
  type DiskAlertSummary,
} from "@/features/status/catalogue";
import {
  buildCoreResources,
  chartIntervals,
  CORE_STATUS_SERIES,
  latestLineValueInIntervals,
  metricsRangeParams,
  summarizeLogDelivery,
  type CoreResourceSummary,
  type LogDeliverySummary,
  type StepInterval,
} from "@/features/status/metrics";
import {
  buildQueueDepthHistory,
  summarizeBackgroundQueues,
  type BackgroundQueuesSummary,
  type QueueHealthRow,
} from "@/features/status/queues";
import { formatBytes, formatSeconds } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { ChartFilters } from "../../console/chart-filters";
import { ChartBars } from "../../console/charts";
import { FactList, Note, SettingLabel, State, type FactRow } from "../../console/primitives";
import { CorePerformance } from "../../console/resource-charts";
import { fmt, type Go } from "../../console/routes";
import { useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { isHistoricalRange, rangeLabel, tickTime, type TimeSpan } from "../../console/time-span";
import { useLiveSession } from "./provider";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";

function StatusRow({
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
    <details name="diagnostics" open={defaultOpen}>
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

function size(bytes?: number | null): string {
  if (bytes == null) return "—";
  if (bytes >= 2 ** 30) return (bytes / 2 ** 30).toFixed(1) + " GiB";
  return `${Math.round(bytes / 2 ** 20)} MiB`;
}

function LiveAlertLink({ id, title, go }: Readonly<{ id: number | string; title?: string; go: Go }>) {
  return (
    <a className="text-link" title={title ? escapeControl(title) : undefined} {...go.link("alerts", String(id))}>
      Open alert <ArrowUpRight aria-hidden size={14} />
    </a>
  );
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

function buildQueueLanePoint(
  p: { time: number; end: number; light: number | null; heavy: number | null; total: number | null },
  selected: readonly string[],
) {
  if (!selected.length) {
    const parts: [string, number, string][] =
      p.total === null
        ? []
        : [
            ["blue-fill", p.light ?? 0, "Light lane (active)"],
            ["violet", p.heavy ?? 0, "Heavy lane (waiting)"],
          ];
    return { time: p.time, end: p.end, total: p.total, parts };
  }
  const showLight = selected.includes("Light lane (active)");
  const showHeavy = selected.includes("Heavy lane (waiting)");
  const missing = (showLight && p.light === null) || (showHeavy && p.heavy === null);
  const total = missing ? null : (showLight ? (p.light ?? 0) : 0) + (showHeavy ? (p.heavy ?? 0) : 0);
  const parts: [string, number, string][] = [];
  if (total !== null) {
    if (showLight) parts.push(["blue-fill", p.light ?? 0, "Light lane (active)"]);
    if (showHeavy) parts.push(["violet", p.heavy ?? 0, "Heavy lane (waiting)"]);
  }
  return { time: p.time, end: p.end, total, parts };
}

function LiveJobHistory({
  chart,
  intervals,
  range,
}: Readonly<{
  chart: Chart | undefined;
  intervals: StepInterval[];
  range: TimeSpan;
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
        <strong>Highest sampled · {fmt(Math.max(...complete))} active/waiting</strong>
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
        </div>
      ))}
      {pager}
    </div>
  );
}

function edgeDisplayName(edges: readonly EdgeView[], edgeId: string | null | undefined): string {
  if (!edgeId) return "Core";
  const found = edges.find((e) => e.id === edgeId);
  return escapeControl(found?.name || edgeId);
}

function LiveDeliveryRow({
  deliveryResult,
  edges,
  range,
  loading,
  error,
  onRetry,
  onResetRange,
}: Readonly<{
  deliveryResult: LogDeliverySummary | null;
  edges: readonly EdgeView[];
  range: TimeSpan;
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  onResetRange: (next: TimeSpan) => void;
}>) {
  const suffix = rangeSpanSuffix(range);
  const windowText = rangeLabel(range);
  const tick = tickTime(range);

  let summary: ReactNode = loading ? "Loading…" : `No losses in ${suffix}`;
  if (error) {
    summary = <span className="amber">Unavailable</span>;
  } else if (deliveryResult?.gap) {
    summary = <span className="amber">{deliveryResult.gap}</span>;
  } else if (deliveryResult?.lost) {
    summary = (
      <b>
        <TriangleExclamationPoint size={14} />
        {fmt(deliveryResult.lost)} lost in {suffix}
      </b>
    );
  }

  const missingNames = (deliveryResult?.missingEdgeIds ?? []).map((id) => edgeDisplayName(edges, id));
  const firstPoint = deliveryResult?.points[0];
  const lastPoint = deliveryResult?.points.at(-1);

  let body: ReactNode;
  if (error) {
    body = (
      <RangeErrorNote
        error={error}
        title="Could not load query log delivery"
        onRetry={onRetry}
        onResetRange={onResetRange}
      />
    );
  } else if (loading || !deliveryResult) {
    body = <p>Loading query log delivery metrics…</p>;
  } else {
    body = (
      <>
        {deliveryResult.gap && (
          <p>
            {deliveryResult.last ? (
              <>Last complete interval ended {timestamp(deliveryResult.last.end)}. Stripes mark missing readings.</>
            ) : (
              "No complete readings in this time range."
            )}
          </p>
        )}
        {missingNames.length > 0 && (
          <p className="amber">Missing heartbeat readings from: {missingNames.join(", ")}.</p>
        )}
        {deliveryResult.lines.length > 0 ? (
          <FactList
            rows={deliveryResult.lines.map(({ line, total }) => ({
              label:
                edgeDisplayName(edges, line.edge) +
                " · " +
                (line.labels.reason ?? "dropped").replaceAll("_", " "),
              value: total === null ? "—" : fmt(total),
            }))}
          />
        ) : (
          !deliveryResult.gap && <p>No dropped query log records reported in this range.</p>
        )}
        {deliveryResult.last && deliveryResult.lost !== 0 && firstPoint && lastPoint && (
          <>
            <ChartBars
              summary={`Lost query records (${windowText})`}
              unit="Records lost"
              points={deliveryResult.points.map((p) => ({
                ...p,
                parts: p.total === null ? [] : [["gold", p.total, "Lost"]],
              }))}
            />
            <div className="ticks">
              <span>{timestamp(firstPoint.time, tick(firstPoint.time))}</span>
              <span>{timestamp(lastPoint.end, tick(lastPoint.end))}</span>
            </div>
          </>
        )}
      </>
    );
  }

  return (
    <StatusRow icon={ScrollText} title="Query log delivery" summary={summary}>
      {body}
    </StatusRow>
  );
}

function LiveBackgroundJobsRow({
  queueSummary,
  chart,
  intervals,
  range,
  historical,
  go,
  queuesLoading,
  queuesError,
  onRetryQueues,
  metricsError,
  onRetryMetrics,
  onResetRange,
}: Readonly<{
  queueSummary: BackgroundQueuesSummary;
  chart: Chart | undefined;
  intervals: StepInterval[];
  range: TimeSpan;
  historical: boolean;
  go: Go;
  queuesLoading: boolean;
  queuesError: unknown;
  onRetryQueues: () => void;
  metricsError: unknown;
  onRetryMetrics: () => void;
  onResetRange: (next: TimeSpan) => void;
}>) {
  const needsAttention = queueSummary.attentionRows.length > 0 || queueSummary.relatedAlerts.length > 0;
  const rows: FactRow[] = [
    { label: historical ? "Light lane waiting (current)" : "Light lane waiting", value: fmt(queueSummary.lightWaiting) },
    { label: historical ? "Light lane running (current)" : "Light lane running", value: fmt(queueSummary.lightInFlight) },
    { label: historical ? "Heavy lane waiting (current)" : "Heavy lane waiting", value: fmt(queueSummary.heavyWaiting) },
    {
      label: historical ? "Heavy worker (current)" : "Heavy worker",
      value: queueSummary.heavyRunning ? "Running" : "Idle",
    },
  ];
  if (queueSummary.droppedUnavailable) {
    rows.push({ label: "Dropped in range", value: "Unavailable" });
  } else if (queueSummary.droppedTotal > 0) {
    const detail = queueSummary.droppedByReason.map(([, label, count]) => `${label} (${fmt(count)})`).join(", ");
    rows.push({ label: "Dropped in range", value: detail });
  }

  let summary: ReactNode;
  if (queuesError) {
    summary = <span className="amber">Unavailable</span>;
  } else if (queuesLoading) {
    summary = "Loading…";
  } else if (needsAttention) {
    summary = (
      <State attention tone={queueSummary.tone === "critical" ? "red" : "amber"}>
        {fmt(queueSummary.waitingNow)} waiting · Needs attention
      </State>
    );
  } else {
    summary = `${fmt(queueSummary.waitingNow)} waiting`;
  }

  return (
    <StatusRow icon={ListChecks} title="Background jobs" summary={summary}>
      {historical && (
        <Note title="Viewing historical range">
          <p>
            Queue depths and drop counts reflect the selected range. Live queue status and waiting counts below show
            current Core state.
          </p>
        </Note>
      )}
      {queuesError ? (
        <RangeErrorNote
          error={queuesError}
          title="Could not load background queues"
          onRetry={onRetryQueues}
          onResetRange={onResetRange}
        />
      ) : (
        <>
          <FactList rows={rows} />
          {needsAttention && (
            <div className="status-alerts">
              {queueSummary.relatedAlerts.map((alert) => (
                <Note
                  key={String(alert.id)}
                  severity={alert.severity === "critical" ? "critical" : "warning"}
                  title={escapeControl(alert.title ?? alert.name ?? alert.kind)}
                  action={<LiveAlertLink id={alert.id} title={alert.title ?? alert.name} go={go} />}
                >
                  <p>Sustained background queue issue reported by Core.</p>
                </Note>
              ))}
              {queueSummary.attentionRows
                .filter((row) => row.alerts.length === 0)
                .map((row) => (
                  <Note
                    key={row.id}
                    severity={row.tone === "critical" ? "critical" : "warning"}
                    title={`${escapeControl(row.name)} · ${row.statusLabel}`}
                  >
                    <p>{row.interventionReasons.join(" · ")}</p>
                  </Note>
                ))}
            </div>
          )}
        </>
      )}
      {metricsError ? (
        <RangeErrorNote
          error={metricsError}
          title="Could not load queue depth history"
          onRetry={onRetryMetrics}
          onResetRange={onResetRange}
        />
      ) : (
        <LiveJobHistory chart={chart} intervals={intervals} range={range} />
      )}
      {!queuesError && <QueueRowsList rows={queueSummary.rows} />}
    </StatusRow>
  );
}

function LiveStorageRow({
  coreResources,
  diskAlert,
  chart,
  intervals,
  openAlerts,
  go,
  metricsError,
  onRetryMetrics,
  onResetRange,
}: Readonly<{
  coreResources: CoreResourceSummary | null;
  diskAlert: DiskAlertSummary;
  chart: Chart | undefined;
  intervals: StepInterval[];
  openAlerts: readonly Alert[];
  go: Go;
  metricsError: unknown;
  onRetryMetrics: () => void;
  onResetRange: (next: TimeSpan) => void;
}>) {
  const evidenceAlert = openAlerts.find((a) => a.kind === "alert_evidence_full" && a.state === "open");
  const diskDelayNote = diskAlert.delay ? describeDelayTiming(diskAlert.delay) : null;
  const thresholdText =
    diskAlert.freeThresholdBytes !== null ? `${size(diskAlert.freeThresholdBytes)} free` : "Unavailable";
  const freeText = size(coreResources?.diskFreeBytes);

  const summary: ReactNode = diskAlert.openAlert ? (
    <State attention tone={diskAlert.openAlert.severity === "critical" ? "red" : "amber"}>
      {freeText} free · Low disk
    </State>
  ) : (
    freeText + " free"
  );

  const dbRows: FactRow[] = (chart?.series ?? [])
    .filter((s) => s.name === "db_bytes")
    .map((s) => ({
      label: "Database · " + escapeControl(s.labels.db ?? "Unknown"),
      value: size(latestLineValueInIntervals(s, intervals)),
    }));

  const rows: FactRow[] = [
    { label: "Free space", value: size(coreResources?.diskFreeBytes) },
    { label: "Disk capacity", value: size(coreResources?.diskSizeBytes) },
    { label: "Core data directory", value: size(coreResources?.diskUsedBytes) },
    { label: "Low-disk alert threshold", value: thresholdText },
    ...(diskDelayNote ? [{ label: "Low-disk alert timing", value: diskDelayNote }] : []),
    ...dbRows,
  ];

  return (
    <StatusRow icon={HardDrive} title="Storage" summary={summary}>
      {diskAlert.openAlert && (
        <div className="status-alerts">
          <Note
            severity={diskAlert.openAlert.severity === "critical" ? "critical" : "warning"}
            title={escapeControl(diskAlert.openAlert.title ?? diskAlert.openAlert.name ?? "Core disk space low")}
            action={<LiveAlertLink id={diskAlert.openAlert.id} title={diskAlert.openAlert.title} go={go} />}
          >
            <p>Free space on Core’s data filesystem crossed the low-disk alert threshold.</p>
          </Note>
        </div>
      )}
      {evidenceAlert && (
        <div className="status-alerts">
          <Note
            severity={evidenceAlert.severity === "critical" ? "critical" : "warning"}
            title={escapeControl(evidenceAlert.title)}
            action={<LiveAlertLink id={evidenceAlert.id} title={evidenceAlert.title} go={go} />}
          >
            <p>Alert evidence storage reached its configured limit.</p>
          </Note>
        </div>
      )}
      {metricsError && !coreResources ? (
        <RangeErrorNote
          error={metricsError}
          title="Could not load storage metrics"
          onRetry={onRetryMetrics}
          onResetRange={onResetRange}
        />
      ) : (
        <FactList rows={rows} />
      )}
    </StatusRow>
  );
}

function formatDelaySeconds(seconds: number | null, immediateLabel: string, fallback: string): string {
  if (seconds === null) return fallback;
  if (seconds === 0) return immediateLabel;
  return formatSeconds(seconds);
}

function delayRowSummaryValue(row: CatalogueDelayRow): string {
  const effective = formatDelaySeconds(row.effectiveS, "Immediate", "—");
  if (!row.overridden) return `${effective} (default)`;
  const def = formatDelaySeconds(row.defaultS, "immediate", "");
  return def ? `${effective} (override · default ${def})` : `${effective} (override)`;
}

function LiveCatalogueThresholdsRow({
  delays,
  diskAlert,
  loading,
  error,
  onRetry,
}: Readonly<{
  delays: CatalogueDelayRow[];
  diskAlert: DiskAlertSummary;
  loading: boolean;
  error: unknown;
  onRetry: () => void;
}>) {
  const overrideCount = delays.filter((d) => d.overridden).length;
  const thresholdLabel =
    diskAlert.freeThresholdBytes !== null
      ? `Low-disk ${formatBytes(diskAlert.freeThresholdBytes)} free`
      : "Low-disk threshold unavailable";

  let summary: ReactNode;
  if (error) summary = <span className="amber">Unavailable</span>;
  else if (loading) summary = "Loading…";
  else if (overrideCount > 0) summary = `${fmt(overrideCount)} override${overrideCount === 1 ? "" : "s"} · ${thresholdLabel}`;
  else summary = `Defaults · ${thresholdLabel}`;

  const { items, pager } = useListPage(delays, "alert delays", 8);

  let body: ReactNode;
  if (error) {
    body = <RangeErrorNote error={error} title="Could not load alert catalogue" onRetry={onRetry} />;
  } else if (loading) {
    body = <p>Loading alert catalogue…</p>;
  } else {
    body = (
      <>
        <FactList
          rows={[
            {
              label: "Core low-disk threshold",
              value:
                diskAlert.freeThresholdBytes !== null
                  ? `${formatBytes(diskAlert.freeThresholdBytes)} free`
                  : "Unavailable",
            },
            ...(diskAlert.source ? [{ label: "Threshold source", value: escapeControl(diskAlert.source) }] : []),
          ]}
        />
        {items.length > 0 && (
          <>
            <FactList
              rows={items.map((row) => ({
                label: escapeControl(row.title),
                value: delayRowSummaryValue(row),
              }))}
            />
            {pager}
          </>
        )}
      </>
    );
  }

  return (
    <StatusRow icon={Bell} title="Alert thresholds & delays" summary={summary}>
      {body}
    </StatusRow>
  );
}

export function LiveSystemStatus({
  range,
  onRangeChange,
  go,
}: Readonly<{
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const { identity } = useLiveSession();
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const historical = isHistoricalRange(range);

  const metricsQuery = useMetricsRange(CORE_STATUS_SERIES, rangeParams, "each");
  const queuesQuery = useQueues(rangeParams);
  const jobsQuery = useJobs();
  const alertKindsQuery = useAlertKinds();
  const openAlertsQuery = useOpenAlerts();
  const edgesQuery = useEdges();

  const chart = metricsQuery.data;
  const openAlerts = useMemo(() => openAlertsQuery.data ?? [], [openAlertsQuery.data]);
  const edges = useMemo(() => edgesQuery.data ?? [], [edgesQuery.data]);

  const intervals = useMemo(
    () => (chart ? chartIntervals(chart, range, { completedOnly: true, now: range.to }) : []),
    [chart, range],
  );
  const coreResources = useMemo(
    () => (chart ? buildCoreResources(chart, intervals) : null),
    [chart, intervals],
  );
  const deliveryResult = useMemo(() => {
    if (!chart) return null;
    const edgeIds = edges.map((e) => e.id ?? "").filter(Boolean);
    return summarizeLogDelivery(chart, intervals, edgeIds);
  }, [chart, intervals, edges]);

  const diskAlert = useMemo(
    () => diskAlertSummary(alertKindsQuery.data, openAlerts, coreResources?.diskSizeBytes ?? null),
    [alertKindsQuery.data, openAlerts, coreResources?.diskSizeBytes],
  );
  const catalogueDelays = useMemo(
    () => delayRowsFromCatalogue(alertKindsQuery.data),
    [alertKindsQuery.data],
  );
  const queueSummary = useMemo(
    () => summarizeBackgroundQueues(queuesQuery.data, jobsQuery.data, openAlerts),
    [queuesQuery.data, jobsQuery.data, openAlerts],
  );

  const coreFacts: FactRow[] = [
    ...(identity?.started_at ? [{ label: "Started", value: relativeTime(identity.started_at) }] : []),
    ...(coreResources?.cpuCount != null ? [{ label: "Processor cores", value: fmt(coreResources.cpuCount) }] : []),
    ...(coreResources?.coreRssBytes != null
      ? [{ label: "Core resident memory", value: formatBytes(coreResources.coreRssBytes) }]
      : []),
    ...(coreResources?.containerMemLimitBytes != null
      ? [{ label: "Container memory limit", value: formatBytes(coreResources.containerMemLimitBytes) }]
      : []),
  ];

  const versionSummary = identity?.version ? `v${escapeControl(identity.version)}` : "Picket Core";

  let coreResourceBody: ReactNode;
  if (metricsQuery.error) {
    coreResourceBody = (
      <RangeErrorNote
        error={metricsQuery.error}
        title="Could not load Core resource metrics"
        onRetry={() => void metricsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (metricsQuery.isPending || !coreResources) {
    coreResourceBody = <p>Loading Core resource metrics…</p>;
  } else {
    coreResourceBody = <CorePerformance summary={coreResources} diskAlert={diskAlert} range={range} />;
  }

  return (
    <div className="system-status">
      <div>
        <ClippedRangeNote range={chart?.range} />
        <StatusRow icon={Cpu} title="Picket Core" summary={versionSummary} defaultOpen>
          <FactList rows={coreFacts} />
          <div className="section-title">
            <strong>
              <SettingLabel
                label="Resource usage"
                help="Select Picket Core or Other to isolate its share across all three charts. CPU is a share of all cores. Core memory is resident memory. Disk used is filesystem capacity minus free space (including reserved blocks), and Picket Core estimates Core’s data directory. Grey bars show totals without a breakdown."
              />
            </strong>
            <small>{rangeLabel(range)}</small>
          </div>
          {coreResourceBody}
        </StatusRow>
        <LiveDeliveryRow
          deliveryResult={deliveryResult}
          edges={edges}
          range={range}
          loading={metricsQuery.isPending}
          error={metricsQuery.error}
          onRetry={() => void metricsQuery.refetch()}
          onResetRange={onRangeChange}
        />
        <LiveBackgroundJobsRow
          queueSummary={queueSummary}
          chart={chart}
          intervals={intervals}
          range={range}
          historical={historical}
          go={go}
          queuesLoading={queuesQuery.isPending}
          queuesError={queuesQuery.error}
          onRetryQueues={() => void queuesQuery.refetch()}
          metricsError={metricsQuery.error}
          onRetryMetrics={() => void metricsQuery.refetch()}
          onResetRange={onRangeChange}
        />
        <LiveStorageRow
          coreResources={coreResources}
          diskAlert={diskAlert}
          chart={chart}
          intervals={intervals}
          openAlerts={openAlerts}
          go={go}
          metricsError={metricsQuery.error}
          onRetryMetrics={() => void metricsQuery.refetch()}
          onResetRange={onRangeChange}
        />
        <LiveCatalogueThresholdsRow
          delays={catalogueDelays}
          diskAlert={diskAlert}
          loading={alertKindsQuery.isPending}
          error={alertKindsQuery.error}
          onRetry={() => void alertKindsQuery.refetch()}
        />
      </div>
    </div>
  );
}
