import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { useEffect, useEffectEvent, useMemo, type ReactNode } from "react";
import { Cpu, HardDrive, ListChecks, ScrollText, TriangleExclamationPoint } from "lucide-react";
import type { Chart } from "../src/api/schema";
import { formatBytes } from "../src/lib/format";
import { diskAlertSummary, type DiskAlertSummary } from "../src/features/status/catalogue";
import {
  buildCoreResources,
  chartIntervals,
  summarizeLogDelivery,
  type CoreResourceSummary,
  type LogDeliverySummary,
} from "../src/features/status/metrics";
import {
  summarizeBackgroundQueues,
  type BackgroundQueuesSummary,
} from "../src/features/status/queues";
import { fmt, preset, rangeLabel, tickTime, type Data, type Go, type Session, type TimeSpan } from "./model";
import { CorePerformance } from "./performance";
import { AlertLink, ChartBars, FactList, Note, SettingLabel, State, type FactRow } from "./shared";
import {
  buildQueueFacts,
  buildStorageFacts,
  deliveryLineKey,
  deliveryLineLabel,
  formatLostCount,
  QueueDepthHistory,
  QueueRowsList,
  rangeSpanSuffix,
  StatusRow,
} from "./status-parts";

function DeliveryStatusRow({
  deliveryResult,
  data,
  range,
}: Readonly<{
  deliveryResult: LogDeliverySummary;
  data: Data;
  range: TimeSpan;
}>) {
  const { points, lines, last, gap, lost, missingEdgeIds } = deliveryResult;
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
        {formatLostCount(lost)} lost in {suffix}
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
      {missingEdgeIds.length > 0 && (
        <p className="amber">
          Missing heartbeat readings from: {missingEdgeIds.map((id) => data.edges.find((e) => e.id === id)?.name ?? id).join(", ")}.
        </p>
      )}
      <FactList
        rows={lines.map(({ line, total }) => {
          const edgeName = data.edges.find((e) => e.id === line.edge)?.name ?? line.edge ?? "Core";
          return {
            key: deliveryLineKey(line),
            label: deliveryLineLabel(line, edgeName),
            value: total === null ? "—" : formatLostCount(total),
          };
        })}
      />
      {last && lost !== 0 && (
        <>
          <ChartBars
            summary={`Lost query records (${windowText})`}
            unit="Records lost"
            points={points.map((p) => ({ ...p, parts: p.total === null ? [] : [["gold", p.total, "Lost"]] }))}
          />
          <div className="ticks">
            <span>
              {timestamp(required(points[0], "first point").time, tick(required(points[0], "first point").time), {
                inline: true,
              })}
            </span>
            <span>
              {timestamp(required(points.at(-1), "last point").end, tick(required(points.at(-1), "last point").end), {
                inline: true,
              })}
            </span>
          </div>
        </>
      )}
    </StatusRow>
  );
}

function BackgroundJobsStatusRow({
  queueSummary,
  unavailable,
  chart,
  intervals,
  range,
  data,
  go,
}: Readonly<{
  queueSummary: BackgroundQueuesSummary;
  unavailable: boolean;
  chart: Chart;
  intervals: { time: number; end: number }[];
  range: TimeSpan;
  data: Data;
  go?: Go;
}>) {
  const needsAttention = queueSummary.attentionRows.length > 0 || queueSummary.relatedAlerts.length > 0;
  const rows = buildQueueFacts(queueSummary);
  let summary: ReactNode = `${fmt(queueSummary.activeNow)} active`;
  if (unavailable) {
    summary = <span className="amber">Unavailable</span>;
  } else if (needsAttention) {
    summary = (
      <State attention tone={queueSummary.tone === "critical" ? "red" : "amber"}>
        {fmt(queueSummary.activeNow)} active · Needs attention
      </State>
    );
  }

  return (
    <StatusRow icon={ListChecks} title="Background jobs" summary={summary}>
      {unavailable ? <p className="amber">Queue counts are unavailable for this range.</p> : <FactList rows={rows} />}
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
              />
            );
          })}
          {queueSummary.attentionRows
            .filter((row) => row.interventionReasons.length > 0)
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
      <QueueDepthHistory chart={chart} intervals={intervals} range={range} headingPrefix="Peak" />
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
  const storageAlert = data.alerts.find((a) => a.id === diskAlert.openAlert?.id);
  const freeText = formatBytes(coreResources.diskFreeBytes);
  const summary: ReactNode = diskAlert.openAlert ? (
    <State attention tone={diskAlert.openAlert.severity === "critical" ? "red" : "amber"}>
      {freeText} free · Low-disk alert open
    </State>
  ) : (
    freeText + " free"
  );
  const rows = buildStorageFacts(coreResources, diskAlert, chart, intervals);

  return (
    <StatusRow icon={HardDrive} title="Storage" summary={summary}>
      {diskAlert.openAlert && (
        <div className="status-alerts">
          <Note
            severity={diskAlert.openAlert.severity === "critical" ? "critical" : "warning"}
            title={diskAlert.openAlert.title ?? diskAlert.openAlert.name ?? "Core disk space low"}
            action={
              go ? (
                <AlertLink alert={storageAlert} go={go} />
              ) : undefined
            }
          >
            <p>
              Free space on Core’s data filesystem crossed the low-disk alert threshold {relativeTime(storageAlert?.last_seen)}. The
              reading below is current.
            </p>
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
  onRangeChange,
  go,
}: Readonly<{
  demo: Session;
  data: Data;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go?: Go;
}>) {
  const { core, chart, queues, alertKinds } = useMemo(
    () => demo.systemStatus(range),
    [demo, range],
  );
  const stepMs = Math.max(1, chart.step_s) * 1000;
  const presetHours = range.hours;
  const advanceWindow = useEffectEvent((hours: number, at: number) => {
    onRangeChange(preset(hours, at));
  });
  useEffect(() => {
    if (presetHours === undefined) return;
    let timer: number | undefined;
    const schedule = () => {
      const now = Date.now();
      const nextBoundary = (Math.floor(now / stepMs) + 1) * stepMs;
      timer = window.setTimeout(() => {
        const firedAt = Date.now();
        if (firedAt < nextBoundary) {
          schedule();
          return;
        }
        advanceWindow(presetHours, firedAt);
      }, Math.max(1, nextBoundary - now));
    };
    schedule();
    return () => {
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [presetHours, range.to, stepMs]);
  const intervals = useMemo(
    () => chartIntervals(chart, range, { completedOnly: true, now: range.to }),
    [chart, range],
  );
  const deliveryResult = useMemo(
    () =>
      summarizeLogDelivery(
        chart,
        intervals,
        data.edges.flatMap((e) => (e.lastSeen ? [{ id: e.id, createdAt: e.created_at }] : [])),
      ),
    [chart, intervals, data.edges],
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
    () => summarizeBackgroundQueues(queues, data.alerts),
    [queues, data.alerts],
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
                help="Select Picket Core, Plugins or Other to isolate its share. CPU is a share of all cores. Core memory is resident memory, and that of the plugins together is the most in each step and disk usage estimates the size of Core’s data directory. Grey bars show totals without a breakdown."
              />
            </strong>
            <small>{rangeLabel(range)}</small>
          </div>
          <CorePerformance summary={coreResources} diskAlert={diskAlert} range={range} />
        </StatusRow>
        <DeliveryStatusRow deliveryResult={deliveryResult} data={data} range={range} />
        <BackgroundJobsStatusRow
          queueSummary={queueSummary}
          unavailable={!queues}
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
