import { useEffect, useMemo, useState, type ReactNode } from "react";
import {
  Bell,
  Cpu,
  HardDrive,
  ListChecks,
  ScrollText,
  TriangleExclamationPoint,
} from "lucide-react";
import { useAlertKinds, useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useMetricsRange, useQueues } from "@/api/queries/metrics";
import type { RangeUsed } from "@/api/schema";
import type { Alert, Chart, EdgeView } from "@/api/types";
import {
  delayRowsFromCatalogue,
  diskAlertSummary,
  type CatalogueDelayRow,
  type DiskAlertSummary,
} from "@/features/status/catalogue";
import {
  buildCoreResources,
  chartIntervals,
  CORE_STATUS_SERIES,
  metricsRangeParams,
  summarizeLogDelivery,
  type CoreResourceSummary,
  type ExpectedDeliveryEdge,
  type LogDeliverySummary,
  type StepInterval,
} from "@/features/status/metrics";
import { summarizeBackgroundQueues, type BackgroundQueuesSummary } from "@/features/status/queues";
import { formatBytes, formatSeconds, humanize } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { ChartBars } from "../../console/charts";
import { HeaderLink, FactList, Note, SettingLabel, State, type FactRow } from "../../console/primitives";
import { CorePerformance } from "../../console/resource-charts";
import { fmt, type Go } from "../../console/routes";
import {
  buildQueueFacts,
  buildStorageFacts,
  deliveryLineKey,
  deliveryLineLabel,
  QUEUE_LANE_KEYS,
  formatLostCount,
  QueueDepthHistory,
  QueueRowsList,
  rangeSpanSuffix,
  StatusRow,
} from "../../console/status-parts";
import { useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { isHistoricalRange, rangeLabel, tickTime, type TimeSpan } from "../../console/time-span";
import { ChartFilterLoading, ChartLoading, ResourceChartsLoading } from "./chart-loading";
import { DnssecAuditRow } from "./dnssec-results";
import { Loading, loadingFacts } from "./loading";
import { useLiveSession } from "./provider";
import { ReadErrorNote, useAlreadyShown, useLastRead } from "./read-note";
import { PartialResultsNote, RangeErrorNote } from "./time-range";

const loadingValue = <Loading layout="text">Loading…</Loading>;

function LiveAlertLink({ id, title, go }: Readonly<{ id: number | string; title?: string; go: Go }>) {
  const link = { ...go.link("alerts", String(id)), title: title ? escapeControl(title) : undefined };
  return <HeaderLink label="Open alert" link={link} />;
}

function edgeDisplayName(edges: readonly EdgeView[], edgeId: string | null | undefined): string {
  if (!edgeId) return "Core";
  const found = edges.find((e) => e.id === edgeId);
  return escapeControl(found?.name || edgeId);
}

function humanizeThresholdSource(source: string): string {
  if (source === "disk_size") return "Filesystem size";
  if (source === "configured") return "Configured setting";
  if (source === "fallback") return "Fallback default";
  return humanize(escapeControl(source));
}

/** In place of a reading that failed: quiet while the shell's notice says that Core can't be reached. */
function Missing({ error, children = "Unavailable" }: Readonly<{ error: unknown; children?: ReactNode }>) {
  return useAlreadyShown(error) ? (
    <span className="muted">Not available</span>
  ) : (
    <span className="amber">{children}</span>
  );
}

function LiveDeliveryRow({
  deliveryResult,
  edges,
  range,
  used,
  loading,
  metricsError,
  edgesError,
  onRetryEdges,
}: Readonly<{
  deliveryResult: LogDeliverySummary | null;
  edges: readonly EdgeView[];
  range: TimeSpan;
  used?: RangeUsed;
  loading: boolean;
  metricsError: unknown;
  edgesError: unknown;
  onRetryEdges: () => void;
}>) {
  const windowText = rangeLabel(range, used);
  const during = used?.clipped ? windowText.toLowerCase() : `in ${rangeSpanSuffix(range)}`;
  const tick = tickTime(range);
  const unavailable = Boolean(metricsError || edgesError);

  let summary: ReactNode = loading ? loadingValue : `No losses ${during}`;
  if (unavailable) {
    summary = <Missing error={edgesError ?? metricsError} />;
  } else if (deliveryResult?.gap) {
    summary = <span className="amber">{deliveryResult.gap}</span>;
  } else if (deliveryResult?.lost) {
    summary = (
      <b>
        <TriangleExclamationPoint size={14} />
        {formatLostCount(deliveryResult.lost)} lost {during}
      </b>
    );
  }

  const missingNames = (deliveryResult?.missingEdgeIds ?? []).map((id) => edgeDisplayName(edges, id));
  const firstPoint = deliveryResult?.points[0];
  const lastPoint = deliveryResult?.points.at(-1);

  let body: ReactNode;
  if (edgesError) {
    body = <RangeErrorNote error={edgesError} title="Could not load gateway inventory" inCard onRetry={onRetryEdges} />;
  } else if (metricsError) {
    body = <p><Missing error={metricsError}>Query log delivery metrics are unavailable for this range.</Missing></p>;
  } else if (loading || !deliveryResult) {
    body = <Loading>Loading query log delivery metrics…</Loading>;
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
              key: deliveryLineKey(line),
              label: deliveryLineLabel(line, edgeDisplayName(edges, line.edge)),
              value: total === null ? "—" : formatLostCount(total),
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
              <span>{timestamp(firstPoint.time, tick(firstPoint.time), { inline: true })}</span>
              <span>{timestamp(lastPoint.end, tick(lastPoint.end), { inline: true })}</span>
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

function QueueDepthLoading({ range }: Readonly<{ range: TimeSpan }>) {
  return (
    <>
      <div className="section-title">
        <strong>
          Highest sampled · <Loading layout="text">Loading queue depth…</Loading>
        </strong>
        <small>{rangeLabel(range)}</small>
      </div>
      <ChartFilterLoading label="Filter queue lanes" items={QUEUE_LANE_KEYS} />
      <ChartLoading layout="bars" message="Loading queue depth history…" />
    </>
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
  onResetRange: (next: TimeSpan) => void;
}>) {
  const needsAttention = queueSummary.attentionRows.length > 0 || queueSummary.relatedAlerts.length > 0;
  const rows = buildQueueFacts(queueSummary, { historical, loading: queuesLoading ? loadingValue : undefined });

  let summary: ReactNode;
  if (queuesError) {
    summary = <Missing error={queuesError} />;
  } else if (queuesLoading) {
    summary = loadingValue;
  } else if (needsAttention) {
    summary = (
      <State attention tone={queueSummary.tone === "critical" ? "red" : "amber"}>
        {fmt(queueSummary.activeNow)} active · Needs attention
      </State>
    );
  } else {
    summary = `${fmt(queueSummary.activeNow)} active`;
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
          inCard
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
                .filter((row) => row.interventionReasons.length > 0)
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
      {Boolean(metricsError) && (
        <p><Missing error={metricsError}>Queue depth history is unavailable for this range.</Missing></p>
      )}
      {!metricsError && !chart && <QueueDepthLoading range={range} />}
      {!metricsError && chart && (
        <QueueDepthHistory chart={chart} intervals={intervals} range={range} headingPrefix="Highest sampled" />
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
  historical,
  thresholdPending,
  go,
  metricsError,
}: Readonly<{
  coreResources: CoreResourceSummary | null;
  diskAlert: DiskAlertSummary;
  chart: Chart | undefined;
  intervals: StepInterval[];
  openAlerts: readonly Alert[];
  historical: boolean;
  thresholdPending: boolean;
  go: Go;
  metricsError: unknown;
}>) {
  const evidenceAlert = openAlerts.find((a) => a.kind === "alert_evidence_full" && a.state === "open");
  const freeText = formatBytes(coreResources?.diskFreeBytes);
  const freeSuffix = historical ? " free (at range end)" : " free";

  let summary: ReactNode;
  if (metricsError && !coreResources) {
    summary = <Missing error={metricsError} />;
  } else if (diskAlert.openAlert) {
    summary = (
      <State attention tone={diskAlert.openAlert.severity === "critical" ? "red" : "amber"}>
        {coreResources && `${freeText} free · `}Low disk
      </State>
    );
  } else if (!coreResources) {
    summary = loadingValue;
  } else {
    summary = freeText + freeSuffix;
  }

  const rows = buildStorageFacts(coreResources, diskAlert, chart, intervals, {
    historical,
    metricsPending: coreResources ? undefined : loadingValue,
    thresholdPending: thresholdPending ? loadingValue : undefined,
  });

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
      {(coreResources || !metricsError) && <FactList rows={rows} />}
      {!coreResources && Boolean(metricsError) && (
        <p><Missing error={metricsError}>Storage metrics are unavailable for this range.</Missing></p>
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
  if (error) summary = <Missing error={error} />;
  else if (loading) summary = loadingValue;
  else if (overrideCount > 0) {
    summary = `${fmt(overrideCount)} override${overrideCount === 1 ? "" : "s"} · ${thresholdLabel}`;
  } else {
    summary = `Defaults · ${thresholdLabel}`;
  }

  const { items, pager } = useListPage(delays, "alert delays", 8);

  let body: ReactNode;
  if (error) {
    body = <RangeErrorNote error={error} title="Could not load alert catalogue" inCard onRetry={onRetry} />;
  } else if (loading) {
    body = <Loading rows={8}>Loading alert catalogue…</Loading>;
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
            ...(diskAlert.source ? [{ label: "Threshold source", value: humanizeThresholdSource(diskAlert.source) }] : []),
          ]}
        />
        {items.length > 0 && (
          <>
            <FactList
              rows={items.map((row) => ({
                key: row.kind,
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

const QUEUE_LIVE_REFRESH_MS = 30_000;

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
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);

  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const historical = isHistoricalRange(range, nowMs);

  const metricsQuery = useMetricsRange(CORE_STATUS_SERIES, rangeParams, "each", { keepPrevious });
  const { data: chart, error: metricsError } = useLastRead(metricsQuery, range);
  const queuesQuery = useQueues(rangeParams, {
    keepPrevious,
    refetchInterval: range.hours ? undefined : QUEUE_LIVE_REFRESH_MS,
  });
  const { data: queues, error: queuesError } = useLastRead(queuesQuery, range);
  const alertKindsQuery = useAlertKinds();
  const { error: alertKindsError } = useLastRead(alertKindsQuery);
  const openAlertsQuery = useOpenAlerts();
  const edgesQuery = useEdges();
  const { error: edgesError } = useLastRead(edgesQuery);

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
    if (!chart || edgesQuery.isPending || edgesError) return null;
    const expectedEdges: ExpectedDeliveryEdge[] = edges
      .filter((e): e is EdgeView & { id: string } => Boolean(e.id && (e.status?.last_seen || e.status?.online)))
      .map((e) => ({
        id: e.id,
        createdAt: e.created_at,
        lastSeen: e.status?.last_seen ?? undefined,
      }));
    return summarizeLogDelivery(chart, intervals, expectedEdges);
  }, [chart, intervals, edges, edgesQuery.isPending, edgesError]);

  const diskAlert = useMemo(
    () => diskAlertSummary(alertKindsQuery.data, openAlerts, coreResources?.diskSizeBytes ?? null),
    [alertKindsQuery.data, openAlerts, coreResources?.diskSizeBytes],
  );
  const catalogueDelays = useMemo(
    () => delayRowsFromCatalogue(alertKindsQuery.data),
    [alertKindsQuery.data],
  );
  const queueSummary = useMemo(
    () => summarizeBackgroundQueues(queues, openAlerts),
    [queues, openAlerts],
  );

  const metricsLoading = !coreResources && !metricsError;
  const rssLabel = historical ? "Core resident memory (at range end)" : "Core resident memory";
  const coreFacts: FactRow[] = [
    ...(identity?.started_at ? [{ label: "Started", value: relativeTime(identity.started_at) }] : []),
    ...(metricsLoading ? loadingFacts(["Processor cores", rssLabel, "Container memory limit"]) : []),
    ...(coreResources?.cpuCount != null ? [{ label: "Processor cores", value: fmt(coreResources.cpuCount) }] : []),
    ...(coreResources?.coreRssBytes != null
      ? [{ label: rssLabel, value: formatBytes(coreResources.coreRssBytes) }]
      : []),
    ...(coreResources?.containerMemLimitBytes != null
      ? [{ label: "Container memory limit", value: formatBytes(coreResources.containerMemLimitBytes) }]
      : []),
  ];

  const versionSummary = identity?.version ? `v${escapeControl(identity.version)}` : "Picket Core";

  let coreResourceBody: ReactNode;
  if (metricsError) {
    coreResourceBody = (
      <p><Missing error={metricsError}>Core resource metrics are unavailable for this range.</Missing></p>
    );
  } else if (!coreResources) {
    coreResourceBody = <ResourceChartsLoading host="Host" />;
  } else {
    coreResourceBody = <CorePerformance summary={coreResources} diskAlert={alertKindsQuery.isPending ? undefined : diskAlert} range={range} />;
  }

  return (
    <div className="system-status">
      <div>
        {Boolean(metricsError) && (
          <RangeErrorNote
            error={metricsError}
            title="Could not load Core metrics"
            onRetry={() => void metricsQuery.refetch()}
            onResetRange={onRangeChange}
          />
        )}
        {openAlertsQuery.error && (
          <div role="alert">
            <ReadErrorNote
              title="Open alert status unavailable"
              error={openAlertsQuery.error}
              onRetry={() => void openAlertsQuery.refetch()}
            />
          </div>
        )}
        <PartialResultsNote range={chart?.range} />
        <StatusRow icon={Cpu} title="Picket Core" summary={versionSummary} defaultOpen>
          <FactList rows={coreFacts} />
          <div className="section-title">
            <strong>
              <SettingLabel
                label="Resource usage"
                help="Select Picket Core or Other to isolate its share across all three charts. CPU is a share of all cores. Core memory is resident memory. Disk used is filesystem capacity minus free space (including reserved blocks), and Picket Core estimates Core’s data directory. Grey bars show totals without a breakdown."
              />
            </strong>
            <small>{rangeLabel(range, chart?.range)}</small>
          </div>
          {coreResourceBody}
        </StatusRow>
        <LiveDeliveryRow
          deliveryResult={deliveryResult}
          edges={edges}
          range={range}
          used={chart?.range}
          loading={metricsQuery.isPending || edgesQuery.isPending}
          metricsError={metricsError}
          edgesError={edgesError}
          onRetryEdges={() => void edgesQuery.refetch()}
        />
        <LiveBackgroundJobsRow
          queueSummary={queueSummary}
          chart={chart}
          intervals={intervals}
          range={range}
          historical={historical}
          go={go}
          queuesLoading={queuesQuery.isPending}
          queuesError={queuesError}
          onRetryQueues={() => void queuesQuery.refetch()}
          metricsError={metricsError}
          onResetRange={onRangeChange}
        />
        <LiveStorageRow
          coreResources={coreResources}
          diskAlert={diskAlert}
          chart={chart}
          intervals={intervals}
          openAlerts={openAlerts}
          historical={historical}
          thresholdPending={alertKindsQuery.isPending}
          go={go}
          metricsError={metricsError}
        />
        <DnssecAuditRow />
        <LiveCatalogueThresholdsRow
          delays={catalogueDelays}
          diskAlert={diskAlert}
          loading={alertKindsQuery.isPending}
          error={alertKindsError}
          onRetry={() => void alertKindsQuery.refetch()}
        />
      </div>
    </div>
  );
}
