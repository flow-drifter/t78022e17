import { useMemo, type ComponentProps, type ReactNode } from "react";
import { Monitor, Shield } from "lucide-react";
import { retainedFromOf } from "@/api/errors";
import { useAlertKinds, useAttention } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { useCoverage, useFirstReading, useMetricsRange } from "@/api/queries/metrics";
import { useLogTotals, useSeenDevices } from "@/api/queries/telemetry";
import { useUnifiClients } from "@/api/queries/unifi";
import type { AlertGroup, TopItem, UnifiClientView, Waiting, WatchedCondition } from "@/api/types";
import {
  buildOverviewDnsMetrics,
  buildOverviewRecordChangesSummary,
  metricsRangeParams,
  OVERVIEW_DNS_SERIES,
  OVERVIEW_FEED_CHANGE_SERIES,
  type OverviewDnsBucket,
  type OverviewDnsSummary,
} from "@/features/status/metrics";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { humanize } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { ChartFilters, ChartTotal } from "../../console/chart-filters";
import { ChangeChart, ChartBars, expiredChartPoints, markBeforeLog, type ChangeSeriesPoint, type ChartPart, type ChartPoint } from "../../console/charts";
import { DeviceArt } from "../../console/art";
import { DECISIONS } from "../../console/decisions";
import { useDecisions } from "../../console/view-state";
import { combineClients } from "./client-model";
import { ProfileLabel } from "./profile-label";
import { normalizedMac } from "./unifi-identity";
import { scopedQueriesFilters } from "./edge-telemetry";
import {
  AlertIcon,
  HeaderLink,
  type FactRow,
  LinkRow,
  Note,
  Section,
  type AlertSeverity,
} from "../../console/primitives";
import { CREATE_ID, fmt, windowTime, type Go, type LinkProps } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { DEFAULT_PRESET_HOURS, presetRange, rangeLabel, tickTime, type TimeSpan } from "../../console/time-span";
import { edgeName } from "./alerts";
import { ChartLoading } from "./chart-loading";
import { asSeverity } from "./helpers";
import { Loading } from "./loading";
import { ReadErrorNote, useLastRead } from "./read-note";
import { PartialResultsNote, RangeErrorNote } from "./time-range";

const MAX_ATTENTION_GROUPS = 6;
const MAX_WATCHED_CONDITIONS = 4;

function DashboardCard({ className, ...section }: ComponentProps<typeof Section> & { className?: string }) {
  return (
    <div className={className ? `dash-card ${className}` : "dash-card"}>
      <Section {...section} />
    </div>
  );
}

const tickWithSeconds = new Intl.DateTimeFormat("en-GB", {
  day: "2-digit",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

function formatChartTick(t: number, range: TimeSpan): string {
  if (range.to - range.from < 3_600_000) return tickTime(range)(t);
  return t % 60_000 !== 0 ? tickWithSeconds.format(t).replace(",", "") : tickTime(range)(t);
}

function buildDnsChartPoint(p: OverviewDnsBucket, selected: readonly string[]): ChartPoint {
  if (p.total === null) {
    return { time: p.time, end: p.end, total: null, parts: [], missing: true };
  }
  const activeItems =
    selected.length > 0 ? DECISIONS.filter((d) => selected.includes(d.label)) : DECISIONS;
  const parts: ChartPart[] = activeItems.map((d) => [d.bar, p[d.field], d.label]);
  const total = selected.length > 0 ? parts.reduce((sum, [, count]) => sum + count, 0) : p.total;
  return { time: p.time, end: p.end, total, parts };
}

function visibleDnsTotal(summary: OverviewDnsSummary, selected: readonly string[]): number {
  if (selected.length === 0) return summary.totals.total;
  return DECISIONS.filter((d) => selected.includes(d.label)).reduce(
    (sum, d) => sum + summary.totals[d.field],
    0,
  );
}

/** A card's metrics, with the steps of its range that have expired. */
function useOverviewMetrics(series: readonly string[], range: TimeSpan) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const metricsQuery = useMetricsRange(series, rangeParams, "all", { keepPrevious: Boolean(range.hours) });
  const { data, error } = useLastRead(metricsQuery, range);
  // A previous clipped response belongs to the old window, including its cutoff.
  const chart = metricsQuery.isPlaceholderData && data?.range.clipped ? undefined : data;
  const clippedFrom = chart?.range.clipped ? chart.range.retained_from : null;
  const cutoff = error ? retainedFromOf(error) : clippedFrom;
  // Metrics are kept as long as query logs, so nothing expired from before those began.
  const logsBegan = useCoverage().data?.logs_began;
  const expired = useMemo(
    () => markBeforeLog(expiredChartPoints(range, cutoff, chart?.step_s), logsBegan),
    [range, cutoff, chart?.step_s, logsBegan],
  );
  return { metricsQuery, chart, error, expired };
}

function DnsActivityPlot({ points, range, filtered = false }: Readonly<{ points: ChartPoint[]; range: TimeSpan; filtered?: boolean }>) {
  const firstReading = useFirstReading();
  const start = points[0]?.time ?? range.from;
  const end = points.at(-1)?.end ?? range.to;
  return (
    <div className="large">
      <ChartBars
        unit="Queries"
        summary={`DNS activity (${rangeLabel(range)})`}
        points={points}
        firstReading={firstReading}
        empty={filtered ? "No matching queries" : undefined}
      />
      <div className={range.hours ? "ticks" : "ticks zoomed"}>
        <span>{timestamp(start, formatChartTick(start, range), { inline: true })}</span>
        <span>{timestamp(end, formatChartTick(end, range), { inline: true })}</span>
      </div>
    </div>
  );
}

function DnsActivityCard({
  range,
  onRangeChange,
  go,
}: Readonly<{
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const [selected, setSelected] = useDecisions();
  const queriesFilters = useMemo(() => scopedQueriesFilters(range, selected), [range, selected]);
  const { metricsQuery, chart, error, expired } = useOverviewMetrics(OVERVIEW_DNS_SERIES, range);

  const summary = useMemo(
    () => (chart ? buildOverviewDnsMetrics(chart, range, { completedOnly: true, now: range.to }) : null),
    [chart, range],
  );

  const visible = summary ? visibleDnsTotal(summary, selected) : 0;
  const points = useMemo(() => {
    const retained = summary?.points.map((p) => buildDnsChartPoint(p, selected)) ?? [];
    const last = retained.at(-1);
    if (summary?.stale && last) last.note = "Stale data";
    return [...expired, ...retained];
  }, [expired, summary, selected]);

  let body: ReactNode;
  if (error && expired.at(-1)?.end === range.to) {
    body = (
      <>
        <DnsActivityPlot points={expired} range={range} />
        <button type="button" className="text-link" onClick={() => onRangeChange(presetRange(DEFAULT_PRESET_HOURS))}>
          Reset to last 24 hours
        </button>
      </>
    );
  } else if (error) {
    body = (
      <RangeErrorNote
        error={error}
        title="Could not load DNS activity"
        inCard
        onRetry={() => void metricsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (metricsQuery.isPending || !summary) {
    body = <ChartLoading layout="dashboard" message="Loading DNS activity…" />;
  } else if (!summary.points.length) {
    body = (
      <>
        <PartialResultsNote range={chart?.range} />
        <p>No complete intervals in this time range.</p>
      </>
    );
  } else {
    body = (
      <>
        <PartialResultsNote range={chart?.range} />
        {summary.hasSamples ? (
          <ChartFilters
            className="decision-figures figures dashboard-figures"
            label="Filter by decision"
            items={DECISIONS.map(({ label, colour }) => ({ id: label, colour }))}
            selected={selected}
            onChange={setSelected}
          >
            {(name) => {
              const def = DECISIONS.find((d) => d.label === name);
              const count = def ? summary.totals[def.field] : 0;
              return (
                <>
                  <small>{name}</small>
                  <strong>{fmt(count)}</strong>
                </>
              );
            }}
          </ChartFilters>
        ) : (
          <p>No DNS telemetry in this time range.</p>
        )}
        {(summary.hasSamples || expired.length > 0) && <DnsActivityPlot points={points} range={range} filtered={selected.length > 0} />}
      </>
    );
  }

  return (
    <DashboardCard
      className="wide"
      title={
        <>
          DNS activity {summary?.hasSamples && <ChartTotal total={summary.totals.total} visible={visible} />}
          {!summary && !error && (
            <small className="chart-total"><Loading layout="text">Loading query total…</Loading></small>
          )}
        </>
      }
      action={
        <span className="row">
          <small>{rangeLabel(range)}</small>
          <HeaderLink link={go.link("queries", undefined, undefined, undefined, undefined, queriesFilters)} label="View in Queries" />
        </span>
      }
    >
      {body}
    </DashboardCard>
  );
}

interface WaitingRow {
  key: string;
  severity: AlertSeverity;
  title: string;
  meta: ReactNode;
  link: LinkProps;
}

function formatConfigWaitingTitle(errors: number, warnings: number): string {
  const parts: string[] = [];
  if (errors > 0) parts.push(`${fmt(errors)} configuration ${errors === 1 ? "error" : "errors"}`);
  if (warnings > 0) parts.push(`${fmt(warnings)} ${warnings === 1 ? "warning" : "warnings"}`);
  return parts.join(", ");
}

function buildWaitingRows(waiting: Waiting, go: Go): WaitingRow[] {
  const rows: WaitingRow[] = [];
  if (waiting.write_fault) {
    rows.push({
      key: "waiting:write-fault",
      severity: "critical",
      title: "Core can't write to its disk",
      meta: waiting.write_fault,
      link: go.link("health"),
    });
  }
  if (!waiting.clock_synced) {
    rows.push({
      key: "waiting:clock",
      severity: "critical",
      title: "Core clock is not synchronised",
      meta: "Time-sensitive queues and checks are paused",
      link: go.link("health"),
    });
  }
  if (waiting.config_errors > 0 || waiting.config_warnings > 0) {
    rows.push({
      key: "waiting:config",
      severity: waiting.config_errors > 0 ? "critical" : "warning",
      title: formatConfigWaitingTitle(waiting.config_errors, waiting.config_warnings),
      meta: "Review configuration issues in Settings",
      link: go.link("settings"),
    });
  }
  if (waiting.edges_pending > 0) {
    rows.push({
      key: "waiting:edges-pending",
      severity: "warning",
      title:
        waiting.edges_pending === 1
          ? "1 gateway awaiting enrollment"
          : `${fmt(waiting.edges_pending)} gateways awaiting enrollment`,
      meta: waiting.edges_pending_since
        ? relativeTime(waiting.edges_pending_since, undefined, { inline: true })
        : "Pending approval in UniFi Devices",
      link: go.link("unifi", CREATE_ID),
    });
  }
  if (waiting.secrets_empty > 0) {
    rows.push({
      key: "waiting:secrets-empty",
      severity: "warning",
      title:
        waiting.secrets_empty === 1
          ? "1 secret has no value"
          : `${fmt(waiting.secrets_empty)} secrets have no value`,
      meta: "Set missing values in Secrets",
      link: go.link("secrets"),
    });
  }
  return rows;
}

function attentionGroupLink(group: AlertGroup, go: Go): LinkProps {
  if (group.kind === "feed_added" && group.alert.feed_provider) {
    return go.link("providers", group.alert.feed_provider, "", "Files");
  }
  return go.link("alerts", String(group.alert.id));
}

function attentionGroupTitle(group: AlertGroup, flagged: ReadonlySet<string>): string {
  const base = displayText(group.alert.title, flagged);
  if (group.count <= 1) return base;
  if (group.kind === "feed_added") return `${base} (${fmt(group.count)} files awaiting review)`;
  return `${base} (×${fmt(group.count)})`;
}

function NeedsAttentionCard({ go }: Readonly<{ go: Go }>) {
  const attentionQuery = useAttention();
  const alertKindsQuery = useAlertKinds();
  const edges = useEdges().data;
  const attention = attentionQuery.data;

  const groups = useMemo(() => attention?.alerts ?? [], [attention?.alerts]);
  const flagged = useMemo(() => flaggedDomainsOf(groups.map((g) => g.alert)), [groups]);
  const waitingRows = useMemo(
    () => (attention ? buildWaitingRows(attention.waiting, go) : []),
    [attention, go],
  );
  const kindTitles = useMemo(() => {
    const map = new Map<string, string>();
    for (const k of alertKindsQuery.data ?? []) {
      map.set(k.kind, escapeControl(k.title));
    }
    return map;
  }, [alertKindsQuery.data]);
  const watched: WatchedCondition[] = attention?.watched ?? [];

  const totalOpen = attention?.counts.total ?? 0;
  const alertLinkLabel = totalOpen === 1 ? "View 1 alert" : `View all ${fmt(totalOpen)} alerts`;

  let action: ReactNode = <small>No open alerts</small>;
  if (attentionQuery.isPending) action = <small aria-hidden="true" className="placeholder">&nbsp;</small>;
  else if (attentionQuery.error && !attention) action = <small>Status unavailable</small>;
  else if (totalOpen > 0) {
    action = (
      <HeaderLink link={go.link("alerts", undefined, undefined, undefined, undefined, { state: "open" })} label={alertLinkLabel} />
    );
  }

  let body: ReactNode;
  if (attentionQuery.error && !attention) {
    body = (
      <ReadErrorNote
        severity="critical"
        title="Could not load attention summary"
        error={attentionQuery.error}
        inCard
        onRetry={() => void attentionQuery.refetch()}
      />
    );
  } else if (attentionQuery.isPending || !attention) {
    body = <Loading>Loading attention summary…</Loading>;
  } else if (waitingRows.length === 0 && groups.length === 0 && watched.length === 0) {
    body = (
      <p>
        {totalOpen > 0
          ? "No actionable causes. Routine informational alerts remain in Alerts."
          : "No open alerts or pending work."}
      </p>
    );
  } else {
    body = (
      <>
        {attentionQuery.error && (
          <ReadErrorNote
            title="Could not refresh attention summary"
            error={attentionQuery.error}
            onRetry={() => void attentionQuery.refetch()}
          />
        )}
        {attention.state === "partial" && (
          <Note severity="warning" title="Partial alert grouping">
            <p>Grouped causes reflect the newest 20,000 open alerts. Open alert totals remain exact.</p>
          </Note>
        )}
        {waitingRows.map((item) => (
          <a key={item.key} className="attention" {...item.link}>
            <AlertIcon severity={item.severity} state="open" />
            <span>
              {item.title}
              <small>{item.meta}</small>
            </span>
          </a>
        ))}
        {groups.slice(0, MAX_ATTENTION_GROUPS).map((g) => (
          <a key={g.key} className="attention" {...attentionGroupLink(g, go)}>
            <AlertIcon severity={asSeverity(g.severity)} state={g.alert.state} />
            <span>
              {attentionGroupTitle(g, flagged)}
              <small>
                {g.count > 1 && "First: "}
                {relativeTime(g.since, undefined, { inline: true })}
              </small>
            </span>
          </a>
        ))}
        {groups.length > MAX_ATTENTION_GROUPS && (
          <p className="muted">
            Showing {fmt(MAX_ATTENTION_GROUPS)} of {fmt(groups.length)} grouped causes.
          </p>
        )}
        {watched.length > 0 && (
          <>
            <small className="muted">Pending alerts</small>
            {watched.slice(0, MAX_WATCHED_CONDITIONS).map((w) => {
              const title = kindTitles.get(w.alert_kind) ?? humanize(w.alert_kind);
              const target = w.edge ? go.link("unifi", w.edge) : go.link("health");
              return (
                <a key={w.key} className="attention" {...target}>
                  <AlertIcon severity="info" state="open" />
                  <span>
                    {w.edge ? `${title} · ${edgeName(edges, w.edge)}` : title}
                    <small>
                      Alerts at {timestamp(w.alert_at, undefined, { inline: true })}
                    </small>
                  </span>
                </a>
              );
            })}
            {watched.length > MAX_WATCHED_CONDITIONS && (
              <p className="muted">
                Showing {fmt(MAX_WATCHED_CONDITIONS)} of {fmt(watched.length)} pending conditions.
              </p>
            )}
          </>
        )}
      </>
    );
  }

  return (
    <DashboardCard className="attention-list" title="Needs attention" action={action}>
      {body}
    </DashboardCard>
  );
}

function RecordChangesCard({
  range,
  onRangeChange,
  go,
}: Readonly<{
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const firstReading = useFirstReading();
  const { metricsQuery, chart, error, expired } = useOverviewMetrics(OVERVIEW_FEED_CHANGE_SERIES, range);
  const summary = useMemo(
    () => (chart ? buildOverviewRecordChangesSummary(chart, range, { completedOnly: true, now: range.to }) : null),
    [chart, range],
  );
  const changes = useMemo(() => {
    const retained: ChangeSeriesPoint[] = summary?.points.map((p) => ({ ...p })) ?? [];
    const latest = retained.at(-1);
    if (summary?.stale && latest) latest.note = "Stale data";
    return [...expired.map((p) => ({ ...p, added: null, removed: null })), ...retained];
  }, [expired, summary]);
  const first = changes[0];
  const end = changes.at(-1)?.end ?? range.to;

  let body: ReactNode;
  if (error) {
    body = (
      <RangeErrorNote
        error={error}
        title="Could not load record changes"
        inCard
        onRetry={() => void metricsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (metricsQuery.isPending || !summary) {
    body = <ChartLoading layout="change" message="Loading record changes…" />;
  } else if (!first || !summary.points.length) {
    body = (
      <>
        <PartialResultsNote range={chart?.range} />
        <p>No complete intervals in this time range.</p>
      </>
    );
  } else if (!summary.hasSamples) {
    body = (
      <>
        <PartialResultsNote range={chart?.range} />
        <p>No feed update telemetry in this time range.</p>
      </>
    );
  } else {
    body = (
      <div className="large">
        <PartialResultsNote range={chart?.range} />
        <ChangeChart
          key={`${range.from}-${range.to}`}
          series={changes}
          label="Record changes across all feeds"
          range={range}
          firstReading={firstReading}
        />
        <div className={range.hours ? "ticks" : "ticks zoomed"}>
          <span>{timestamp(first.time, formatChartTick(first.time, range), { inline: true })}</span>
          <span>{timestamp(end, formatChartTick(end, range), { inline: true })}</span>
        </div>
      </div>
    );
  }

  return (
    <DashboardCard
      className="record-changes"
      title="Record changes"
      action={
        <span className="row">
          <small>{rangeLabel(range)}</small>
          <HeaderLink link={go.link("feeds")} label="All feeds" />
        </span>
      }
    >
      {body}
    </DashboardCard>
  );
}

function formatSeenDevicesCount(
  isPending: boolean,
  hasError: boolean,
  data: { total: number; complete: boolean } | undefined,
): ReactNode {
  if (isPending) return <Loading layout="text">Loading active devices…</Loading>;
  if (hasError && !data) return "—";
  if (!data) return "0";
  return `${fmt(data.total)}${data.complete ? "" : "+"}`;
}

function formatConfiguredProfilesCount(
  isPending: boolean,
  hasError: boolean,
  count: number | undefined,
): ReactNode {
  if (isPending) return <Loading layout="text">Loading configured profiles…</Loading>;
  if (hasError && count === undefined) return "—";
  return fmt(count ?? 0);
}

function formatActiveProfilesCount(
  isPending: boolean,
  hasError: boolean,
  expired: boolean,
  count: number | undefined,
  partial: boolean,
): ReactNode {
  if (isPending) return <Loading layout="text">Loading active profiles…</Loading>;
  if ((hasError && count === undefined) || expired) return "—";
  const n = count ?? 0;
  return `${fmt(n)}${partial ? "+" : ""}`;
}

// Totals combine gateways by MAC. Do not guess a client from a reused address or a controller ID alone.
function rankedClients(devices: readonly TopItem[], inventory: readonly UnifiClientView[]) {
  const wanted = new Set(devices.map((item) => item.key));
  const clients = combineClients(inventory.filter((client) => wanted.has(client.mac?.toLowerCase() ?? "")), []);
  return devices.flatMap((item) => {
    const mac = normalizedMac(item.key);
    if (!mac) return [];
    const matches = clients.filter((row) => row.mac === mac);
    const row = matches[0];
    if (!row || matches.length !== 1 || (item.id && item.id !== row.client.id)) return [];
    return [{ row, count: item.count }];
  }).slice(0, 4);
}

function ActivityFigures({ stats, caption }: Readonly<{ stats: FactRow[]; caption: string }>) {
  return (
    <>
      <div className="figures">
        {stats.map(({ label, value }) => (
          <div key={label}>
            <small>{label}</small>
            <strong>{value}</strong>
          </div>
        ))}
      </div>
      <div className="activity-caption">
        <span>{caption}</span>
        <small>Queries</small>
      </div>
    </>
  );
}

function ActivityCards({
  range,
  onRangeChange,
  go,
}: Readonly<{
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  // The device list is ordered by recency. Query rankings come from the log totals.
  const seenQuery = useSeenDevices({ ...rangeParams, limit: 1 }, { keepPrevious });
  const unifiClientsQuery = useUnifiClients();
  const profilesQuery = useEntities("profiles");
  const totalsQuery = useLogTotals({ ...rangeParams, most: true }, { keepPrevious });
  // Named apart from the reads: during an outage they keep the last window's data.
  const seen = useLastRead(seenQuery, range).data;
  const totals = useLastRead(totalsQuery, range).data;

  const onlineClients = (unifiClientsQuery.data ?? []).filter((c) => c.active).length;
  const unavailableClients = unifiClientsQuery.isPending ? <Loading layout="text">Loading clients…</Loading> : "—";
  const clientSummary = unifiClientsQuery.data
    ? `${fmt(onlineClients)} / ${fmt(unifiClientsQuery.data.length)}`
    : unavailableClients;
  const topDevices = totals?.most?.devices;
  const topClients = useMemo(
    () => rankedClients(topDevices ?? [], unifiClientsQuery.data ?? []),
    [topDevices, unifiClientsQuery.data],
  );
  const activeProfiles = totals?.most?.profiles ?? [];
  const partialProfiles = Boolean(
    totals && (!totals.complete || activeProfiles.length >= 100),
  );
  const logsExpired = useMemo(() => {
    const t = totals;
    if (!t) return false;
    const fromMs = Date.parse(t.from);
    const toMs = Date.parse(t.to);
    return Number.isFinite(fromMs) && Number.isFinite(toMs) && fromMs >= toMs;
  }, [totals]);

  const error = seenQuery.error ?? profilesQuery.error ?? totalsQuery.error ?? unifiClientsQuery.error;
  const rankingReady = !logsExpired && Boolean(totals?.most);
  const clientsReady = rankingReady && Boolean(unifiClientsQuery.data);
  const seenRange = seen?.range;
  const since = seenRange?.clipped && !logsExpired ? Date.parse(seenRange.from) : null;
  const activityRange = since === null ? rangeLabel(range) : timestamp(since, `Since ${windowTime(since)}`);

  return (
    <div className="activity-cards">
      {Boolean(error) && (
        <RangeErrorNote
          error={error}
          title="Could not load active device and profile telemetry"
          onRetry={() => {
            void seenQuery.refetch();
            void unifiClientsQuery.refetch();
            void profilesQuery.refetch();
            void totalsQuery.refetch();
          }}
          onResetRange={onRangeChange}
        />
      )}
      <PartialResultsNote range={seenRange} />
      {logsExpired && (
        <Note severity="warning" title="Query logs outside retention">
          <p>Query log activity for this range is no longer retained.</p>
        </Note>
      )}
      {!logsExpired && totals && !totals.complete && (
        <Note severity="warning" title="Partial client and profile activity">
          <p>
            Core reached its 74-partition query log limit. Client and profile rankings start at {timestamp(totals.from)}.
          </p>
        </Note>
      )}
      <DashboardCard
        title="Devices"
        icon={Monitor}
        action={
          <div className="row">
            <small>{activityRange}</small>
            <HeaderLink link={go.link("clients")} label="Clients" />
          </div>
        }
      >
        <ActivityFigures
          stats={[
            { label: "Active devices", value: formatSeenDevicesCount(seenQuery.isPending, Boolean(seenQuery.error), seen) },
            {
              label: "Online / listed now",
              value: clientSummary,
            },
          ]}
          caption={topDevices?.length === 10 ? "Clients in the top 10 devices" : "Most active clients"}
        />
        {(unifiClientsQuery.isPending || totalsQuery.isPending) && <Loading>Loading client rankings…</Loading>}
        {clientsReady && topClients.length === 0 && <p>No listed clients among the most active devices.</p>}
        {clientsReady && topClients.map(({ row, count }) => (
          <LinkRow
            key={row.rowId}
            go={go}
            page="clients"
            id={row.rowId}
            label={escapeControl(row.name)}
            icon={<DeviceArt device={{ name: row.name }} size={20} />}
            meta={<>{fmt(count)} <span className="sr">queries</span></>}
          />
        ))}
      </DashboardCard>
      <DashboardCard
        title="Profiles"
        icon={Shield}
        action={
          <div className="row">
            <small>{activityRange}</small>
            <HeaderLink link={go.link("profiles")} label="All profiles" />
          </div>
        }
      >
        <ActivityFigures
          stats={[
            {
              label: "Active profiles",
              value: formatActiveProfilesCount(
                totalsQuery.isPending, Boolean(totalsQuery.error), logsExpired,
                totals ? activeProfiles.length : undefined, partialProfiles,
              ),
            },
            {
              label: "Configured profiles",
              value: formatConfiguredProfilesCount(profilesQuery.isPending, Boolean(profilesQuery.error), profilesQuery.data?.length),
            },
          ]}
          caption="Most active profiles"
        />
        {totalsQuery.isPending && <Loading>Loading profile rankings…</Loading>}
        {rankingReady && activeProfiles.length === 0 && <p>No profile activity recorded.</p>}
        {rankingReady && activeProfiles.slice(0, 4).map((item) => {
          const profile = profilesQuery.data?.find((p) => p.id === item.key);
          return (
            <LinkRow
              key={item.key}
              go={go}
              page="profiles"
              id={item.key}
              label={profile ? <ProfileLabel profile={profile} /> : escapeControl(item.key)}
              meta={<>{fmt(item.count)} <span className="sr">queries</span></>}
            />
          );
        })}
      </DashboardCard>
    </div>
  );
}

export function LiveOverview({
  go,
  range,
  onRangeChange,
}: Readonly<{
  go: Go;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  return (
    <div className="dashboard">
      <DnsActivityCard range={range} onRangeChange={onRangeChange} go={go} />
      <NeedsAttentionCard go={go} />
      <RecordChangesCard range={range} onRangeChange={onRangeChange} go={go} />
      <ActivityCards range={range} onRangeChange={onRangeChange} go={go} />
    </div>
  );
}
