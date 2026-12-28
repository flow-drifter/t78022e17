import { useMemo, useState, type ComponentProps, type ReactNode } from "react";
import { ArrowUpRight, Monitor, Shield } from "lucide-react";
import { errorMessage, retainedFromOf } from "@/api/errors";
import { useAlertKinds, useAttention } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { useMetricsRange } from "@/api/queries/metrics";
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
import { ChangeChart, ChartBars, expiredChartPoints, type ChartPart, type ChartPoint } from "../../console/charts";
import { DeviceArt } from "../../console/art";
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
import { Loading } from "./loading";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";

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

const DNS_DECISIONS = [
  { id: "Allowed", colour: "blue", bar: "blue-fill", field: "allowed" },
  { id: "Blocked", colour: "red", bar: "coral", field: "blocked" },
  { id: "Refused", colour: "amber", bar: "gold", field: "refused" },
  { id: "Failed", colour: "violet", bar: "violet", field: "failed" },
  { id: "Rewritten", colour: "teal", bar: "teal", field: "rewritten" },
] as const;

function asSeverity(s: string): AlertSeverity {
  if (s === "critical" || s === "warning" || s === "info") return s;
  return "info";
}

function buildDnsChartPoint(p: OverviewDnsBucket, selected: readonly string[]): ChartPoint {
  if (p.total === null) {
    return { time: p.time, end: p.end, total: null, parts: [], missing: true };
  }
  const activeItems =
    selected.length > 0 ? DNS_DECISIONS.filter((d) => selected.includes(d.id)) : DNS_DECISIONS;
  const parts: ChartPart[] = activeItems.map((d) => [d.bar, p[d.field], d.id]);
  const total = selected.length > 0 ? parts.reduce((sum, [, count]) => sum + count, 0) : p.total;
  return { time: p.time, end: p.end, total, parts };
}

function visibleDnsTotal(summary: OverviewDnsSummary, selected: readonly string[]): number {
  if (selected.length === 0) return summary.totals.total;
  return DNS_DECISIONS.filter((d) => selected.includes(d.id)).reduce(
    (sum, d) => sum + summary.totals[d.field],
    0,
  );
}

function DnsActivityPlot({ points, range }: Readonly<{ points: ChartPoint[]; range: TimeSpan }>) {
  const start = points[0]?.time ?? range.from;
  const end = points.at(-1)?.end ?? range.to;
  return (
    <div className="large">
      <ChartBars unit="Queries" summary={`DNS activity (${rangeLabel(range)})`} points={points} />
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
  const [selected, setSelected] = useState<string[]>([]);
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const queriesFilters = useMemo(() => scopedQueriesFilters(range, selected), [range, selected]);
  const metricsQuery = useMetricsRange(OVERVIEW_DNS_SERIES, rangeParams, "all", {
    keepPrevious: Boolean(range.hours),
  });
  // A previous clipped response belongs to the old window, including its cutoff.
  const chart = metricsQuery.isPlaceholderData && metricsQuery.data.range.clipped ? undefined : metricsQuery.data;
  const cutoff = metricsQuery.error
    ? retainedFromOf(metricsQuery.error)
    : chart?.range.clipped ? chart.range.retained_from : null;
  const expired = useMemo(() => expiredChartPoints(range, cutoff, chart?.step_s), [range, cutoff, chart?.step_s]);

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
  if (metricsQuery.error && expired.at(-1)?.end === range.to) {
    body = (
      <>
        <DnsActivityPlot points={expired} range={range} />
        <button type="button" className="text-link" onClick={() => onRangeChange(presetRange(DEFAULT_PRESET_HOURS))}>
          Reset to last 24 hours
        </button>
      </>
    );
  } else if (metricsQuery.error) {
    body = (
      <RangeErrorNote
        error={metricsQuery.error}
        title="Could not load DNS activity"
        onRetry={() => void metricsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (metricsQuery.isPending || !summary) {
    body = <ChartLoading layout="dashboard" message="Loading DNS activity…" />;
  } else if (!summary.points.length) {
    body = (
      <>
        <ClippedRangeNote range={chart?.range} />
        <p>No complete intervals in this time range.</p>
      </>
    );
  } else {
    body = (
      <>
        <ClippedRangeNote range={chart?.range} hideClipped={expired.length > 0} />
        {summary.hasSamples ? (
          <ChartFilters
            className="decision-figures figures dashboard-figures"
            label="Filter by decision"
            items={DNS_DECISIONS.map(({ id, colour }) => ({ id, colour }))}
            selected={selected}
            onChange={setSelected}
          >
            {(name) => {
              const def = DNS_DECISIONS.find((d) => d.id === name);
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
        {(summary.hasSamples || expired.length > 0) && <DnsActivityPlot points={points} range={range} />}
      </>
    );
  }

  return (
    <DashboardCard
      className="wide"
      title={
        <>
          DNS activity {summary?.hasSamples && <ChartTotal total={summary.totals.total} visible={visible} />}
        </>
      }
      action={
        <span className="row">
          <small>{rangeLabel(range)}</small>
          <a className="text-link" {...go.link("queries", undefined, undefined, undefined, undefined, queriesFilters)}>
            View in Queries <ArrowUpRight size={14} />
          </a>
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
      <a className="text-link" {...go.link("alerts")}>
        {alertLinkLabel} <ArrowUpRight />
      </a>
    );
  }

  let body: ReactNode;
  if (attentionQuery.error && !attention) {
    body = (
      <Note severity="critical" title="Could not load attention summary">
        <p>{errorMessage(attentionQuery.error)}</p>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" onClick={() => void attentionQuery.refetch()}>
            Retry
          </button>
        </div>
      </Note>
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
          <Note
            severity="warning"
            title="Could not refresh attention summary"
            action={
              <button type="button" className="text-link" onClick={() => void attentionQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(attentionQuery.error)}</p>
          </Note>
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
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const metricsQuery = useMetricsRange(OVERVIEW_FEED_CHANGE_SERIES, rangeParams, "all", {
    keepPrevious: Boolean(range.hours),
  });
  const chart = metricsQuery.data;
  const summary = useMemo(
    () => (chart ? buildOverviewRecordChangesSummary(chart, range, { completedOnly: true, now: range.to }) : null),
    [chart, range],
  );
  const changes = summary?.points ?? [];
  const first = changes[0];
  const last = changes.at(-1);

  let body: ReactNode;
  if (metricsQuery.error) {
    body = (
      <RangeErrorNote
        error={metricsQuery.error}
        title="Could not load record changes"
        onRetry={() => void metricsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (metricsQuery.isPending || !summary) {
    body = <ChartLoading layout="change" message="Loading record changes…" />;
  } else if (!first || !last) {
    body = (
      <>
        <ClippedRangeNote range={chart?.range} />
        <p>No complete intervals in this time range.</p>
      </>
    );
  } else if (!summary.hasSamples) {
    body = (
      <>
        <ClippedRangeNote range={chart?.range} />
        <p>No feed update telemetry in this time range.</p>
      </>
    );
  } else {
    body = (
      <div className="large">
        <ClippedRangeNote range={chart?.range} />
        {summary.hasGaps && (
          <p className="amber">
            {summary.stale ? "Stale data" : "Incomplete data"} · Stripes mark missing readings.
          </p>
        )}
        <ChangeChart
          key={`${range.from}-${range.to}`}
          series={changes}
          label="Record changes across all feeds"
          range={range}
        />
        <div className={range.hours ? "ticks" : "ticks zoomed"}>
          <span>{timestamp(first.time, formatChartTick(first.time, range), { inline: true })}</span>
          <span>{timestamp(last.end, formatChartTick(last.end, range), { inline: true })}</span>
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
          <a className="text-link" {...go.link("feeds")}>
            All feeds <ArrowUpRight />
          </a>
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
    if (!row || matches.length !== 1 || (item.id && item.id !== row.client?.id)) return [];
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

  const onlineClients = (unifiClientsQuery.data ?? []).filter((c) => c.active).length;
  const unavailableClients = unifiClientsQuery.isPending ? <Loading layout="text">Loading clients…</Loading> : "—";
  const clientSummary = unifiClientsQuery.data
    ? `${fmt(onlineClients)} / ${fmt(unifiClientsQuery.data.length)}`
    : unavailableClients;
  const topDevices = totalsQuery.data?.most?.devices;
  const topClients = useMemo(
    () => rankedClients(topDevices ?? [], unifiClientsQuery.data ?? []),
    [topDevices, unifiClientsQuery.data],
  );
  const activeProfiles = totalsQuery.data?.most?.profiles ?? [];
  const partialProfiles = Boolean(
    totalsQuery.data && (!totalsQuery.data.complete || activeProfiles.length >= 100),
  );
  const logsExpired = useMemo(() => {
    const t = totalsQuery.data;
    if (!t) return false;
    const fromMs = Date.parse(t.from);
    const toMs = Date.parse(t.to);
    return Number.isFinite(fromMs) && Number.isFinite(toMs) && fromMs >= toMs;
  }, [totalsQuery.data]);

  const error = seenQuery.error ?? profilesQuery.error ?? totalsQuery.error ?? unifiClientsQuery.error;
  const rankingReady = !logsExpired && Boolean(totalsQuery.data?.most);
  const clientsReady = rankingReady && Boolean(unifiClientsQuery.data);
  const seenRange = seenQuery.data?.range;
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
      <ClippedRangeNote range={seenRange} hideClipped />
      {logsExpired && (
        <Note severity="warning" title="Query logs outside retention">
          <p>Query log activity for this range is no longer retained.</p>
        </Note>
      )}
      {!logsExpired && totalsQuery.data && !totalsQuery.data.complete && (
        <Note severity="warning" title="Partial client and profile activity">
          <p>
            Core reached its 74-partition query log limit. Client and profile rankings start at {timestamp(totalsQuery.data.from)}.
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
            { label: "Active devices", value: formatSeenDevicesCount(seenQuery.isPending, Boolean(seenQuery.error), seenQuery.data) },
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
            icon={<DeviceArt device={{ name: row.name }} thumbnail={row.client?.icon} size={20} />}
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
                totalsQuery.data ? activeProfiles.length : undefined, partialProfiles,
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
