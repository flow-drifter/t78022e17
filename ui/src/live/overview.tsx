import { useMemo, useState, type ComponentProps, type ReactNode } from "react";
import { ArrowUpRight, Monitor, Router, Server, Shield } from "lucide-react";
import { errorMessage } from "@/api/errors";
import type { ConnectionState } from "@/api/events";
import { useAlertKinds, useAttention } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { useMetricsRange } from "@/api/queries/metrics";
import { useLogTotals, useSeenDevices } from "@/api/queries/telemetry";
import { useUnifiClients } from "@/api/queries/unifi";
import type { AlertGroup, Waiting, WatchedCondition } from "@/api/types";
import { connectionWords } from "@/features/edges/facts";
import { useReadAgainWhenSilent } from "@/features/network/freshness";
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
import { ChangeChart, ChartBars, type ChartPart, type ChartPoint } from "../../console/charts";
import { guardDisplay } from "@/features/edges/guard";
import { scopedQueriesFilters } from "./edge-telemetry";
import {
  AlertIcon,
  FactList,
  LinkRow,
  Note,
  Section,
  State,
  type AlertSeverity,
} from "../../console/primitives";
import { CREATE_ID, fmt, type Go, type LinkProps } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { rangeLabel, tickTime, type TimeSpan } from "../../console/time-span";
import { edgeName } from "./alerts";
import { useLiveSession } from "./provider";
import { ChartLoading } from "./chart-loading";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";

const MAX_ATTENTION_GROUPS = 6;
const MAX_WATCHED_CONDITIONS = 4;
const MAX_GATEWAY_PREVIEW = 6;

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

function connectionTone(connection: ConnectionState): string {
  if (connection === "open") return "green";
  if (connection === "connecting") return "amber";
  return "red";
}

function connectionLabel(connection: ConnectionState): string {
  if (connection === "open") return "Connected";
  if (connection === "connecting") return "Connecting";
  return "Disconnected";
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
  const chart = metricsQuery.data;

  const summary = useMemo(
    () => (chart ? buildOverviewDnsMetrics(chart, range, { completedOnly: true, now: range.to }) : null),
    [chart, range],
  );

  const visible = summary ? visibleDnsTotal(summary, selected) : 0;
  const points = useMemo(
    () => (summary ? summary.points.map((p) => buildDnsChartPoint(p, selected)) : []),
    [summary, selected],
  );
  const first = points[0];
  const last = points.at(-1);

  let body: ReactNode;
  if (metricsQuery.error) {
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
        <p>No DNS telemetry in this time range.</p>
      </>
    );
  } else {
    const endInstant = last.end ?? range.to;
    body = (
      <>
        <ClippedRangeNote range={chart?.range} />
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
        {summary.hasGaps && (
          <p className="amber">
            {summary.stale ? "Stale data" : "Incomplete data"} · Stripes mark missing readings.
          </p>
        )}
        <div className="large">
          <ChartBars
            unit="Queries"
            summary={`DNS activity (${rangeLabel(range)})`}
            points={points}
          />
          <div className={range.hours ? "ticks" : "ticks zoomed"}>
            <span>{timestamp(first.time, formatChartTick(first.time, range), { inline: true })}</span>
            <span>{timestamp(endInstant, formatChartTick(endInstant, range), { inline: true })}</span>
          </div>
        </div>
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
  if (attentionQuery.isPending) action = <small>Loading…</small>;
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
    body = <p>Loading attention summary…</p>;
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
): string {
  if (isPending) return "…";
  if (hasError && !data) return "—";
  if (!data) return "0";
  return `${fmt(data.total)}${data.complete ? "" : "+"}`;
}

function formatConfiguredProfilesCount(
  isPending: boolean,
  hasError: boolean,
  count: number | undefined,
): string {
  if (isPending) return "…";
  if (hasError && count === undefined) return "—";
  return fmt(count ?? 0);
}

function formatActiveProfilesCount(
  isPending: boolean,
  hasError: boolean,
  expired: boolean,
  count: number | undefined,
  partial: boolean,
): string {
  if (isPending) return "…";
  if ((hasError && count === undefined) || expired) return "—";
  const n = count ?? 0;
  return `${fmt(n)}${partial ? "+" : ""}`;
}

function ActiveDevicesAndProfilesCard({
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
  // Only the total is shown, not the devices.
  const seenQuery = useSeenDevices({ ...rangeParams, limit: 1 }, { keepPrevious });
  const unifiClientsQuery = useUnifiClients();
  const profilesQuery = useEntities("profiles");
  const totalsQuery = useLogTotals({ ...rangeParams, most: true }, { keepPrevious });

  const onlineClients = (unifiClientsQuery.data ?? []).filter((c) => c.active).length;
  const totalClients = unifiClientsQuery.data?.length ?? 0;
  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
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

  const profileNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of profiles) {
      if (p.id) map.set(p.id, escapeControl(p.name || p.id));
    }
    return map;
  }, [profiles]);

  const error = seenQuery.error ?? profilesQuery.error ?? totalsQuery.error ?? unifiClientsQuery.error;

  return (
    <DashboardCard
      title="Devices &amp; profiles"
      icon={Monitor}
      action={
        <div className="row">
          <a className="text-link" {...go.link("clients")}>
            Client devices <ArrowUpRight size={14} />
          </a>
          <a className="text-link" {...go.link("profiles")}>
            Profiles <ArrowUpRight size={14} />
          </a>
        </div>
      }
    >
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
      <ClippedRangeNote range={seenQuery.data?.range} />
      {logsExpired && totalsQuery.data && (
        <Note severity="warning" title="Query logs outside retention">
          <p>Query log activity for this range is no longer retained.</p>
        </Note>
      )}
      {!logsExpired && totalsQuery.data && !totalsQuery.data.complete && (
        <Note severity="warning" title="Partial profile activity">
          <p>
            Core reached its 74-partition query log limit; active profile counts reflect queries from{" "}
            {timestamp(totalsQuery.data.from)}.
          </p>
        </Note>
      )}
      <FactList
        rows={[
          {
            label: `Active devices (${rangeLabel(range)})`,
            value: formatSeenDevicesCount(seenQuery.isPending, Boolean(seenQuery.error), seenQuery.data),
          },
          ...(totalClients > 0
            ? [{ label: "Online / listed clients", value: `${fmt(onlineClients)} / ${fmt(totalClients)}` }]
            : []),
          {
            label: "Configured profiles",
            value: formatConfiguredProfilesCount(
              profilesQuery.isPending,
              Boolean(profilesQuery.error),
              profilesQuery.data?.length,
            ),
          },
          {
            label: `Active profiles (${rangeLabel(range)})`,
            value: formatActiveProfilesCount(
              totalsQuery.isPending,
              Boolean(totalsQuery.error),
              logsExpired,
              totalsQuery.data ? activeProfiles.length : undefined,
              partialProfiles,
            ),
          },
        ]}
      />
      {activeProfiles.length > 0 && (
        <>
          {activeProfiles.slice(0, 4).map((item) => (
            <LinkRow
              key={item.key}
              go={go}
              page="profiles"
              id={item.key}
              label={profileNames.get(item.key) ?? escapeControl(item.key)}
              meta={`${fmt(item.count)} queries`}
              icon={<Shield size={16} />}
            />
          ))}
        </>
      )}
    </DashboardCard>
  );
}

function GatewaysCard({ go }: Readonly<{ go: Go }>) {
  const edgesQuery = useEdges();
  const edges = edgesQuery.data ?? [];
  useReadAgainWhenSilent(edges.map((e) => e.status ?? undefined), { refreshList: true });
  const onlineEdges = edges.filter((e) => e.status?.online).length;
  const onlineSummary = edgesQuery.isPending ? "…" : `${fmt(onlineEdges)} / ${fmt(edges.length)} online`;

  let body: ReactNode;
  if (edgesQuery.error && !edgesQuery.data) {
    body = (
      <Note severity="critical" title="Could not load gateways">
        <p>{errorMessage(edgesQuery.error)}</p>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" onClick={() => void edgesQuery.refetch()}>
            Retry
          </button>
        </div>
      </Note>
    );
  } else if (edgesQuery.isPending) {
    body = <p>Loading gateways…</p>;
  } else {
    body = (
      <>
        {edgesQuery.error && (
          <Note
            severity="warning"
            title="Could not refresh gateways"
            action={
              <button type="button" className="text-link" onClick={() => void edgesQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(edgesQuery.error)}</p>
          </Note>
        )}
        {edges.length === 0 ? (
          <p>No gateways registered.</p>
        ) : (
          <>
            {edges.slice(0, MAX_GATEWAY_PREVIEW).map((e) => {
              const id = e.id ?? "";
              const conn = connectionWords(e.status?.online, e.status?.last_seen);
              const guard = guardDisplay(e.status?.guard);
              const statusText = `${conn.word} · Guard: ${guard.label}`;
              return (
                <LinkRow
                  key={id}
                  go={go}
                  page="unifi"
                  id={id}
                  label={escapeControl(e.name || id)}
                  meta={statusText}
                  icon={<Router size={16} />}
                />
              );
            })}
            {edges.length > MAX_GATEWAY_PREVIEW && (
              <p className="muted">
                Showing {fmt(MAX_GATEWAY_PREVIEW)} of {fmt(edges.length)} gateways.
              </p>
            )}
          </>
        )}
      </>
    );
  }

  return (
    <DashboardCard
      title={`Gateways (${onlineSummary})`}
      icon={Router}
      action={
        <div className="row">
          <a className="text-link" {...go.link("unifi")}>
            UniFi Devices <ArrowUpRight size={14} />
          </a>
        </div>
      }
    >
      {body}
    </DashboardCard>
  );
}

function CoreIdentityCard({ go }: Readonly<{ go: Go }>) {
  const { identity, identityQuery, connection } = useLiveSession();
  const versionText = identity ? escapeControl(identity.version) : "Loading…";
  const instanceText = identity ? escapeControl(identity.instance_id) : "—";

  return (
    <DashboardCard
      title="Picket Core"
      icon={Server}
      action={
        <div className="row">
          <a className="text-link" {...go.link("health")}>
            System status <ArrowUpRight size={14} />
          </a>
          <a className="text-link" {...go.link("admin")}>
            Administration <ArrowUpRight size={14} />
          </a>
          <a className="text-link" {...go.link("diagnostics", "core")}>
            Core logs <ArrowUpRight size={14} />
          </a>
        </div>
      }
    >
      {identityQuery.error && !identity ? (
        <Note severity="critical" title="Could not load Core identity">
          <p>{errorMessage(identityQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void identityQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      ) : (
        <>
          {identityQuery.error && (
            <Note
              severity="warning"
              title="Could not refresh Core identity"
              action={
                <button type="button" className="text-link" onClick={() => void identityQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(identityQuery.error)}</p>
            </Note>
          )}
          <FactList
            rows={[
              { label: "Version", value: versionText },
              {
                label: "Live events",
                value: (
                  <State key="conn" tone={connectionTone(connection)}>
                    {connectionLabel(connection)}
                  </State>
                ),
              },
              ...(identity?.started_at ? [{ label: "Started", value: relativeTime(identity.started_at) }] : []),
              { label: "Instance ID", value: instanceText },
            ]}
          />
        </>
      )}
    </DashboardCard>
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
      <ActiveDevicesAndProfilesCard range={range} onRangeChange={onRangeChange} go={go} />
      <GatewaysCard go={go} />
      <CoreIdentityCard go={go} />
    </div>
  );
}
