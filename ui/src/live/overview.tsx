import { useMemo, useState, type ReactNode } from "react";
import { ArrowUpRight, Monitor, Router, Server, Shield } from "lucide-react";
import { errorMessage } from "@/api/errors";
import type { ConnectionState } from "@/api/events";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { useMetricsRange } from "@/api/queries/metrics";
import { useLogTotals, useSeenDevices } from "@/api/queries/telemetry";
import { useUnifiClients } from "@/api/queries/unifi";
import { connectionWords } from "@/features/edges/facts";
import {
  buildOverviewDnsMetrics,
  buildOverviewRecordChanges,
  metricsRangeParams,
  OVERVIEW_DNS_SERIES,
  OVERVIEW_FEED_CHANGE_SERIES,
  type OverviewDnsBucket,
  type OverviewDnsSummary,
} from "@/features/status/metrics";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { ChartFilters, ChartTotal } from "../../console/chart-filters";
import { ChangeChart, ChartBars, type ChartPart, type ChartPoint } from "../../console/charts";
import { scopedQueriesFilters } from "./edge-telemetry";
import { guardDisplay } from "./edges";
import {
  AlertIcon,
  FactList,
  LinkRow,
  Note,
  Section,
  State,
  type AlertSeverity,
} from "../../console/primitives";
import { fmt, severityRank, type Go } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { rangeLabel, tickTime, type TimeSpan } from "../../console/time-span";
import { useLiveSession } from "./provider";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";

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
  const tick = tickTime(range);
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
    body = <p>Loading DNS activity…</p>;
  } else {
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
          {first && last && (
            <div className={range.hours ? "ticks" : "ticks zoomed"}>
              <span>{timestamp(first.time, tick(first.time), { inline: true })}</span>
              <span>
                {timestamp(last.end ?? range.to, range.hours ? "Now" : tick(last.end ?? range.to), { inline: true })}
              </span>
            </div>
          )}
        </div>
      </>
    );
  }

  return (
    <div className="dash-card wide">
      <Section
        title={
          <>
            DNS activity {summary && <ChartTotal total={summary.totals.total} visible={visible} />}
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
      </Section>
    </div>
  );
}

function NeedsAttentionCard({ go }: Readonly<{ go: Go }>) {
  const alertsQuery = useOpenAlerts();
  const openAlerts = useMemo(() => {
    const items = [...(alertsQuery.data ?? [])];
    items.sort((a, b) => {
      const rankDiff = severityRank[asSeverity(b.severity)] - severityRank[asSeverity(a.severity)];
      if (rankDiff !== 0) return rankDiff;
      return b.last_seen.localeCompare(a.last_seen);
    });
    return items;
  }, [alertsQuery.data]);
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);

  const alertLinkLabel = openAlerts.length === 1 ? "View 1 alert" : `View all ${fmt(openAlerts.length)} alerts`;

  let action: ReactNode = <small>No open alerts</small>;
  if (alertsQuery.isPending) action = <small>Loading…</small>;
  else if (openAlerts.length > 0) {
    action = (
      <a className="text-link" {...go.link("alerts")}>
        {alertLinkLabel} <ArrowUpRight />
      </a>
    );
  }

  let body: ReactNode;
  if (alertsQuery.error && !alertsQuery.data) {
    body = (
      <Note severity="critical" title="Could not load open alerts">
        <p>{errorMessage(alertsQuery.error)}</p>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" onClick={() => void alertsQuery.refetch()}>
            Retry
          </button>
        </div>
      </Note>
    );
  } else if (alertsQuery.isPending) {
    body = <p>Loading open alerts…</p>;
  } else if (openAlerts.length === 0) {
    body = <p>No open alerts.</p>;
  } else {
    body = (
      <>
        {alertsQuery.error && (
          <Note
            severity="warning"
            title="Could not refresh open alerts"
            action={
              <button type="button" className="text-link" onClick={() => void alertsQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(alertsQuery.error)}</p>
          </Note>
        )}
        {openAlerts.slice(0, 6).map((a) => (
          <a key={a.id} className="attention" {...go.link("alerts", String(a.id))}>
            <AlertIcon severity={asSeverity(a.severity)} state={a.state} />
            <span>
              {displayText(a.title, flagged)}
              <small>{relativeTime(a.last_seen, undefined, { inline: true })}</small>
            </span>
          </a>
        ))}
      </>
    );
  }

  return (
    <div className="dash-card attention-list">
      <Section title="Needs attention" action={action}>
        {body}
      </Section>
    </div>
  );
}

function RecordChangesCard({
  range,
  onRangeChange,
}: Readonly<{
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const metricsQuery = useMetricsRange(OVERVIEW_FEED_CHANGE_SERIES, rangeParams, "all", {
    keepPrevious: Boolean(range.hours),
  });
  const chart = metricsQuery.data;
  const changes = useMemo(
    () => (chart ? buildOverviewRecordChanges(chart, range, { completedOnly: true, now: range.to }) : []),
    [chart, range],
  );
  const tick = tickTime(range);
  const first = changes[0];
  const last = changes.at(-1);
  const hasGaps = changes.some((c) => c.added === null && c.removed === null);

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
  } else if (metricsQuery.isPending) {
    body = <p>Loading record changes…</p>;
  } else if (!first || !last) {
    body = <p>No feed update readings in this time range.</p>;
  } else {
    body = (
      <div className="large">
        <ClippedRangeNote range={chart?.range} />
        {hasGaps && <p className="amber">Incomplete data · Stripes mark missing readings.</p>}
        <ChangeChart
          key={`${range.from}-${range.to}`}
          series={changes}
          label="Record changes across all feeds"
          range={range}
        />
        <div className={range.hours ? "ticks" : "ticks zoomed"}>
          <span>{timestamp(first.time, tick(first.time), { inline: true })}</span>
          <span>{timestamp(last.end, range.hours ? "Now" : tick(last.end), { inline: true })}</span>
        </div>
      </div>
    );
  }

  return (
    <div className="dash-card record-changes">
      <Section title="Record changes" action={<small>{rangeLabel(range)}</small>}>
        {body}
      </Section>
    </div>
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
): string {
  if (isPending) return "…";
  if ((hasError && count === undefined) || expired) return "—";
  const n = count ?? 0;
  return `${fmt(n)}${n >= 100 ? "+" : ""}`;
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
  const seenQuery = useSeenDevices({ ...rangeParams, limit: 1000 }, { keepPrevious });
  const unifiClientsQuery = useUnifiClients();
  const profilesQuery = useEntities("profiles");
  const totalsQuery = useLogTotals({ ...rangeParams, most: true }, { keepPrevious });

  const onlineClients = (unifiClientsQuery.data ?? []).filter((c) => c.active).length;
  const totalClients = unifiClientsQuery.data?.length ?? 0;
  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
  const activeProfiles = totalsQuery.data?.most?.profiles ?? [];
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
    <section className="live-card">
      <h2>
        <Monitor size={16} />
        Devices &amp; profiles
      </h2>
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
      <FactList
        rows={[
          {
            label: `Active devices (${rangeLabel(range)})`,
            value: formatSeenDevicesCount(seenQuery.isPending, Boolean(seenQuery.error), seenQuery.data),
          },
          ...(totalClients > 0
            ? [{ label: "Online UniFi clients", value: `${fmt(onlineClients)} / ${fmt(totalClients)}` }]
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
      <div className="live-banner-actions">
        <a className="text-link" {...go.link("clients")}>
          Client devices <ArrowUpRight size={14} />
        </a>
        <a className="text-link" {...go.link("profiles")}>
          Profiles <ArrowUpRight size={14} />
        </a>
      </div>
    </section>
  );
}

function GatewaysCard({ go }: Readonly<{ go: Go }>) {
  const edgesQuery = useEdges();
  const edges = edgesQuery.data ?? [];
  const onlineEdges = edges.filter((e) => e.status?.online).length;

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
          edges.slice(0, 6).map((e) => {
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
          })
        )}
      </>
    );
  }

  return (
    <section className="live-card">
      <h2>
        <Router size={16} />
        Gateways ({edgesQuery.isPending ? "…" : `${fmt(onlineEdges)} / ${fmt(edges.length)} online`})
      </h2>
      {body}
    </section>
  );
}

function CoreIdentityCard({ go }: Readonly<{ go: Go }>) {
  const { identity, identityQuery, connection } = useLiveSession();
  const versionText = identity ? escapeControl(identity.version) : "Loading…";
  const instanceText = identity ? escapeControl(identity.instance_id) : "—";

  return (
    <section className="live-card">
      <h2>
        <Server size={16} />
        Picket Core
      </h2>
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
      <div className="live-banner-actions">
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
    </section>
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
    <div className="live-scroll">
      <div className="dashboard">
        <DnsActivityCard range={range} onRangeChange={onRangeChange} go={go} />
        <NeedsAttentionCard go={go} />
        <RecordChangesCard range={range} onRangeChange={onRangeChange} />
      </div>
      <div className="live-card-grid">
        <ActiveDevicesAndProfilesCard range={range} onRangeChange={onRangeChange} go={go} />
        <GatewaysCard go={go} />
        <CoreIdentityCard go={go} />
      </div>
    </div>
  );
}
