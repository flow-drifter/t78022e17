import { useMemo, useState, type ReactNode } from "react";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useCoverage, useFirstReading, useMetricsRange } from "@/api/queries/metrics";
import { useLogsPage, useLogTotals, type LogsScope, type LogTotalsView } from "@/api/queries/telemetry";
import type { ChartLine, EdgeView, LogRecord, TopItem } from "@/api/types";
import {
  buildEdgePerformance,
  chartIntervals,
  EDGE_PERFORMANCE_SERIES,
  metricsRangeParams,
} from "@/features/status/metrics";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { ChartFilters, ChartTotal } from "../../console/chart-filters";
import { ChartBars, expiredChartPoints, markBeforeLog, type ChartPart, type ChartPoint } from "../../console/charts";
import { DECISIONS } from "../../console/decisions";
import { FactList, HeaderLink, LinkRow, Note, Section } from "../../console/primitives";
import { EdgePerformanceView, EdgeResourceTitle, LatencyChoice } from "../../console/resource-charts";
import { cleanLiveFilters, fmt, type Go, type LiveFilters } from "../../console/routes";
import { useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { rangeLabel, tickTime, type TimeSpan } from "../../console/time-span";
import { useDecisions, useView } from "../../console/view-state";
import { QueryResult } from "./query-result";
import { Loading } from "./loading";
import { ChartLoading, LatencyLoading, MetricLoading, RecentQueriesLoading, ResourceChartsLoading } from "./chart-loading";
import { buildQueryWindowFilters } from "./queries";
import { useLastRead } from "./read-note";
import { PartialResultsNote, RangeErrorNote } from "./time-range";
import { ProfileName } from "./profile-label";

function recordLinePoints(
  line: ChartLine,
  rangeEndMs: number,
  timestamps: Set<number>,
  byDecision: Map<string, Map<number, number | null>>,
): void {
  const decision = line.labels.decision;
  if (!decision) return;
  let map = byDecision.get(decision);
  if (!map) {
    map = new Map();
    byDecision.set(decision, map);
  }
  for (const [ts, val] of line.points) {
    // Clamp to the half-open [from, to) range so an exact step-boundary `to` does not add an extra bucket.
    if (ts * 1000 >= rangeEndMs) continue;
    timestamps.add(ts);
    if (val !== null && Number.isFinite(val)) {
      map.set(ts, (map.get(ts) ?? 0) + val);
    } else if (!map.has(ts)) {
      map.set(ts, null);
    }
  }
}

function buildDecisionPointAt(
  ts: number,
  stepMs: number,
  range: TimeSpan,
  byDecision: ReadonlyMap<string, ReadonlyMap<number, number | null>>,
  activeDecisions: readonly (typeof DECISIONS)[number][],
): ChartPoint {
  const time = Math.max(range.from, ts * 1000);
  const end = Math.min(range.to, ts * 1000 + stepMs);
  const parts: ChartPart[] = [];
  let total = 0;
  for (const item of activeDecisions) {
    const map = byDecision.get(item.id);
    if (!map?.has(ts)) continue;
    const v = map.get(ts);
    if (v === null || v === undefined) {
      return { time, end, total: null, parts: [], missing: true };
    }
    const count = Math.round(v);
    total += count;
    parts.push([item.bar, count, item.label]);
  }
  return { time, end, total, parts };
}

export function buildDecisionLinePoints(
  lines: readonly ChartLine[],
  stepS: number,
  range: TimeSpan,
  selectedLabels: readonly string[],
): ChartPoint[] {
  const stepMs = Math.max(1, stepS) * 1000;
  const timestamps = new Set<number>();
  const byDecision = new Map<string, Map<number, number | null>>();
  for (const line of lines) {
    recordLinePoints(line, range.to, timestamps, byDecision);
  }
  const sorted = [...timestamps].filter((ts) => ts * 1000 + stepMs > range.from).sort((a, b) => a - b);
  if (sorted.length === 0) {
    const start = Math.floor(range.from / stepMs) * stepMs;
    const end = Math.ceil(range.to / stepMs) * stepMs;
    const count = Math.max(1, Math.min(288, Math.round((end - start) / stepMs)));
    return Array.from({ length: count }, (_, i) => ({
      time: Math.max(range.from, start + i * stepMs),
      end: Math.min(range.to, start + (i + 1) * stepMs),
      total: 0,
      parts: [],
    }));
  }
  const activeDecisions =
    selectedLabels.length > 0 ? DECISIONS.filter((item) => selectedLabels.includes(item.label)) : DECISIONS;
  return sorted.map((ts) => buildDecisionPointAt(ts, stepMs, range, byDecision, activeDecisions));
}

export function decisionQueryParam(selectedLabels: readonly string[]): string | undefined {
  if (selectedLabels.length === 0) return undefined;
  const chosen = new Set(selectedLabels);
  const values = DECISIONS.filter((item) => chosen.has(item.label)).map((item) => item.id);
  if (values.length === 0 || values.length === DECISIONS.length) return undefined;
  return values.join(",");
}

export function scopedQueriesFilters(
  range: TimeSpan,
  selectedDecisionLabels: readonly string[],
  scope?: LiveFilters,
): LiveFilters | undefined {
  const decision = decisionQueryParam(selectedDecisionLabels);
  const base: LiveFilters = {
    ...scope,
    ...(decision ? { decision } : {}),
  };
  if (range.hours !== undefined) {
    return cleanLiveFilters({ ...base, window: `${range.hours}h` });
  }
  return buildQueryWindowFilters(base, range);
}

export function LiveDecisionSummary({
  totals,
  range,
  summaryLabel,
  selectedDecisions,
  onSelectedChange,
  aside,
  empty,
}: Readonly<{
  totals: Pick<LogTotalsView, "total" | "by_decision" | "over_time" | "step_s" | "complete" | "from" | "to">;
  range: TimeSpan;
  summaryLabel: string;
  selectedDecisions?: readonly string[];
  onSelectedChange?: (next: string[]) => void;
  /** In place of the block rate. */
  aside?: ReactNode;
  /** What an empty chart says. */
  empty?: string;
}>) {
  const [internalSelected, setInternalSelected] = useState<string[]>([]);
  const selected = useMemo(
    () => (selectedDecisions ? [...selectedDecisions] : internalSelected),
    [selectedDecisions, internalSelected],
  );
  const setSelected = onSelectedChange ?? setInternalSelected;
  const countsByLabel = useMemo(() => {
    const out = new Map<string, number>();
    for (const item of DECISIONS) {
      out.set(item.label, totals.by_decision[item.id] ?? 0);
    }
    return out;
  }, [totals.by_decision]);

  const visibleTotal = useMemo(() => {
    if (!selected.length) return totals.total;
    return selected.reduce((sum, label) => sum + (countsByLabel.get(label) ?? 0), 0);
  }, [selected, totals.total, countsByLabel]);

  const blocked = totals.by_decision.block ?? 0;
  const blockRate = totals.total > 0 ? ((100 * blocked) / totals.total).toFixed(1) + "%" : "—";
  const logsBegan = useCoverage().data?.logs_began;
  const points = useMemo(() => {
    // An incomplete scan starts at its partition limit. A previous window can
    // also be visible during refresh. Neither start time proves expiry.
    const current = Date.parse(totals.to) === range.to;
    const cutoff = current && totals.complete ? totals.from : null;
    const expired = expiredChartPoints(range, cutoff, totals.step_s);
    const from = expired.at(-1)?.end ?? range.from;
    const retained = buildDecisionLinePoints(totals.over_time, totals.step_s, { from, to: range.to }, selected);
    const last = retained.at(-1);
    if (last?.missing) last.note = "Stale data";
    return markBeforeLog([...expired, ...retained], logsBegan);
  }, [totals, range, selected, logsBegan]);
  const first = points[0];
  const last = points.at(-1);
  const tick = tickTime(range);

  if (Date.parse(totals.from) >= Date.parse(totals.to)) {
    return (
      <Note severity="warning" title="Outside retained query logs">
        <p>Query logs for this range are no longer retained (oldest retained: {timestamp(totals.from)}).</p>
      </Note>
    );
  }

  return (
    <>
      {!totals.complete && (
        <Note title="Partial log totals">
          <p>Core reached its partition scan limit for this range; older records are omitted.</p>
        </Note>
      )}
      <div className="chart-context">
        <ChartTotal total={totals.total} visible={visibleTotal} />
        {aside ?? <small>Block rate {blockRate}</small>}
      </div>
      <ChartFilters
        className="decision-figures figures panel-figures"
        label="Filter by decision"
        items={DECISIONS.map(({ label, colour }) => ({ id: label, colour }))}
        selected={selected}
        onChange={setSelected}
      >
        {(label) => (
          <>
            <small>{label}</small>
            <strong>{fmt(countsByLabel.get(label) ?? 0)}</strong>
          </>
        )}
      </ChartFilters>
      <ChartBars
        unit="Queries"
        summary={`${summaryLabel} (${rangeLabel(range)})`}
        empty={empty}
        points={points}
      />
      {first && last && (
        <div className="ticks">
          <span>{timestamp(first.time, tick(first.time), { inline: true })}</span>
          <span>{timestamp(last.end ?? range.to, tick(last.end ?? range.to), { inline: true })}</span>
        </div>
      )}
    </>
  );
}

/** A scope's logged queries by what became of them, and the way to them in Queries. */
export function DecisionSection({
  title,
  subject,
  scope,
  totals,
  error,
  onRetry,
  range,
  onRangeChange,
  selected,
  onSelectedChange,
  go,
  children,
  ...summary
}: Readonly<{
  title: string;
  /** What is read, for the messages: "profile activity". */
  subject: string;
  summaryLabel: string;
  scope: LiveFilters;
  totals: LogTotalsView | undefined;
  error: unknown;
  onRetry: () => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  selected: readonly string[];
  onSelectedChange: (next: string[]) => void;
  go: Go;
  aside?: ReactNode;
  empty?: string;
  children?: ReactNode;
}>) {
  const filters = scopedQueriesFilters(range, selected, scope);
  return (
    <Section
      title={title}
      action={
        <span className="row">
          <small>{rangeLabel(range)}</small>
          <HeaderLink label="View in Queries" link={go.link("queries", undefined, undefined, undefined, undefined, filters)} />
        </span>
      }
    >
      {Boolean(error) && (
        <RangeErrorNote
          error={error}
          title={`Could not ${totals ? "refresh" : "load"} ${subject}`}
          inCard={!totals}
          onRetry={onRetry}
          onResetRange={onRangeChange}
        />
      )}
      {!error && !totals && <ChartLoading message={`Loading ${subject}…`} />}
      {totals && (
        <LiveDecisionSummary {...summary} totals={totals} range={range} selectedDecisions={selected} onSelectedChange={onSelectedChange} />
      )}
      {children}
    </Section>
  );
}

const RECENT_QUERIES = 5;

/** A scope's newest queries, of the decisions chosen in the chart above them. Queries has the rest. */
export function useRecentQueries(
  scope: LogsScope | null,
  range: TimeSpan,
  selectedDecisions: readonly string[],
  queryFilters: LiveFilters | undefined,
) {
  const decision = decisionQueryParam(selectedDecisions);
  const shown = scope && { ...scope, ...(decision ? { decision } : {}) };
  const query = useLogsPage(shown && { ...metricsRangeParams(range), ...shown }, {
    limit: RECENT_QUERIES,
    keepPrevious: Boolean(range.hours),
  });
  const { data, error } = useLastRead(query, range, shown);
  return {
    records: data?.pages[0]?.items ?? [],
    isPending: query.isPending,
    error,
    onRetry: () => void query.refetch(),
    queryFilters: queryFilters ?? {},
  };
}

/** One row for each query, which opens it. `detail` says what matters on this page, else the profile. */
export function QueryRows({
  records,
  filters,
  detail = (rec) => rec.profile && <ProfileName id={rec.profile} />,
  go,
}: Readonly<{
  records: readonly LogRecord[];
  filters?: LiveFilters;
  detail?: (rec: LogRecord) => ReactNode;
  go: Go;
}>) {
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  return (
    <div className="status-queues">
      {records.map((rec) => {
        const more = detail(rec);
        return (
          <LinkRow
            key={rec.id}
            go={go}
            page="queries"
            id={rec.id}
            filters={filters}
            label={
              <span className="endpoint-name">
                <strong>{displayText(rec.qname, flagged)}</strong>
                <br />
                <small>
                  {relativeTime(rec.ts)} · {rec.qtype}
                  {more && <> · {more}</>}
                </small>
              </span>
            }
            meta={<QueryResult record={rec} />}
          />
        );
      })}
    </div>
  );
}

/** Below the chart of the same queries, in the same card. */
export function RecentQueries({
  records,
  isPending,
  error,
  onRetry,
  onResetRange,
  go,
  queryFilters,
}: Readonly<{
  records: readonly LogRecord[];
  isPending: boolean;
  error: unknown;
  onRetry: () => void;
  onResetRange?: (next: TimeSpan) => void;
  go: Go;
  queryFilters: LiveFilters;
}>) {
  let body: ReactNode;
  if (error && records.length === 0) {
    body = (
      <RangeErrorNote
        error={error}
        title="Could not load recent queries"
        inCard
        onRetry={onRetry}
        onResetRange={onResetRange}
      />
    );
  } else if (isPending && records.length === 0) {
    body = <RecentQueriesLoading />;
  } else if (records.length === 0) {
    body = <p>No queries recorded in this time range.</p>;
  } else {
    body = (
      <>
        <QueryRows records={records} filters={queryFilters} go={go} />
        {Boolean(error) && (
          <RangeErrorNote
            error={error}
            title="Could not refresh recent queries"
            onRetry={onRetry}
            onResetRange={onResetRange}
          />
        )}
      </>
    );
  }

  return (
    <div className="recent-queries">
      <h4>Recent queries</h4>
      {body}
    </div>
  );
}

export function LiveTopDomainsSection({
  totals,
}: Readonly<{ totals: Pick<LogTotalsView, "most"> | undefined }>) {
  const [showBlocked, setShowBlocked] = useState(false);
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  if (totals && !totals.most) return null;
  const items: readonly TopItem[] = (showBlocked ? totals?.most?.blocked_names : totals?.most?.names) ?? [];
  const emptyLabel = showBlocked ? "No blocked queries" : "No queries";
  return (
    <Section
      title="Top domains"
      action={
        <fieldset className="segments domain-scope" aria-label="Top domains">
          <button type="button" aria-pressed={!showBlocked} onClick={() => setShowBlocked(false)}>
            Requested
          </button>
          <button type="button" aria-pressed={showBlocked} onClick={() => setShowBlocked(true)}>
            Blocked
          </button>
        </fieldset>
      }
    >
      {items.length > 0 ? (
        <FactList
          rows={items.slice(0, 10).map((item, idx) => ({
            key: `${idx}:${item.key}`,
            label: displayText(item.key, flagged),
            value: fmt(item.count),
          }))}
        />
      ) : (
        totals && <p>{emptyLabel} in this time range.</p>
      )}
      {!totals && <Loading rows={6}>Loading top domains…</Loading>}
    </Section>
  );
}

/** Nothing can be chosen until the gateway itself is read. */
function TrafficScope({ clients = false, onChange }: Readonly<{ clients?: boolean; onChange?: (clients: boolean) => void }>) {
  return (
    <fieldset className="segments traffic-scope" aria-label="DNS traffic" disabled={!onChange}>
      <button type="button" aria-pressed={!clients} onClick={() => onChange?.(false)}>
        Gateway’s own
      </button>
      <button type="button" aria-pressed={clients} onClick={() => onChange?.(true)}>
        Client requests
      </button>
    </fieldset>
  );
}

export function LiveEdgeActivity({
  edgeId,
  edge,
  edgesLoading = false,
  edgesError,
  onRetryEdges,
  range,
  onRangeChange,
  go,
}: Readonly<{
  edgeId: string;
  edge: EdgeView | undefined;
  edgesLoading?: boolean;
  edgesError?: unknown;
  onRetryEdges?: () => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const gatewayId = edge?.gateway_id ?? null;
  const [traffic, setTraffic] = useView("traffic");
  const clientTraffic = traffic === "clients";
  const [selectedDecisions, setSelectedDecisions] = useDecisions();
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const ready = !edgesLoading && !(edgesError && !edge);

  const scopeFilter = useMemo(() => {
    if (!ready) return null;
    if (!gatewayId) return { edge: edgeId };
    return clientTraffic
      ? { edge: edgeId, exclude_device: gatewayId }
      : { edge: edgeId, device: gatewayId };
  }, [ready, edgeId, gatewayId, clientTraffic]);
  const queriesFilters = useMemo(() => {
    if (!scopeFilter) return undefined;
    const decision = decisionQueryParam(selectedDecisions);
    return buildQueryWindowFilters(
      decision ? { ...scopeFilter, decision } : scopeFilter,
      range,
    );
  }, [scopeFilter, selectedDecisions, range]);

  const totalsQuery = useLogTotals(scopeFilter ? { ...rangeParams, ...scopeFilter, most: true } : null, {
    keepPrevious,
  });
  const recentQueries = useRecentQueries(scopeFilter, range, selectedDecisions, queriesFilters);

  const { data: totals, error: totalsError } = useLastRead(totalsQuery, range, scopeFilter);
  const most = totals?.most ?? null;
  const profilesUsed = most?.profiles ?? [];

  const profilePage = useListPage(profilesUsed, "profiles");
  if (edgesLoading && !edge) {
    return (
      <>
        <TrafficScope />
        <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
          <ChartLoading message="Loading gateway details…" />
          <div className="recent-queries">
            <h4>Recent queries</h4>
            <RecentQueriesLoading />
          </div>
        </Section>
        <LiveTopDomainsSection totals={undefined} />
      </>
    );
  }
  if (edgesError && !edge) {
    return (
      <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
        <RangeErrorNote
          error={edgesError}
          title="Could not load gateway details"
          inCard
          onRetry={() => onRetryEdges?.()}
          onResetRange={onRangeChange}
        />
      </Section>
    );
  }

  const labels = clientTraffic
    ? { loading: "Loading client requests…", summary: "Client DNS requests" }
    : { loading: "Loading gateway DNS activity…", summary: "Gateway DNS activity" };
  let activityBody: ReactNode;
  if (totalsError) {
    activityBody = (
      <RangeErrorNote
        error={totalsError}
        title="Could not load gateway DNS activity"
        inCard
        onRetry={() => void totalsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (!totals) {
    activityBody = <ChartLoading message={labels.loading} />;
  } else {
    activityBody = (
      <LiveDecisionSummary
        totals={totals}
        range={range}
        summaryLabel={labels.summary}
        selectedDecisions={selectedDecisions}
        onSelectedChange={setSelectedDecisions}
      />
    );
  }

  return (
    <>
      {gatewayId ? (
        <TrafficScope clients={clientTraffic} onChange={(clients) => setTraffic(clients ? "clients" : "")} />
      ) : (
        <Note title="Combined gateway traffic">
          <p>
            No UniFi gateway identity is linked to this edge yet, so all queries handled by this gateway are shown
            together.
          </p>
        </Note>
      )}
      <Section
        title="DNS activity"
        action={
          <span className="row">
            <small>{rangeLabel(range)}</small>
            {queriesFilters && (
              <HeaderLink label="View in Queries" link={go.link("queries", undefined, undefined, undefined, undefined, queriesFilters)} />
            )}
          </span>
        }
      >
        {activityBody}
        <RecentQueries {...recentQueries} onResetRange={onRangeChange} go={go} />
      </Section>
      {!totalsError && <LiveTopDomainsSection totals={totals} />}
      {profilesUsed.length > 0 && (
        <Section
          title="Profiles used"
          action={<small>{profilesUsed.length >= 100 ? "Top 100 profiles" : "Queries"}</small>}
        >
          {profilePage.items.map((item) => (
            <LinkRow
              key={item.key}
              go={go}
              page="profiles"
              id={item.key}
              label={<ProfileName id={item.key} />}
              meta={fmt(item.count)}
            />
          ))}
          {profilePage.pager}
        </Section>
      )}
    </>
  );
}

export function LiveEdgePerformance({
  edgeId,
  online,
  enrolledAt,
  lastSeen,
  statusLoading = false,
  hasReported,
  range,
  onRangeChange,
}: Readonly<{
  edgeId: string;
  online: boolean;
  enrolledAt?: string | null;
  lastSeen?: string | null;
  /** Until the gateway's status is read, it isn't known whether it has reported. */
  statusLoading?: boolean;
  hasReported: boolean;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const [tail, setTail] = useState(false);
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const metricsQuery = useMetricsRange(EDGE_PERFORMANCE_SERIES, rangeParams, edgeId, {
    enabled: hasReported,
    keepPrevious: Boolean(range.hours),
  });
  const { data: chart, error } = useLastRead(metricsQuery, range, edgeId);
  const coreFirstReading = useFirstReading();
  const enrolled = enrolledAt ? Date.parse(enrolledAt) : 0;
  // A gateway has no readings from before it was added.
  const firstReading = coreFirstReading === undefined ? undefined : Math.max(coreFirstReading, enrolled);

  const intervals = useMemo(
    () => (chart ? chartIntervals(chart, range, { completedOnly: true, now: range.to }) : []),
    [chart, range],
  );
  const lastSeenMs = useMemo(() => {
    // Gate offline gateways only; online gateways stay within Core's 90 s offline threshold
    // (below chart steps), avoiding false flickering gaps between heartbeats.
    if (online || !lastSeen) return null;
    const parsed = Date.parse(lastSeen);
    return Number.isFinite(parsed) ? parsed : null;
  }, [online, lastSeen]);
  const perf = useMemo(
    () => (chart ? buildEdgePerformance(chart, edgeId, intervals, { tail, lastSeenMs }) : null),
    [chart, edgeId, intervals, tail, lastSeenMs],
  );

  if (!hasReported && !statusLoading) {
    return (
      <Section title="DNS performance">
        <p>Waiting for the first gateway report.</p>
      </Section>
    );
  }
  if (error) {
    return (
      <Section title="DNS performance">
        <RangeErrorNote
          error={error}
          title="Could not load gateway performance"
          inCard
          onRetry={() => void metricsQuery.refetch()}
          onResetRange={onRangeChange}
        />
      </Section>
    );
  }
  if (metricsQuery.isPending || !chart || !perf) {
    return (
      <>
        <Section title="DNS performance" action={<small>{rangeLabel(range)}</small>}>
          <p>All requests handled by this gateway.</p>
          {!range.hours && <Loading layout="text">Loading gateway performance…</Loading>}
          <MetricLoading label="Cache hit rate" />
          <LatencyLoading action={<LatencyChoice tail={tail} onTailChange={setTail} />} />
        </Section>
        <Section title={<EdgeResourceTitle />} action={<small>{rangeLabel(range)}</small>}>
          <ResourceChartsLoading host="Router" />
        </Section>
      </>
    );
  }
  return (
    <>
      <PartialResultsNote range={chart.range} />
      <EdgePerformanceView
        perf={perf}
        stepS={chart.step_s}
        range={range}
        used={chart.range}
        online={online}
        hasReported={hasReported}
        firstReading={firstReading}
        tail={tail}
        onTailChange={setTail}
      />
    </>
  );
}
