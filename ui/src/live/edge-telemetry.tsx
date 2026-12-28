import { useMemo, useState, type ReactNode } from "react";
import { ArrowUpRight } from "lucide-react";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEntities } from "@/api/queries/entities";
import { useMetricsRange } from "@/api/queries/metrics";
import { useLogsPage, useLogTotals, type LogsScope, type LogTotalsView } from "@/api/queries/telemetry";
import type { ChartLine, EdgeView, LogRecord, TopItem } from "@/api/types";
import {
  buildEdgePerformance,
  chartIntervals,
  EDGE_PERFORMANCE_SERIES,
  metricsRangeParams,
} from "@/features/status/metrics";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { DECISION, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { ChartFilters, ChartTotal } from "../../console/chart-filters";
import { ChartBars, expiredChartPoints, type ChartPart, type ChartPoint } from "../../console/charts";
import { FactList, LinkRow, Note, Section, State } from "../../console/primitives";
import { EdgePerformanceView } from "../../console/resource-charts";
import { cleanLiveFilters, fmt, names, type Go, type LiveFilters } from "../../console/routes";
import { useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { rangeLabel, tickTime, type TimeSpan } from "../../console/time-span";
import { decisionTone } from "./helpers";
import { Loading } from "./loading";
import { ChartLoading, RecentQueriesLoading } from "./chart-loading";
import { buildQueryWindowFilters } from "./queries";
import { useLastRead } from "./read-note";
import { PartialResultsNote, RangeErrorNote } from "./time-range";

const DECISION_ORDER = [
  { key: "allow", label: label(DECISION, "allow"), colour: "blue", bar: "blue-fill" },
  { key: "block", label: label(DECISION, "block"), colour: "red", bar: "coral" },
  { key: "refused", label: label(DECISION, "refused"), colour: "amber", bar: "gold" },
  { key: "servfail", label: label(DECISION, "servfail"), colour: "violet", bar: "violet" },
  { key: "rewrite", label: label(DECISION, "rewrite"), colour: "teal", bar: "teal" },
] as const;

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
  activeDecisions: readonly (typeof DECISION_ORDER)[number][],
): ChartPoint {
  const time = Math.max(range.from, ts * 1000);
  const end = Math.min(range.to, ts * 1000 + stepMs);
  const parts: ChartPart[] = [];
  let total = 0;
  for (const item of activeDecisions) {
    const map = byDecision.get(item.key);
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
    selectedLabels.length > 0 ? DECISION_ORDER.filter((item) => selectedLabels.includes(item.label)) : DECISION_ORDER;
  return sorted.map((ts) => buildDecisionPointAt(ts, stepMs, range, byDecision, activeDecisions));
}

export function decisionQueryParam(selectedLabels: readonly string[]): string | undefined {
  if (selectedLabels.length === 0) return undefined;
  const chosen = new Set(selectedLabels);
  const values = DECISION_ORDER.filter((item) => chosen.has(item.label)).map((item) => item.key);
  if (values.length === 0 || values.length === DECISION_ORDER.length) return undefined;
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
}: Readonly<{
  totals: Pick<LogTotalsView, "total" | "by_decision" | "over_time" | "step_s" | "complete" | "from" | "to">;
  range: TimeSpan;
  summaryLabel: string;
  selectedDecisions?: readonly string[];
  onSelectedChange?: (next: string[]) => void;
}>) {
  const [internalSelected, setInternalSelected] = useState<string[]>([]);
  const selected = useMemo(
    () => (selectedDecisions ? [...selectedDecisions] : internalSelected),
    [selectedDecisions, internalSelected],
  );
  const setSelected = onSelectedChange ?? setInternalSelected;
  const countsByLabel = useMemo(() => {
    const out = new Map<string, number>();
    for (const item of DECISION_ORDER) {
      out.set(item.label, totals.by_decision[item.key] ?? 0);
    }
    return out;
  }, [totals.by_decision]);

  const visibleTotal = useMemo(() => {
    if (!selected.length) return totals.total;
    return selected.reduce((sum, label) => sum + (countsByLabel.get(label) ?? 0), 0);
  }, [selected, totals.total, countsByLabel]);

  const blocked = totals.by_decision.block ?? 0;
  const blockRate = totals.total > 0 ? ((100 * blocked) / totals.total).toFixed(1) + "%" : "—";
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
    return [...expired, ...retained];
  }, [totals, range, selected]);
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
        <small>Block rate {blockRate}</small>
      </div>
      <ChartFilters
        className="decision-figures figures panel-figures"
        label="Filter by decision"
        items={DECISION_ORDER.map(({ label, colour }) => ({ id: label, colour }))}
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

function decisionLabelAndTone(decision: string): { label: string; tone: string } {
  const label = names[decision] ?? decision;
  return { label, tone: decisionTone(decision) };
}

export interface RecentQueriesPaging {
  hasNextPage: boolean;
  loading: boolean;
  loadingMore: boolean;
  onLoadMore: () => void;
  /** Set while the list is held at an earlier window: goes back to the newest queries. */
  onShowNewest?: () => void;
}

/**
 * A scope's recent queries, newest first. The list follows a preset range as it advances until
 * "Load more queries" is used. Its window then stays put, since every new window starts again at its
 * first page, until the newest queries are asked for or the scope or preset changes.
 */
export function useRecentQueries(scope: LogsScope | null, range: TimeSpan, queryFilters: LiveFilters | undefined) {
  const [held, setHeld] = useState<{ key: string; span: ReturnType<typeof metricsRangeParams> } | null>(null);
  const key = JSON.stringify([scope, range.hours]);
  const holding = held?.key === key;
  if (held && !holding) setHeld(null);
  const span = holding ? held.span : metricsRangeParams(range);
  const query = useLogsPage(scope ? { ...span, ...scope } : null, {
    limit: 25,
    keepPrevious: Boolean(range.hours),
  });
  const { data, error } = useLastRead(query, range, scope);
  const pages = data?.pages;
  const records = useMemo(() => (pages ?? []).flatMap((p) => p.items), [pages]);
  const paging: RecentQueriesPaging = {
    // From the pages shown: the query itself knows of none while it shows the earlier window's.
    hasNextPage: Boolean(pages?.at(-1)?.next_cursor),
    loading: query.isFetching,
    loadingMore: query.isFetchingNextPage,
    onLoadMore: () => {
      // A custom range doesn't advance.
      if (range.hours) setHeld({ key, span });
      void query.fetchNextPage();
    },
    onShowNewest: holding ? () => setHeld(null) : undefined,
  };
  return {
    records,
    isPending: query.isPending,
    error,
    paging,
    onRetry: () => void query.refetch(),
    // Keep the list's window even when the chart above it has advanced.
    queryFilters: { ...queryFilters, ...span },
  };
}

export function LiveRecentQueriesSection({
  records,
  isPending,
  error,
  paging,
  onRetry,
  onResetRange,
  go,
  queryFilters,
}: Readonly<{
  records: readonly LogRecord[];
  isPending: boolean;
  error: unknown;
  paging: RecentQueriesPaging;
  onRetry: () => void;
  onResetRange?: (next: TimeSpan) => void;
  go: Go;
  queryFilters: LiveFilters;
}>) {
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  const { onShowNewest } = paging;
  const resetRange =
    onResetRange &&
    ((next: TimeSpan) => {
      onShowNewest?.();
      onResetRange(next);
    });
  let body: ReactNode;
  if (error && records.length === 0) {
    body = (
      <RangeErrorNote
        error={error}
        title="Could not load recent queries"
        inCard
        onRetry={onRetry}
        onResetRange={resetRange}
      />
    );
  } else if (isPending && records.length === 0) {
    body = <RecentQueriesLoading />;
  } else if (records.length === 0) {
    body = <p>No queries recorded in this time range.</p>;
  } else {
    body = (
      <>
        <div className="status-queues">
          {records.map((rec) => {
            const { label, tone } = decisionLabelAndTone(rec.decision);
            const metaParts = [rec.qtype, rec.profile ? `profile ${escapeControl(rec.profile)}` : null].filter(Boolean);
            return (
              <LinkRow
                key={rec.id}
                go={go}
                page="queries"
                id={rec.id}
                filters={queryFilters}
                label={
                  <span className="endpoint-name">
                    <strong>{displayText(rec.qname, flagged)}</strong>
                    <br />
                    <small>
                      {relativeTime(rec.ts)}
                      {metaParts.length > 0 ? ` · ${metaParts.join(" · ")}` : ""}
                    </small>
                  </span>
                }
                meta={<State tone={tone}>{label}</State>}
              />
            );
          })}
        </div>
        {Boolean(error) && (
          <RangeErrorNote
            error={error}
            title="Could not load more queries"
            onRetry={paging.onLoadMore}
            onResetRange={resetRange}
          />
        )}
        {paging.hasNextPage && (
          <div className="live-banner-actions">
            <button
              type="button"
              className="action secondary"
              disabled={paging.loading}
              onClick={paging.onLoadMore}
            >
              {paging.loadingMore ? "Loading more…" : "Load more queries"}
            </button>
          </div>
        )}
      </>
    );
  }

  return (
    <Section
      title="Recent queries"
      action={
        isPending ? <small><output>Loading recent queries…</output></small> : onShowNewest && (
          <button type="button" className="text-link" onClick={onShowNewest}>
            Show newest queries
          </button>
        )
      }
    >
      {body}
    </Section>
  );
}

export function LiveTopDomainsSection({
  requested,
  blocked,
}: Readonly<{
  requested: readonly TopItem[];
  blocked: readonly TopItem[];
}>) {
  const [showBlocked, setShowBlocked] = useState(false);
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  const items = showBlocked ? blocked : requested;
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
        <p>{emptyLabel} in this time range.</p>
      )}
    </Section>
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
  const [clientTraffic, setClientTraffic] = useState(false);
  const [selectedDecisions, setSelectedDecisions] = useState<string[]>([]);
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
  const recentQueries = useRecentQueries(scopeFilter, range, queriesFilters);
  const profilesQuery = useEntities("profiles");

  const profileNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of profilesQuery.data ?? []) {
      if (p.id) map.set(p.id, escapeControl(p.name || p.id));
    }
    return map;
  }, [profilesQuery.data]);

  const { data: totals, error: totalsError } = useLastRead(totalsQuery, range, scopeFilter);
  const most = totals?.most ?? null;
  const profilesUsed = most?.profiles ?? [];

  const profilePage = useListPage(profilesUsed, "profiles");
  if (edgesLoading && !edge) {
    return (
      <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
        <Loading>Loading gateway details…</Loading>
      </Section>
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
        <fieldset className="segments traffic-scope" aria-label="DNS traffic">
          <button type="button" aria-pressed={!clientTraffic} onClick={() => setClientTraffic(false)}>
            Gateway’s own
          </button>
          <button type="button" aria-pressed={clientTraffic} onClick={() => setClientTraffic(true)}>
            Client requests
          </button>
        </fieldset>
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
              <a className="text-link" {...go.link("queries", undefined, undefined, undefined, undefined, queriesFilters)}>
                Open in Queries <ArrowUpRight size={14} />
              </a>
            )}
          </span>
        }
      >
        {activityBody}
      </Section>
      <LiveRecentQueriesSection {...recentQueries} onResetRange={onRangeChange} go={go} />
      {most && <LiveTopDomainsSection requested={most.names} blocked={most.blocked_names} />}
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
              label={profileNames.get(item.key) ?? escapeControl(item.key)}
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
  lastSeen,
  hasReported,
  range,
  onRangeChange,
}: Readonly<{
  edgeId: string;
  online: boolean;
  lastSeen?: string | null;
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

  if (!hasReported) {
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
      <Section title="DNS performance">
        <ChartLoading layout="bars" message="Loading gateway performance…" />
      </Section>
    );
  }
  return (
    <>
      <PartialResultsNote range={chart.range} />
      <EdgePerformanceView
        perf={perf}
        stepS={chart.step_s}
        range={range}
        online={online}
        hasReported={hasReported}
        tail={tail}
        onTailChange={setTail}
      />
    </>
  );
}
