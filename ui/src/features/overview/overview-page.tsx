// Overview (DESIGN §11 area 5): does anything need a person, is each part of Picket working
// right now, and what did the network's traffic look like over the chosen range. What needs a
// person is the same list the top bar shows (features/attention). A figure that could not be read
// says so; nothing here reads as healthy because its source failed (#130).
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { useConfigIssues, useEdges, useEntities, useFeedStatuses, useIdentity, useMetrics, useOpenAlerts, usePendingEdges, useSettings } from "@/api/queries";
import type { ChartLine, Window } from "@/api/types";
import { MetricPanel } from "@/components/charts/metric-panel";
import { shownAttr, sumLine, sumSeries } from "@/components/charts/series";
import { DECISION_COLOR, TimeSeriesChart } from "@/components/charts/time-series";
import { AttentionList } from "@/components/patterns/attention";
import { Value, fromQuery, ok, type DataValue } from "@/components/patterns/data-state";
import { useInvestigation, type Investigation } from "@/components/patterns/investigation";
import { Figure, PageHeader, Panel } from "@/components/patterns/page";
import { EdgeSelector } from "@/components/patterns/scope";
import { ErrorState } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { Skeleton } from "@/components/ui/skeleton";
import { EdgeLink } from "@/features/edges/edge-link";
import { EDGES } from "@/features/edges/search";
import { areaOfAlert } from "@/features/alerts/kinds";
import { busiestAreaSearch } from "@/features/alerts/search";
import { useAttention } from "@/features/attention/attention";
import { DeviceLink } from "@/features/devices/link";
import { DeviceName } from "@/features/devices/names";
import { sourceAddressOf } from "@/features/devices/mac";
import { formatCompact, formatNumber, formatPercent } from "@/lib/format";
import { escapeControl } from "@/lib/text";

function NeedsAttention() {
  const attention = useAttention();
  // "All alerts" opens the tab that holds most of the open alerts, not always Traffic.
  const allAlerts = busiestAreaSearch(useOpenAlerts().data);
  const watched = attention.watched;
  const n = attention.items.length;
  return (
    <Panel
      title="Needs attention"
      description={
        !attention.state.complete
          ? undefined
          : n === 0
            ? undefined
            : `${n} ${n === 1 ? "item" : "items"}${attention.openAlerts !== undefined && attention.openAlerts !== n ? `, from ${attention.openAlertsAtLeast ? "at least " : ""}${attention.openAlerts.toLocaleString("en-US")} open ${attention.openAlerts === 1 ? "alert" : "alerts"} grouped by cause and what waits without an alert` : ""}. The same list as in the top bar.`
      }
      actions={
        <Link to="/alerts" search={allAlerts} className="text-body font-medium underline underline-offset-2">
          All alerts
        </Link>
      }
    >
      {/* With nothing in the list, it says "nothing needs you" only when nothing is on its way to an alert either. */}
      <AttentionList items={attention.items} state={attention.state} empty={attention.empty} />
      {watched && watched.length > 0 && (
        <div className="mt-2 text-small" data-slot="watched">
          <p className="font-medium">
            {watched.length === 1 ? "1 condition is being watched" : `${watched.length} conditions are being watched`}: no alert yet.
          </p>
          <ul className="list-disc pl-5 text-muted-foreground">
            {watched.map((w) => (
              <li key={w.key}>{w.text}.</li>
            ))}
          </ul>
        </div>
      )}
    </Panel>
  );
}

const count = (v: DataValue, one: string, many: string) => <Value value={v} format={(n) => `${formatNumber(n)} ${n === 1 ? one : many}`} />;

function EdgesNow() {
  const edges = useEdges();
  const pending = usePendingEdges();
  const online = fromQuery(edges, (d) => ok(d.filter((e) => e.status?.online).length));
  const total = fromQuery(edges, (d) => ok(d.length));
  const offline = edges.data?.filter((e) => !e.status?.online) ?? [];
  return (
    <Panel title="Edges" actions={<Link to={EDGES.to} search={EDGES.search} className="text-small font-medium underline underline-offset-2">All edges</Link>}>
      <div className="space-y-1.5 text-body">
        <div>
          <Value value={online} /> of {count(total, "edge", "edges")} online
        </div>
        {edges.data && edges.data.length === 0 && <p className="text-muted-foreground">No edge is set up, so nothing is being filtered.</p>}
        {offline.length > 0 && (
          <ul className="space-y-0.5">
            {offline.slice(0, 5).map((e) => (
              <li key={e.id}>
                <StatusText tone="attention">
                  <EdgeLink edge={e.id ?? ""} className="underline underline-offset-2">
                    <SafeText>{e.name || e.id || ""}</SafeText>
                  </EdgeLink>{" "}
                  {e.status?.last_seen ? "is offline. It keeps filtering with the configuration it last applied." : "has never connected to core."}
                </StatusText>
              </li>
            ))}
            {offline.length > 5 && <li className="text-muted-foreground">and {offline.length - 5} more</li>}
          </ul>
        )}
        <div className="text-small text-muted-foreground">Waiting for approval: {count(fromQuery(pending, (d) => ok(d.length)), "edge key", "edge keys")}</div>
      </div>
    </Panel>
  );
}

function ListsNow() {
  const feeds = useFeedStatuses();
  const alerts = useOpenAlerts();
  const downloaded = feeds.data?.filter((f) => f.enabled && !f.manual);
  const v = <T,>(pick: (d: NonNullable<typeof downloaded>) => T): DataValue<T> => fromQuery(feeds, () => ok(pick(downloaded ?? [])));
  const listAlerts = fromQuery(alerts, (d) => ok(d.filter((a) => areaOfAlert(a) === "lists").length));
  return (
    <Panel title="Lists" actions={<Link to="/feeds" className="text-small font-medium underline underline-offset-2">All feeds</Link>}>
      <div className="space-y-1.5 text-body">
        <div>{count(v((d) => d.length), "feed is downloaded on a schedule", "feeds are downloaded on a schedule")}</div>
        <div>
          Failing downloads: <Value value={v((d) => d.filter((f) => f.failures > 0).length)} /> · Updates held for review: <Value value={v((d) => d.filter((f) => f.pending_update?.status === "held").length)} />
        </div>
        <div className="text-small text-muted-foreground">A feed that fails or is held keeps its last accepted content. Open alerts about lists: <Value value={listAlerts} /></div>
      </div>
    </Panel>
  );
}

function ConfigurationNow() {
  const issues = useConfigIssues();
  return (
    <Panel id="configuration" title="Configuration">
      {issues.data === undefined ? (
        issues.isPending ? (
          <Skeleton className="h-10 w-full" aria-label="Loading" />
        ) : (
          <ErrorState error={issues.error} onRetry={() => void issues.refetch()} />
        )
      ) : issues.data.length === 0 ? (
        <StatusText tone="ok">Core found no problems in the saved configuration.</StatusText>
      ) : (
        <ul className="space-y-1.5 text-body" aria-label="Configuration problems">
          {issues.data.slice(0, 12).map((i, n) => (
            <li key={n}>
              <StatusText tone={i.severity === "error" ? "critical" : "attention"}>
                <span className="font-mono text-small">
                  {i.entity} {escapeControl(i.id)}
                  {i.field ? `.${i.field}` : ""}
                </span>
                : <SafeText>{i.message}</SafeText>
              </StatusText>
            </li>
          ))}
          {issues.data.length > 12 && <li className="text-muted-foreground">and {issues.data.length - 12} more</li>}
        </ul>
      )}
    </Panel>
  );
}

function PicketNow() {
  const identity = useIdentity();
  const alerts = useOpenAlerts();
  const settings = useSettings();
  const health = fromQuery(alerts, (d) => ok(d.filter((a) => areaOfAlert(a) === "health").length));
  return (
    <Panel title="Picket itself" actions={<Link to="/system" className="text-small font-medium underline underline-offset-2">Status</Link>}>
      <div className="space-y-1.5 text-body">
        <div>
          Version <Value value={fromQuery(identity, (d) => ok(d.version))} format={(x) => `picket-core ${x}`} />
        </div>
        <div>Open alerts about edges, core, providers and storage: <Value value={health} /></div>
        {settings.data && !settings.data.lanca.clock_synced && <StatusText tone="attention">Core's clock is not synchronised.</StatusText>}
        <p className="text-small text-muted-foreground">Memory, disk, queues and the log pipeline are on Status.</p>
      </div>
    </Panel>
  );
}

function Totals({ inv }: { inv: Investigation }) {
  const q = useMetrics(["queries", "by_decision.block", "cache_hits", "cache_misses"], inv.window as Window, inv.edge, { refetchInterval: inv.refetchInterval || undefined });
  const v = (name: string): DataValue =>
    fromQuery(q, (d) => {
      const s = sumSeries(d, name);
      return s === null ? { state: "no_data", why: "Nothing was recorded for this range." } : ok(s);
    });
  const queries = v("queries");
  const blocked = v("by_decision.block");
  const hits = v("cache_hits");
  const misses = v("cache_misses");
  const ratio = (a: DataValue, b: DataValue, of: (a: number, b: number) => number | null): DataValue => {
    if (a.state !== "ok") return a;
    if (b.state !== "ok") return b;
    const r = of(a.value, b.value);
    return r === null ? { state: "no_data", why: "No queries in this range." } : ok(r);
  };
  const n = (x: DataValue) => (x.state === "ok" ? x.value : null);
  return (
    <div className="grid gap-3 sm:grid-cols-3" role="group" aria-label="Totals" data-rendered={shownAttr([[n(queries), "queries"], [n(blocked), "by_decision.block"], [n(hits), "cache_hits"], [n(misses), "cache_misses"]])}>
      <Figure label="Queries" value={<Value value={queries} format={formatCompact} />} hint="Every query the edges answered, counted by the edges." />
      <Figure label="Blocked" value={<Value value={ratio(blocked, queries, (b, q2) => (q2 > 0 ? b / q2 : null))} format={(x) => formatPercent(x)} />} hint={blocked.state === "ok" ? `${formatCompact(blocked.value)} queries blocked` : "Of all queries."} />
      <Figure label="Answered from cache" value={<Value value={ratio(hits, misses, (h, m) => (h + m > 0 ? h / (h + m) : null))} format={(x) => formatPercent(x)} />} hint={hits.state === "ok" ? `${formatCompact(hits.value)} of the lookups an edge needed` : "Of the lookups an edge needed."} />
    </div>
  );
}

const UPSTREAM_SERIES = ["upstream.queries", "upstream.hedges", "upstream.errors", "upstream.invalid", "upstream.scrubbed", "upstream.rtt_ms.p50", "upstream.rtt_ms.p99", "stale_served"];

interface UpstreamRow {
  id: string;
  queries: number | null;
  hedges: number | null;
  errors: number | null;
  invalid: Record<string, number>;
  /** Records removed from valid answers, by reason, without padding. */
  scrubbed: Record<string, number>;
  /** Padding removed: expected on every padded DoT or DoH answer, so kept out of `scrubbed`. */
  padding: number | null;
}

export function upstreamRows(lines: ChartLine[]): UpstreamRow[] {
  const rows = new Map<string, UpstreamRow>();
  const get = (id: string) => {
    let r = rows.get(id);
    if (!r) {
      r = { id, queries: null, hedges: null, errors: null, invalid: {}, scrubbed: {}, padding: null };
      rows.set(id, r);
    }
    return r;
  };
  for (const l of lines) {
    const id = l.labels.upstream;
    if (!id) continue;
    const s = sumLine(l);
    if (l.name === "upstream.queries") get(id).queries = s;
    else if (l.name === "upstream.hedges") get(id).hedges = s;
    else if (l.name === "upstream.errors") get(id).errors = s;
    else if (l.name === "upstream.scrubbed" && l.labels.reason === "padding") {
      const r = get(id);
      if (s !== null) r.padding = (r.padding ?? 0) + s;
    } else if (l.name === "upstream.invalid" || l.name === "upstream.scrubbed") {
      const by = get(id)[l.name === "upstream.invalid" ? "invalid" : "scrubbed"];
      const reason = l.labels.reason ?? "?";
      if (s) by[reason] = (by[reason] ?? 0) + s;
    } else get(id);
  }
  return [...rows.values()].sort((a, b) => (b.queries ?? 0) - (a.queries ?? 0));
}

const byReason = (m: Record<string, number>) =>
  Object.keys(m).length === 0
    ? "None"
    : Object.entries(m)
        .map(([k, v]) => `${escapeControl(k)}: ${formatCompact(v)}`)
        .join(", ");

function UpstreamHealth({ inv }: { inv: Investigation }) {
  const q = useMetrics(UPSTREAM_SERIES, inv.window as Window, inv.edge, { refetchInterval: inv.refetchInterval || undefined });
  const upstreams = useEntities("upstreams");
  const names = new Map((upstreams.data ?? []).map((u) => [u.id ?? "", u.name || u.id || ""]));
  let body: React.ReactNode;
  if (q.data === undefined) body = q.isPending ? <Skeleton className="h-40 w-full" aria-label="Loading" /> : <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  else {
    const lines = q.data.series;
    const rows = upstreamRows(lines);
    const total = rows.reduce((a, r) => a + (r.queries ?? 0), 0);
    const stale = sumSeries(q.data, "stale_served");
    const padding = rows.reduce<number | null>((a, r) => (r.padding === null ? a : (a ?? 0) + r.padding), null);
    body = (
      <div className="space-y-3">
        <div className="overflow-x-auto">
          <table
            aria-label="Upstream health"
            className="w-full text-body"
            data-rendered={shownAttr([
              [rows.some((r) => r.queries !== null), "upstream.queries"],
              [rows.some((r) => r.hedges !== null), "upstream.hedges"],
              [rows.some((r) => r.errors !== null), "upstream.errors"],
              [rows.some((r) => Object.keys(r.invalid).length > 0), "upstream.invalid"],
              [rows.some((r) => Object.keys(r.scrubbed).length > 0) || padding !== null, "upstream.scrubbed"],
              [stale, "stale_served"],
            ])}
          >
            <thead>
              <tr className="border-b text-left text-small text-muted-foreground">
                <th className="py-1.5 pr-3 font-medium">Upstream</th>
                <th className="py-1.5 pr-3 text-right font-medium">Share of queries</th>
                <th className="py-1.5 pr-3 text-right font-medium">Second attempts</th>
                <th className="py-1.5 pr-3 text-right font-medium">Errors</th>
                <th className="py-1.5 pr-3 font-medium">Invalid answers</th>
                <th className="py-1.5 font-medium">Records removed</th>
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-4 text-center text-muted-foreground">
                    No query went to an upstream in this range.
                  </td>
                </tr>
              )}
              {rows.map((r) => (
                <tr key={r.id} className="border-b last:border-0">
                  <td className="py-1.5 pr-3">
                    <SafeText>{names.get(r.id) ?? r.id}</SafeText>
                  </td>
                  <td className="py-1.5 pr-3 text-right tabular-nums">{total ? formatPercent((r.queries ?? 0) / total) : "No data"}</td>
                  <td className="py-1.5 pr-3 text-right tabular-nums">{r.hedges === null ? "No data" : formatCompact(r.hedges)}</td>
                  <td className="py-1.5 pr-3 text-right tabular-nums">{r.errors === null ? "No data" : formatCompact(r.errors)}</td>
                  <td className="py-1.5 pr-3 text-small">{byReason(r.invalid)}</td>
                  <td className="py-1.5 text-small">{byReason(r.scrubbed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <TimeSeriesChart
          ariaLabel="Upstream response time"
          height={180}
          format={(v) => `${formatNumber(v, 1)} ms`}
          lines={lines.filter((l) => l.name.startsWith("upstream.rtt_ms."))}
          specs={[{ match: () => true, label: (l) => `${names.get(l.labels.upstream ?? "") ?? l.labels.upstream ?? ""} ${l.name.endsWith("p50") ? "median" : "slowest 1%"}` }]}
        />
        <p className="text-small text-muted-foreground">
          Answers served from an expired cache entry because no upstream answered in time: {stale === null ? "no data" : formatCompact(stale)}. Padding removed from answers (expected: encrypted upstreams pad every answer): {padding === null ? "no data" : formatCompact(padding)}.
        </p>
      </div>
    );
  }
  return (
    <Panel
      headingLevel={3}
      title="Upstream health"
      description="Per upstream: its share of queries, second attempts sent to another upstream because the first was slow, errors, answers refused as invalid, and records removed from valid answers, with the response time below."
      className="xl:col-span-2"
    >
      {body}
    </Panel>
  );
}

function TopPanel({ kind, title, inv }: { kind: "blocked" | "allowed" | "clients"; title: string; inv: Investigation }) {
  const window = inv.window as Window;
  const q = useQuery({
    queryKey: ["top", kind, window, inv.edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/top", { params: { query: { kind, window, edge: inv.edge, limit: 10 } }, signal })),
    refetchInterval: inv.refetchInterval || undefined,
  });
  return (
    <Panel headingLevel={3} title={title} description={kind === "clients" ? "Devices with the most recorded queries." : `Names with the most recorded queries that were ${kind}.`}>
      {q.data === undefined ? (
        q.isPending ? (
          <Skeleton className="h-32 w-full" aria-label="Loading" />
        ) : (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        )
      ) : q.data.items.length === 0 ? (
        <p className="text-body text-muted-foreground">Nothing was recorded in this range.</p>
      ) : (
        <ol className="space-y-1 text-body">
          {q.data.items.map((it) => (
            <li key={it.key} className="flex items-center justify-between gap-2">
              {kind === "clients" ? (
                <DeviceLink id={it.id} address={sourceAddressOf(it.key)} search={inv.linkSearch()} className="min-w-0 truncate text-small underline underline-offset-2">
                  <DeviceName mac={it.key} edge={inv.edge} />
                </DeviceLink>
              ) : (
                <Link to="/queries" search={{ ...inv.linkSearch(), name: it.key, match: "exact", decision: kind === "blocked" ? "block" : "allow" } as never} className="min-w-0 truncate font-mono text-small underline underline-offset-2">
                  <SafeText>{it.key}</SafeText>
                </Link>
              )}
              <span className="shrink-0 tabular-nums text-muted-foreground">{formatCompact(it.count)}</span>
            </li>
          ))}
        </ol>
      )}
    </Panel>
  );
}

const DECISIONS = ["allow", "block", "rewrite", "refused", "servfail"];

function Traffic() {
  const inv = useInvestigation({ sources: ["metrics"], windowsOnly: true });
  return (
    <section aria-labelledby="traffic-heading" className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <h2 id="traffic-heading" className="text-section font-semibold">
          Traffic
        </h2>
        <EdgeSelector value={inv.edge} onChange={inv.setEdge} />
      </div>
      <TimeRangeBar {...inv.bar} />
      <Totals inv={inv} />
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel
          headingLevel={3}
          title="Queries by decision"
          description="What the edges did with each query."
          series={DECISIONS.map((d) => `by_decision.${d}`)}
          investigation={inv}
          kind="stacked"
          specs={DECISIONS.map((d) => ({ match: (l: ChartLine) => l.name === `by_decision.${d}`, label: d === "servfail" ? "failed" : d === "allow" ? "allowed" : d === "block" ? "blocked" : d === "rewrite" ? "rewritten" : d, color: DECISION_COLOR[d] }))}
        />
        <MetricPanel
          headingLevel={3}
          title="Queries by how they arrived"
          description="Plain DNS, DNS over TLS and DNS over HTTPS."
          series={["queries_by_transport"]}
          investigation={inv}
          kind="stacked"
          specs={[{ match: () => true, label: (l) => l.labels.transport ?? "unknown" }]}
          note="Only logged queries count here: a profile whose query log keeps only blocked and problem queries adds only those, and one that keeps none adds none."
        />
        <MetricPanel
          headingLevel={3}
          title="Time to answer"
          description="How long the edge took to answer: the median, and the slowest 1%."
          series={["latency_us.p50", "latency_us.p99"]}
          investigation={inv}
          format={(v) => `${formatNumber(v / 1000, 1)} ms`}
          specs={[
            { match: (l) => l.name === "latency_us.p50", label: "median" },
            { match: (l) => l.name === "latency_us.p99", label: "slowest 1%" },
          ]}
        />
        <UpstreamHealth inv={inv} />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <TopPanel kind="blocked" title="Most blocked names" inv={inv} />
        <TopPanel kind="allowed" title="Most allowed names" inv={inv} />
        <TopPanel kind="clients" title="Busiest devices" inv={inv} />
      </div>
      <p className="text-small text-muted-foreground">The three lists count logged queries only. A profile whose query log keeps only blocked and problem queries adds almost no allowed names; records an edge has not sent yet count once they arrive.</p>
    </section>
  );
}

export function OverviewPage() {
  return (
    <div className="space-y-5">
      <PageHeader title="Overview" description="What needs you, whether each part of Picket is working right now, and the traffic of the range you choose." />
      <NeedsAttention />
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <EdgesNow />
        <ListsNow />
        <ConfigurationNow />
        <PicketNow />
      </div>
      <Traffic />
    </div>
  );
}
