// Status (DESIGN §11 area 5): is Picket itself healthy. What is true right now first, then the
// charts of core's resources, its work, the log pipeline and the audits over the chosen range.
//
// Boundaries on charts (DESIGN §6.7; #127): a limit the settings state is drawn, with how close
// the latest value is. An alert whose level core does not serve yet (API-NEEDS A-2) gets no line
// and no copied constant: the chart says the level is not known, and shows whether the alert is
// open and how long its condition must hold.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useConnection, useJobReports } from "@/api/events";
import { client, unwrap } from "@/api/http";
import { retryJobsConfirmation } from "@/api/jobs-order";
import { qk, useJobs, useJobsConfirmationPending, useMetrics, useOpenAlerts, useSettings } from "@/api/queries";
import type { Alert, ChartLine, Window } from "@/api/types";
import { MetricPanel } from "@/components/charts/metric-panel";
import { shownAttr, sumSeries } from "@/components/charts/series";
import { Value, fromQuery, ok, type DataValue } from "@/components/patterns/data-state";
import { useInvestigation, type Investigation } from "@/components/patterns/investigation";
import { Figure, PageHeader, Panel } from "@/components/patterns/page";
import { EdgeSelector } from "@/components/patterns/scope";
import { ErrorState } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { cpuPercent, ratioPercent, spoolAge, swapBackingLabel } from "@/features/edges/charts";
import { statedDelays } from "@/features/settings/alert-delays";
import { computeCoverage } from "@/lib/coverage";
import { areaOfAlert } from "@/features/alerts/kinds";
import { formatBytes, formatCompact, formatNumber, formatPercent, formatSeconds, parseDuration } from "@/lib/format";
import { label, QUEUE_DROP } from "@/lib/terms";

const MIB = 1024 * 1024;
const byLabel = (key: string, fallback = "unknown") => (l: ChartLine) => l.labels[key] ?? fallback;
const withEdge = (label: string) => (l: ChartLine) => (l.edge ? `${label} · ${l.edge}` : label);

/**
 * What core's last maintenance of its main database measured (`core_db_maintenance{measure}`,
 * retention.rs), in bytes. The two write-ahead log measures are recorded only by a run whose
 * checkpoint ran.
 */
export const MAINTENANCE_MEASURE: Record<string, string> = {
  free_before: "free in the file before",
  freed: "given back to the disk",
  free_after: "free in the file after",
  reserve: "kept free for builds to reuse",
  build_work: "largest build's working space, last day",
  wal_before: "write-ahead log before",
  wal_after: "write-ahead log after",
};

/**
 * The parts of core's file stores (`store_bytes{part}`, metrics/resources.rs `STORE_PARTS`), in
 * bytes.
 */
export const STORE_PART: Record<string, string> = {
  segments: "feed entries",
  downloads: "feed files as downloaded or saved",
  blobs: "bundle files and other stored files",
  staging: "files being written",
  key_sets: "bundles' compiled keys",
};

/** A self-check line: its result, and why for a result other than ok (`reason` is empty for ok). */
export const selfCheckLabel = (l: ChartLine) => `${l.labels.result ?? "unknown"}${l.labels.reason ? `: ${l.labels.reason}` : ""}${l.edge ? ` · ${l.edge}` : ""}`;

/** The newest value a chart holds for a series (its lines summed), or null when it has none. */
export function latestValue(chart: { series?: ChartLine[] } | undefined, name: string): number | null {
  let out: number | null = null;
  for (const l of chart?.series ?? []) {
    if (l.name !== name) continue;
    const last = [...l.points].reverse().find((p) => p[1] !== null);
    if (last && last[1] !== null) out = (out ?? 0) + last[1];
  }
  return out;
}

/** An alert kind's state for a chart: open (with a link), or not open, or not known. */
function AlertState({ kind, what, alerts, delays }: { kind: string; what: string; alerts: { data: Alert[] | undefined; isPending: boolean; error: unknown }; delays: Record<string, string> | undefined }) {
  const open = alerts.data?.filter((a) => a.kind === kind) ?? [];
  const firstOpen = open[0];
  const stated = statedDelays().get(kind);
  const stored = delays?.[kind];
  const delay = stored !== undefined ? parseDuration(stored) : (stated ?? 0);
  return (
    <span data-slot="alert-state" data-kind={kind}>
      {alerts.data === undefined ? (
        <>Whether the alert for {what} is open {alerts.isPending ? "is being read" : "could not be read"}. </>
      ) : firstOpen ? (
        <>
          <Link to="/alerts/$alertId" params={{ alertId: String(firstOpen.id) }} className="font-medium text-critical-foreground underline underline-offset-2">
            The alert for {what} is open
          </Link>
          .{" "}
        </>
      ) : (
        <>The alert for {what} is not open. </>
      )}
      {delay === null ? null : delay === 0 ? "It opens as soon as the condition is seen" : `It opens once the condition has held for ${formatSeconds(delay)}`}
      {delay !== null && (stored !== undefined ? " (set in Settings, Alerts)." : stated !== undefined ? " (the default; Settings, Alerts)." : ".")}
    </span>
  );
}

function JobsNow() {
  const qc = useQueryClient();
  const live = useConnection() === "open";
  // `job` events report heavy jobs as they start and end; light jobs and waiting heavy jobs send
  // none, so the lanes are still read every 30 s, and every 5 s while the event connection is down.
  const q = useJobs(live ? 30_000 : 5000);
  const confirming = useJobsConfirmationPending();
  const recent = useJobReports(0, () => true);
  const v = (pick: (j: NonNullable<typeof q.data>) => number): DataValue => fromQuery(q, (j) => ok(pick(j)));
  const ended = recent.filter((r) => r.phase === "end").slice(-10).reverse();
  const retryJobs = () => {
    if (confirming) {
      void retryJobsConfirmation(qc);
    } else {
      void q.refetch();
    }
  };
  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5" role="group" aria-label="Job queues now">
        <Figure label="Short jobs waiting" value={<Value value={v((j) => j.light_depth)} />} hint={<>Dropped because the queue was full: <Value value={v((j) => j.light_dropped)} /></>} />
        <Figure label="Long jobs waiting" value={<Value value={v((j) => j.heavy_depth)} />} hint={<>Dropped because the queue was full: <Value value={v((j) => j.heavy_dropped)} /></>} />
        <Figure label="Long job running" value={<span className="text-body font-medium break-all">{q.data ? (q.data.heavy_running ?? "None") : q.isPending ? "…" : "Not known"}</span>} hint="Downloads, bundle builds and the like run one at a time." />
        <Figure label="Long jobs finished" value={<Value value={v((j) => j.heavy_completed)} format={formatCompact} />} hint="Since picket-core started." />
        <Figure label="Long jobs failed" value={<Value value={v((j) => j.heavy_failed)} format={formatCompact} />} hint="Since picket-core started." />
      </div>
      {confirming ? (
        <output data-slot="jobs-confirming" className="flex flex-wrap items-center gap-2 rounded-md border border-attention/50 bg-attention-surface px-3 py-2 text-body">
          <span>
            {q.error
              ? "Job queues could not be confirmed with core; live updates are held until a read succeeds."
              : "Confirming job queues with core; live updates are held until this read completes."}
          </span>
          {!q.error && (
            <Button size="sm" variant="outline" className="ml-auto" onClick={retryJobs}>
              Retry
            </Button>
          )}
        </output>
      ) : null}
      {q.error ? <ErrorState error={q.error} onRetry={retryJobs} /> : null}
      {ended.length > 0 && (
        <Panel headingLevel={3} title="Long jobs finished since this page opened" description="The newest ten, as core reported them.">
          <table aria-label="Recently finished long jobs" className="w-full text-body">
            <thead>
              <tr className="border-b text-left text-small text-muted-foreground">
                <th className="py-1.5 pr-3 font-medium">Job</th>
                <th className="py-1.5 pr-3 font-medium">Result</th>
                <th className="py-1.5 text-right font-medium">Took</th>
              </tr>
            </thead>
            <tbody>
              {ended.map((r) => (
                <tr key={`${r.job}:${r.run}`} className="border-b last:border-0">
                  <td className="py-1.5 pr-3">
                    <SafeText mono>{r.job}</SafeText>
                  </td>
                  <td className="py-1.5 pr-3">
                    {r.outcome === "ok" ? <StatusText tone="ok">Finished</StatusText> : r.outcome === "failed" ? <StatusText tone="critical">Failed</StatusText> : r.outcome === "superseded" ? <StatusText>Replaced by a newer job</StatusText> : <StatusText>Ended</StatusText>}
                  </td>
                  <td className="py-1.5 text-right tabular-nums">{r.ms === null || r.ms === undefined ? "Not reported" : formatSeconds(Math.round(r.ms / 1000)) || `${r.ms} ms`}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
    </div>
  );
}

function Now() {
  const live = useConnection();
  const settings = useSettings();
  const alerts = useOpenAlerts();
  const queue = useQuery({ queryKey: qk.dnssecQueue, queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/dnssec/queue", { signal })), refetchInterval: live === "open" ? 30_000 : 5000 });
  const health = (alerts.data ?? []).filter((a) => areaOfAlert(a) === "health");
  const byKind = new Map<string, Alert[]>();
  for (const a of health) byKind.set(a.kind, [...(byKind.get(a.kind) ?? []), a]);
  const s = settings.data;
  return (
    <Panel title="Now" description="What is true at this moment. Core does not serve a status per part of Picket yet, so this shows what it does report: its open alerts, its clock, its queues and this page's connection.">
      <div className="grid gap-x-6 gap-y-3 md:grid-cols-2">
        <div className="space-y-1.5 text-body">
          <p className="font-medium">Open alerts about system health</p>
          {alerts.data === undefined ? (
            <p className="text-muted-foreground">{alerts.isPending ? "Reading…" : "Could not be read, so it is not known whether any is open."}</p>
          ) : health.length === 0 ? (
            <StatusText tone="ok">None is open.</StatusText>
          ) : (
            <ul className="space-y-0.5" aria-label="Open system health alerts">
              {[...byKind].map(([kind, list]) => {
                const first = list[0];
                if (!first) return null;
                return (
                  <li key={kind}>
                    <StatusText tone={list.some((a) => a.severity === "critical") ? "critical" : "attention"}>
                      <Link to="/alerts/$alertId" params={{ alertId: String(first.id) }} className="underline underline-offset-2">
                        <SafeText>{first.title}</SafeText>
                      </Link>
                      {list.length > 1 ? ` and ${list.length - 1} more of this kind` : ""}
                    </StatusText>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
        <div className="space-y-1.5 text-body">
          <p>
            Live updates to this page:{" "}
            {live === "open" ? <StatusText tone="ok">connected</StatusText> : live === "connecting" ? <StatusText tone="attention">connecting; figures are read every few seconds meanwhile</StatusText> : <StatusText tone="attention">not connected; figures are read every few seconds</StatusText>}
          </p>
          <p>
            Core's clock:{" "}
            {s ? s.lanca.clock_synced ? <StatusText tone="ok">synchronised</StatusText> : <StatusText tone="attention">not synchronised. Times in records may be off, and the LAN CA cannot be rotated.</StatusText> : <span className="text-muted-foreground">{settings.isPending ? "reading…" : "not known"}</span>}
          </p>
          <div>
            DNSSEC audit:{" "}
            {s ? (
              s.settings.dnssec?.audit?.enabled === false ? (
                <StatusText>Audit off</StatusText>
              ) : (
                <>
                  <StatusText tone="ok">Audit on</StatusText>, answers waiting: <Value value={fromQuery(queue, (d) => ok(d.depth))} />
                </>
              )
            ) : (
              <span className="text-muted-foreground">{settings.isPending ? "reading…" : "not known"}</span>
            )}
          </div>
          <div>
            Cross-check:{" "}
            {s ? (
              s.settings.crosscheck?.enabled ? (
                <>
                  <StatusText tone="ok">On</StatusText>, answers waiting: <Value value={fromQuery(queue, (d) => ok(d.crosscheck_depth))} />
                </>
              ) : (
                <StatusText>Off</StatusText>
              )
            ) : (
              <span className="text-muted-foreground">{settings.isPending ? "reading…" : "not known"}</span>
            )}
          </div>
        </div>
      </div>
    </Panel>
  );
}

/** Alert evidence against its limit from the settings: the limit drawn, and the latest value beside it. */
function EvidencePanel({ inv }: { inv: Investigation }) {
  const settings = useSettings();
  const alerts = useOpenAlerts();
  const q = useMetrics(["evidence_bytes"], inv.window as Window, "all", { refetchInterval: inv.refetchInterval || undefined });
  const limitMib = settings.data?.settings.alerts?.evidence_total_mib;
  const limit = limitMib === undefined ? null : limitMib * MIB;
  const latest = latestValue(q.data, "evidence_bytes");
  return (
    <MetricPanel
      headingLevel={3}
      title="Alert evidence"
      description="Disk space used by the query records kept with alerts."
      series={["evidence_bytes"]}
      investigation={{ ...inv, edge: "all" }}
      format={formatBytes}
      boundaries={limit === null ? [] : [{ kind: "limit", label: "Evidence storage limit (Settings, Alerts)", value: limit }]}
      specs={[{ match: () => true, label: "evidence" }]}
      note={
        <span data-slot="headroom">
          {limit === null ? (
            <>The limit could not be read from the settings, so it is not drawn. </>
          ) : latest === null ? (
            <>Limit {formatBytes(limit)}, from the current settings. No value was recorded in this range. </>
          ) : (
            <>
              Latest {formatBytes(latest)} of {formatBytes(limit)} ({formatPercent(latest / limit, 0)}); {latest >= limit ? "the limit is reached: new alerts keep no evidence" : `${formatBytes(limit - latest)} left`}. The limit is from the current settings; an earlier one is not shown.{" "}
            </>
          )}
          <AlertState kind="alert_evidence_full" what="full evidence storage" alerts={alerts} delays={settings.data?.settings.alerts?.delays} />
        </span>
      }
    />
  );
}

function DiskPanel({ inv }: { inv: Investigation }) {
  const settings = useSettings();
  const alerts = useOpenAlerts();
  return (
    <MetricPanel
      headingLevel={3}
      title="Disk"
      description="Picket's files, and the free space left on the disk they are on."
      series={["core_disk_used", "core_disk_free", "core_disk_size"]}
      investigation={{ ...inv, edge: "all" }}
      format={formatBytes}
      specs={[
        { match: (l) => l.name === "core_disk_used", label: "Picket's files" },
        { match: (l) => l.name === "core_disk_free", label: "free on that disk" },
        { match: (l) => l.name === "core_disk_size", label: "the disk's size" },
      ]}
      note={
        <span data-slot="boundary-unknown">
          Core alerts when the disk is nearly full; this chart doesn't draw the level it alerts at.{" "}
          <AlertState kind="core_disk_low" what="low disk space" alerts={alerts} delays={settings.data?.settings.alerts?.delays} />
        </span>
      }
    />
  );
}

function Coverage({ inv }: { inv: Investigation }) {
  const window = inv.window as Window;
  const totals = useMetrics(["by_decision.allow", "by_decision.servfail"], window, inv.edge);
  const core = useMetrics(["dnssec_answers", "dnssec_coverage"], window, inv.edge);
  let body: React.ReactNode;
  if (totals.data === undefined || core.data === undefined) body = totals.isPending || core.isPending ? <Skeleton className="h-40 w-full" aria-label="Loading" /> : <ErrorState error={totals.error ?? core.error} onRetry={() => void Promise.all([totals.refetch(), core.refetch()])} />;
  else {
    const allowed = sumSeries(totals.data, "by_decision.allow");
    const servfail = sumSeries(totals.data, "by_decision.servfail");
    const answers = sumSeries(core.data, "dnssec_answers");
    const classes: Record<string, number> = {};
    const fallbackOutcomes: Record<string, number> = {};
    for (const l of core.data.series) {
      if (l.name !== "dnssec_coverage") continue;
      const total = l.points.reduce((a, p) => a + (p[1] ?? 0), 0);
      const cls = l.labels.class ?? "unknown";
      classes[cls] = (classes[cls] ?? 0) + total;
      if (cls === "fallback" && l.labels.outcome) fallbackOutcomes[l.labels.outcome] = (fallbackOutcomes[l.labels.outcome] ?? 0) + total;
    }
    const { rows, total } = computeCoverage({ answersGot: (allowed ?? 0) + (servfail ?? 0), logged: answers ?? 0, classes, fallbackOutcomes });
    body = (
      <div className="space-y-3">
        <div className="flex h-3 w-full overflow-hidden rounded-full bg-muted" role="img" aria-label="Shares of how answers were checked">
          {rows
            .filter((r) => r.share > 0)
            .map((r, i) => (
              <div key={r.key} title={`${r.label}: ${formatPercent(r.share)}`} className="h-full" style={{ width: `${r.share * 100}%`, background: `var(--chart-${(i % 6) + 1})` }} />
            ))}
        </div>
        <table aria-label="DNSSEC coverage" className="w-full text-body" data-rendered={shownAttr([[allowed, "by_decision.allow"], [servfail, "by_decision.servfail"], [answers, "dnssec_answers"], [Object.keys(classes).length > 0, "dnssec_coverage"]])}>
          <thead>
            <tr className="border-b text-left text-small text-muted-foreground">
              <th className="py-1.5 pr-3 font-medium">Answers devices got</th>
              <th className="py-1.5 pr-3 text-right font-medium">Count</th>
              <th className="py-1.5 text-right font-medium">Share</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.key} className="border-b">
                <td className="py-1.5 pr-3">
                  {r.label}
                  {r.key === "fallback" && Object.keys(fallbackOutcomes).length > 0 && (
                    <span className="ml-2 text-small text-muted-foreground">({Object.entries(fallbackOutcomes).map(([k, v]) => `${k} ${formatCompact(v)}`).join(", ")})</span>
                  )}
                </td>
                <td className="py-1.5 pr-3 text-right tabular-nums">{formatCompact(r.count)}</td>
                <td className="py-1.5 text-right tabular-nums">{formatPercent(r.share)}</td>
              </tr>
            ))}
            <tr>
              <td className="py-1.5 pr-3 font-medium">Total</td>
              <td className="py-1.5 pr-3 text-right font-medium tabular-nums">{formatCompact(total)}</td>
              <td className="py-1.5 text-right font-medium tabular-nums">{total > 0 ? "100 %" : "No answers"}</td>
            </tr>
          </tbody>
        </table>
        <p className="text-small text-muted-foreground">Not recorded covers profiles whose query log keeps only blocked and problem queries or none, records an edge or core dropped, and records an edge has not sent yet.</p>
      </div>
    );
  }
  return (
    <Panel headingLevel={3} title="How answers were checked" description="Of the answers devices got in this range (allowed, and failed lookups), how each was audited, or why it was not.">
      {body}
    </Panel>
  );
}

function Heading({ children }: { children: React.ReactNode }) {
  return <h2 className="pt-2 text-section font-semibold">{children}</h2>;
}

/**
 * A queue's name as System → Queues shows it (core's queue registry), by the id a chart's line
 * carries. Until the names load, or if they can't, a line shows the id.
 */
function useQueueName(): (id: string | undefined) => string {
  const queues = useQuery({
    queryKey: ["queues", "24h"], staleTime: Infinity,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/queues", { params: { query: { window: "24h" } }, signal })),
  });
  return (id) => queues.data?.find((q) => q.id === id)?.name ?? id ?? "queue";
}

export function StatusPage() {
  const page = useInvestigation({ sources: ["metrics"], windowsOnly: true });
  const settings = useSettings();
  const core = { ...page, edge: "all" };
  // Charts of what each edge reports keep one line per edge when every edge is chosen.
  const perEdge = { ...page, edge: page.edge === "all" ? "each" : page.edge };
  const crosscheckOn = settings.data?.settings.crosscheck?.enabled === true;
  const queueName = useQueueName();
  return (
    <div className="space-y-4">
      <PageHeader title="Status" description="Whether Picket itself is healthy: what is true right now, then core's resources, its work, the log pipeline and the audits over the range you choose." />
      <Now />
      <Heading>Work</Heading>
      <Link to="/system/queues" className="text-body underline underline-offset-2">View all queues</Link>
      <JobsNow />
      <div className="flex flex-wrap items-end justify-between gap-3 pt-2">
        <h2 className="text-section font-semibold">Over time</h2>
        <EdgeSelector value={page.edge} onChange={page.setEdge} />
      </div>
      <TimeRangeBar {...page.bar} />
      <p className="text-small text-muted-foreground">The edge choice applies to the charts of what edges report (the log pipeline). Core's own charts are core's whichever edge is chosen.</p>
      <Heading>Resources</Heading>
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel headingLevel={3} title="Memory" description="Memory picket-core holds." series={["core_rss"]} investigation={core} format={formatBytes} specs={[{ match: () => true, label: "picket-core" }]} />
        <MetricPanel headingLevel={3} title="Processor" description="100% = one core fully used." series={["core_cpu_ms"]} investigation={core} transform={cpuPercent} format={(v) => `${formatNumber(v, 1)} %`} specs={[{ match: () => true, label: "picket-core" }]} />
        <MetricPanel
          headingLevel={3}
          title="Memory of core's machine"
          description="What the machine core runs on has and has available, core or not, and the limit of core's unit where it has one (none: no line)."
          series={["core_host_mem_size", "core_host_mem_available", "core_cgroup_mem_limit"]}
          investigation={core}
          format={formatBytes}
          specs={[
            { match: (l) => l.name === "core_host_mem_size", label: "total" },
            { match: (l) => l.name === "core_host_mem_available", label: "available" },
            { match: (l) => l.name === "core_cgroup_mem_limit", label: "unit's limit" },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Swap of core's machine"
          description="Swap on the machine core runs on, split by backing (disk versus compressed RAM in zram), with the physical memory zram holds where available."
          series={["core_host_swap_used", "core_host_swap_size", "core_host_zram_mem_used"]}
          investigation={core}
          format={formatBytes}
          specs={[
            { match: (l) => l.name === "core_host_swap_used", label: (l) => swapBackingLabel(l, "used") },
            { match: (l) => l.name === "core_host_swap_size", label: (l) => swapBackingLabel(l, "size") },
            { match: (l) => l.name === "core_host_zram_mem_used", label: "zram RAM" },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Processor of core's machine"
          description="How busy all of the machine's cores were, core or not (100 % is every core), from two readings in a row; a restart starts again rather than showing a spike."
          series={["core_host_cpu_busy_ratio"]}
          investigation={core}
          transform={ratioPercent}
          format={(v) => `${formatNumber(v, 1)} %`}
          specs={[{ match: () => true, label: "busy" }]}
        />
        <MetricPanel headingLevel={3} title="Cores of core's machine" series={["core_host_cpu_count"]} investigation={core} specs={[{ match: () => true, label: "cores" }]} />
        <DiskPanel inv={page} />
        <MetricPanel headingLevel={3} title="Databases" description="The size of each of core's databases: configuration, charts, and the query log." series={["db_bytes"]} investigation={core} format={formatBytes} specs={[{ match: () => true, label: byLabel("db", "database") }]} />
        <MetricPanel
          headingLevel={3}
          title="Stored files"
          description="The files core keeps outside its databases: the entries of feeds, the files of feeds as they were downloaded or saved, the files of bundle versions and other stored files, and files still being written."
          series={["store_bytes"]}
          investigation={core}
          format={formatBytes}
          specs={[{ match: () => true, label: (l) => STORE_PART[l.labels.part ?? ""] ?? l.labels.part ?? "unknown" }]}
        />
        <MetricPanel
          headingLevel={3}
          title="Database maintenance"
          description="What the last hourly maintenance of core's main database did: the free space inside the file before and after, what it gave back to the disk, what it keeps free so bundle builds reuse it instead of growing the file, and the write-ahead log before and after it was emptied."
          series={["core_db_maintenance"]}
          investigation={core}
          format={formatBytes}
          specs={[{ match: () => true, label: (l) => MAINTENANCE_MEASURE[l.labels.measure ?? ""] ?? l.labels.measure ?? "unknown" }]}
        />
        <EvidencePanel inv={page} />
      </div>
      <Heading>Work over time</Heading>
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel headingLevel={3} title="Work dropped" series={["queue_dropped"]} investigation={core} specs={[{ match: () => true, label: (line) => `${queueName(line.labels.queue)} · ${label(QUEUE_DROP, line.labels.reason)}` }]} />
        <MetricPanel headingLevel={3} title="Work waiting" description="How much each of core's queues holds." series={["queue_depth"]} investigation={core} specs={[{ match: () => true, label: (line) => queueName(line.labels.queue) }]} />
        <MetricPanel
          headingLevel={3}
          title="How long jobs take"
          description="By kind of job: the median, and the slowest 1%."
          series={["job_ms.p50", "job_ms.p99"]}
          investigation={core}
          format={(v) => `${formatNumber(v, 0)} ms`}
          specs={[
            { match: (l) => l.name === "job_ms.p50", label: (l) => `${l.labels.kind ?? "job"} median` },
            { match: (l) => l.name === "job_ms.p99", label: (l) => `${l.labels.kind ?? "job"} slowest 1%` },
          ]}
        />
      </div>
      <Heading>Log pipeline</Heading>
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel
          headingLevel={3}
          title="Query records received"
          description="Records core took from the edges, and the names edges sent only for core's checks: queries a profile's query log doesn't keep, which make no query record."
          series={["log_records", "log_checks"]}
          investigation={perEdge}
          specs={[
            { match: (l) => l.name === "log_records", label: withEdge("records") },
            { match: (l) => l.name === "log_checks", label: withEdge("names sent for checks only") },
          ]}
        />
        <MetricPanel headingLevel={3} title="Records waiting on edges" description="Disk space each edge uses for records core has not taken yet." series={["spool.bytes"]} investigation={perEdge} format={formatBytes} specs={[{ match: () => true, label: withEdge("waiting") }]} />
        <MetricPanel headingLevel={3} title="Age of the oldest waiting record" description="Per edge. It grows while an edge cannot reach core." series={["spool.oldest_ts"]} investigation={perEdge} transform={spoolAge} format={formatSeconds} specs={[{ match: () => true, label: withEdge("oldest record") }]} />
        <MetricPanel
          headingLevel={3}
          title="Records lost"
          description="Records core dropped, by reason; records each edge dropped; and records stored without their answer."
          series={["log_dropped", "logs.dropped", "log_answer_missing"]}
          investigation={perEdge}
          specs={[
            { match: (l) => l.name === "log_dropped", label: (l) => `core: ${l.labels.reason ?? "unknown"}${l.edge ? ` · ${l.edge}` : ""}` },
            { match: (l) => l.name === "logs.dropped", label: (l) => `edge: ${l.labels.reason ?? "unknown"}${l.edge ? ` · ${l.edge}` : ""}` },
            { match: (l) => l.name === "log_answer_missing", label: withEdge("stored without the answer") },
          ]}
        />
        <MetricPanel headingLevel={3} title="Answers that differ from the rules" description="Core checks each recorded answer against what the rules should have given. By what differed." series={["wire_mismatch"]} investigation={perEdge} specs={[{ match: () => true, label: (l) => withEdge(l.labels.kind ?? "unknown")(l) }]} />
        <MetricPanel
          headingLevel={3}
          title="Attribution self-checks"
          description="Core works out which rule decided each recorded answer, then checks that against what the edge recorded. By result: ok, mismatch (an alert follows), unverified or skipped, each of the last three with its reason."
          series={["attribution_self_checks"]}
          investigation={perEdge}
          specs={[{ match: () => true, label: selfCheckLabel }]}
        />
        <MetricPanel headingLevel={3} title="Records waiting to be attributed" description="Records for which core has not yet worked out which rule decided." series={["queue_depth"]} investigation={core} transform={(ls) => ls.filter((l) => l.labels.queue === "attribution")} specs={[{ match: () => true, label: "waiting" }]} />
        <MetricPanel headingLevel={3} title="Work skipped to stay within limits" description="What core gave up rather than fall behind: records past the analysis budget, evidence not copied, found-later and trial checks, and chart values that could not be stored." series={["analysis_skipped"]} investigation={core} specs={[{ match: () => true, label: byLabel("work") }]} />
      </div>
      <Heading>DNSSEC audit</Heading>
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel headingLevel={3} title="Audit results" series={["dnssec_results"]} investigation={core} kind="stacked" specs={[{ match: () => true, label: byLabel("outcome") }]} />
        <MetricPanel
          headingLevel={3}
          title="Answers waiting, and extra lookups"
          description="Answers waiting to be audited, and lookups the audit made itself because the edge's record was not enough."
          series={["queue_depth", "dnssec_fallback"]}
          investigation={core}
          transform={(ls) => ls.filter((l) => l.name !== "queue_depth" || l.labels.queue === "dnssec")}
          specs={[
            { match: (l) => l.name === "queue_depth", label: "waiting" },
            { match: (l) => l.name === "dnssec_fallback", label: "extra lookups" },
          ]}
        />
        <MetricPanel headingLevel={3} title="Answers not audited" description="Dropped from the queue because it was full, or because they waited longer than the query log is kept." series={["dnssec_dropped"]} investigation={core} specs={[{ match: () => true, label: byLabel("reason") }]} />
      </div>
      <Coverage inv={page} />
      <Heading>Cross-check</Heading>
      {crosscheckOn ? (
        <div className="grid gap-4 xl:grid-cols-2">
          <MetricPanel headingLevel={3} title="Cross-check results" description="By what was checked and how it came out." series={["crosscheck"]} investigation={core} specs={[{ match: () => true, label: (l) => `${l.labels.check ?? "check"}: ${l.labels.result ?? "unknown"}` }]} />
          <MetricPanel headingLevel={3} title="Cross-check queue" description="Answers waiting to be compared." series={["queue_depth"]} investigation={core} transform={(ls) => ls.filter((l) => l.labels.queue === "crosscheck")} specs={[{ match: () => true, label: "waiting" }]} />
        </div>
      ) : (
        <p className="text-body text-muted-foreground" data-slot="crosscheck-off">
          {settings.data ? (
            <>
              The cross-check is off, so there is nothing to chart. It is turned on under{" "}
              <Link to="/settings" search={{ tab: "dnssec" }} className="underline underline-offset-2">
                Settings, Audits
              </Link>
              .
            </>
          ) : settings.isPending ? (
            "Reading whether the cross-check is on…"
          ) : (
            "Whether the cross-check is on could not be read."
          )}
        </p>
      )}
      <Heading>Re-checks and found later</Heading>
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel headingLevel={3} title="Re-checks by lookup providers" description="Names checked again after they were first answered: run, skipped and dropped, per provider." series={["rechecks"]} investigation={core} specs={[{ match: () => true, label: (l) => `${l.labels.provider ?? "provider"}: ${l.labels.result ?? "unknown"}` }]} />
        <MetricPanel headingLevel={3} title="Blocks found by re-checks" series={["recheck_blocks"]} investigation={core} specs={[{ match: () => true, label: byLabel("provider", "provider") }]} />
        <MetricPanel headingLevel={3} title="Found later in a feed" description="Answers a feed's later update would have blocked, by the name asked for, a name the answer pointed to or an address in it. Per feed, counted when the update arrived." series={["retro_hits"]} investigation={core} specs={[{ match: () => true, label: byLabel("feed", "feed") }]} />
      </div>
    </div>
  );
}
