import { useMemo, useState, type ReactNode } from "react";
import type { Chart } from "../src/api/schema";
import { fmt, rangeLabel, tickTime, windowTime, type Data, type Session, type TimeSpan } from "./model";
import { ChartBars, Section, SettingLabel, type ChartPoint } from "./shared";
import { ChartFilters } from "./chart-filters";
import { timestamp } from "./time";

const other = { id: "Other", colour: "blue", bar: "blue-fill" };
const edgeKeys = [
  { id: "Picket Edge", colour: "green", bar: "mint" },
  { id: "Firewall helper", colour: "violet", bar: "violet" },
  other,
];
const coreKeys = [{ id: "Picket Core", colour: "green", bar: "mint" }, other];

type Reading = Pick<ChartPoint, "total" | "parts" | "note">;
type Sample = { time: number; end: number; cpu: Reading; memory: Reading; disk?: Reading };

// Process RSS can overlap. Keep the host total authoritative and skip the
// breakdown if the samples cannot describe a non-negative remainder.
function usage(total: number | null, process: number | null, helper?: number | null): Reading {
  if (total == null || total < 0) return { total: null, parts: [] };
  const rounded = Math.round(total * 100);
  const core = helper === undefined;
  if (process == null || helper === null || process + (helper ?? 0) > total) {
    return { total: rounded / 100, parts: [["sub", rounded / 100, core ? "Host" : "Router"]], note: "Breakdown unavailable" };
  }
  const first = Math.round(process * 100);
  const second = Math.min(Math.round((helper ?? 0) * 100), rounded - first);
  const values = core ? [first, rounded - first] : [first, second, rounded - first - second];
  return {
    total: rounded / 100,
    parts: (core ? coreKeys : edgeKeys).map(({ id, bar }, i) => [bar, (values[i] ?? 0) / 100, id]),
  };
}

const mib = (bytes?: number | null) => bytes == null ? null : bytes / 2 ** 20;

export function CorePerformance({ chart, intervals }: { chart: Chart; intervals: { time: number; end: number }[] }) {
  const lines = new Map(chart.series.filter((s) => s.name.startsWith("core_")).map((s) => [s.name, new Map(s.points)]));
  const points = intervals.map(({ time, end }) => {
    const value = (name: string) => lines.get(name)?.get(time / 1000) ?? null;
    const busy = value("core_host_cpu_busy_ratio"), cores = value("core_host_cpu_count"), cpu = value("core_cpu_ms");
    const total = value("core_host_mem_size"), available = value("core_host_mem_available");
    const disk = value("core_disk_size"), free = value("core_disk_free"), used = value("core_disk_used");
    return {
      time, end,
      cpu: usage(busy == null ? null : busy * 100, cpu == null || !cores ? null : 100 * cpu / ((end - time) * cores)),
      memory: usage(total == null || available == null ? null : mib(total - available), mib(value("core_rss"))),
      disk: usage(disk == null || free == null ? null : (disk - free) / 2 ** 30, used == null ? null : used / 2 ** 30),
    };
  });
  return <ResourceCharts points={points} host="Host" ticks={
    <div className="ticks">{[points[0]?.time, points.at(-1)?.end].map((t) =>
      t != null && <span key={t}>{timestamp(t, windowTime(t), { inline: true })}</span>)}</div>
  } />;
}

export function EdgePerformance({ edge, demo, range }: {
  edge: Data["edges"][number]; demo: Session; range: TimeSpan;
}) {
  const [tail, setTail] = useState(false);
  const chart = useMemo(() => demo.performance(edge.id, range), [demo, edge.id, range]);
  if (!edge.lastSeen) return <Section title="DNS performance"><p>Waiting for the first gateway report.</p></Section>;
  const lines = new Map(chart.series.filter((s) => s.edge === edge.id).map((s) => [s.name, new Map(s.points)]));
  const step = chart.step_s * 1000;
  const end = Math.floor(range.to / step) * step;
  const start = Math.ceil(range.from / step) * step;
  const points = Array.from({ length: (end - start) / step }, (_, i) => {
    const time = start + i * step;
    const value = (name: string) => time <= edge.lastSeen ? lines.get(name)?.get(time / 1000) : null;
    const hits = value("cache_hits"), misses = value("cache_misses");
    const latency = value(tail ? "latency_us.p99" : "latency_us.p50");
    const busy = value("host_cpu_busy_ratio"), cores = value("host_cpu_count");
    const total = value("host_mem_size"), available = value("mem_available");
    const cpuShare = (ms?: number | null) => ms == null || !cores ? null : 100 * ms / (step * cores);
    return {
      time, end: time + step, hits, misses, latency,
      cpu: usage(busy == null ? null : busy * 100, cpuShare(value("cpu_ms.edge")), cpuShare(value("cpu_ms.helper"))),
      memory: usage(total == null || available == null ? null : mib(total - available), mib(value("rss")), mib(value("cgroup_mem.helper_rss"))),
    };
  });
  const count = points.reduce((n, p) => p.hits == null || p.misses == null ? n : n + p.hits + p.misses, 0);
  const hits = points.reduce((n, p) => p.misses == null ? n : n + (p.hits ?? 0), 0);
  const tick = tickTime(range);
  const ticks = <div className="ticks">{timestamp(start, tick(start), { inline: true })}{timestamp(end, tick(end), { inline: true })}</div>;
  const last = points.findLast((point) => point.latency != null);
  const metric = tail ? "99th percentile" : "Median";
  return <>
    <Section title="DNS performance" action={<small>{rangeLabel(range)}</small>}>
      <p>All requests handled by this gateway.{!edge.online && " Offline · Showing past readings."}</p>
      {!range.hours && <p>Only complete {chart.step_s / 60}-minute intervals are shown.</p>}
      <div className="edge-metric">
        <div className="section-title"><strong>Cache hit rate</strong>
          <strong>{count ? fmt(Math.round(1000 * hits / count) / 10) + "%" : "—"}</strong>
        </div>
        {points.some((p) => p.hits != null && p.misses != null) ? <>
          <ChartBars summary="Gateway cache hit rate" unit="Hit rate (%)" peak={100} empty="No cache hits" points={points.map(({ time, end, hits, misses }) => {
            const total = hits == null || misses == null || hits + misses === 0 ? null : Math.round(1000 * hits / (hits + misses)) / 10;
            return { time, end, total, parts: total == null ? [] : [["mint", total, "Hit rate"]],
              note: hits != null && misses != null ? `${fmt(hits)} hits · ${fmt(misses)} misses` : undefined };
          })} />{ticks}
        </> : <p>No cache readings in this time range.</p>}
      </div>
      <div className="edge-metric">
        <div className="section-title"><strong>DNS latency</strong>
          <fieldset className="segments" aria-label="DNS latency">
            <button aria-pressed={!tail} onClick={() => setTail(false)}>Median</button>
            <button aria-pressed={tail} onClick={() => setTail(true)}>99th percentile</button>
          </fieldset>
        </div>
        {last?.latency != null ? <>
          <div className="under">Last reading · {fmt(last.latency / 1000)} ms · {timestamp(last.time, tick(last.time))}</div>
          <ChartBars summary={"Gateway DNS latency · " + metric} unit={metric + " (ms)"} empty="0 ms" points={points.map(({ time, end, latency }) => ({
            time, end, total: latency == null ? null : latency / 1000,
            parts: latency == null ? [] : [["blue-fill", latency / 1000, metric]],
          }))} />{ticks}
        </> : <p>No latency readings in this time range.</p>}
      </div>
    </Section>
    <Section
      title={<SettingLabel label="Resource usage" help="Select one label to isolate it on both charts. Select it again to show all, or select another to compare. CPU is a share of all cores. Memory shares are estimates because processes can share memory. Grey bars show totals without a breakdown." />}
      action={<small>{rangeLabel(range)}</small>}
    >
      <ResourceCharts points={points} host="Router" ticks={ticks} />
    </Section>
  </>;
}

const RESOURCE_META = {
  cpu: { label: "CPU", unit: "%" },
  memory: { label: "Memory", unit: " MiB" },
  disk: { label: "Disk used", unit: " GiB" },
} as const;

function ResourceCharts({ points, host, ticks }: { points: Sample[]; host: "Host" | "Router"; ticks: ReactNode }) {
  const [selected, select] = useState<string[]>([]);
  const metrics: ("cpu" | "memory" | "disk")[] = host === "Host" ? ["cpu", "memory", "disk"] : ["cpu", "memory"];
  return <>
    <ChartFilters label="Filter resource usage" className="decision-figures resource-key"
      items={host === "Host" ? coreKeys : edgeKeys} selected={selected} onChange={select}>
      {(name) => <><i className="chart-key" />{name}</>}
    </ChartFilters>
    {metrics.map((key) => {
      const { label, unit } = RESOURCE_META[key];
      const samples = points.map(({ time, end, [key]: reading }) => {
        if (!reading) return { time, end, total: null, parts: [] };
        if (!selected.length) return { time, end, ...reading };
        const parts = reading.parts.filter(([, , label]) => selected.includes(label));
        const total = parts.length ? Math.round(parts.reduce((sum, [, n]) => sum + n, 0) * 100) / 100 : null;
        return { time, end, total, parts };
      });
      const latest = samples.findLast((sample) => sample.total !== null);
      return (
        <div className="edge-metric" key={key}>
          <div className="section-title">
            <strong>{label}</strong>
            {latest?.total != null && <strong>{timestamp(latest.time, fmt(latest.total) + unit)}</strong>}
          </div>
          {latest ? <>
            <ChartBars summary={(selected.join(" + ") || host) + " " + label} className="resource-bars" peak={0.01}
              unit={label + " (" + unit.trim() + ")"} empty={"0" + unit} points={samples} />
            {ticks}
          </> : <p>No {label.toLowerCase()} readings in this time range.</p>}
        </div>
      );
    })}
  </>;
}
