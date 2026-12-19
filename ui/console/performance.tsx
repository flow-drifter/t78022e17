import { useMemo, useState, type ReactNode } from "react";
import { formatBytes } from "../src/lib/format";
import {
  buildEdgePerformance,
  chartIntervals,
  CORE_RESOURCE_KEYS,
  EDGE_RESOURCE_KEYS,
  type CoreResourceSummary,
  type ResourceSample,
} from "../src/features/status/metrics";
import type { DiskAlertSummary } from "../src/features/status/catalogue";
import { fmt, rangeLabel, tickTime, type Data, type Session, type TimeSpan } from "./model";
import { ChartBars, Section, SettingLabel, type ChartThreshold } from "./shared";
import { ChartFilters } from "./chart-filters";
import { timestamp } from "./time";

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;

type ResourceMetric = "cpu" | "memory" | "disk";
type MetricThresholdSet = Partial<Record<ResourceMetric, { total?: ChartThreshold; process?: ChartThreshold }>>;

const RESOURCE_META = {
  cpu: { label: "CPU", unit: "%" },
  memory: { label: "Memory", unit: " MiB" },
  disk: { label: "Disk used", unit: " GiB" },
} as const;

function diskThresholdNote(diskAlert: DiskAlertSummary | undefined): string | undefined {
  if (!diskAlert) return undefined;
  if (diskAlert.freeThresholdBytes !== null) {
    return `Alerts below ${formatBytes(diskAlert.freeThresholdBytes)} free`;
  }
  return "Low-disk alert threshold unavailable";
}

function cachePointNote(hits: number | null, misses: number | null, noLookups: boolean): string | undefined {
  if (hits === null || misses === null) return undefined;
  if (noLookups) return "No cache lookups · 0 hits · 0 misses";
  return `${fmt(hits)} hits · ${fmt(misses)} misses`;
}

function activeThreshold(
  thresholds: MetricThresholdSet | undefined,
  key: ResourceMetric,
  selectedCount: number,
  isolatingProcess: boolean,
): ChartThreshold | undefined {
  if (selectedCount === 0) return thresholds?.[key]?.total;
  if (isolatingProcess) return thresholds?.[key]?.process;
  return undefined;
}

export function CorePerformance({
  summary,
  diskAlert,
  range,
}: Readonly<{
  summary: CoreResourceSummary;
  diskAlert?: DiskAlertSummary;
  range: TimeSpan;
}>) {
  const tick = tickTime(range);
  const thresholds: MetricThresholdSet = {
    ...(summary.containerMemLimitBytes !== null
      ? {
          memory: {
            process: {
              value: Math.round((summary.containerMemLimitBytes / MIB) * 100) / 100,
              label: `Container memory limit (${formatBytes(summary.containerMemLimitBytes)})`,
              tone: "blue",
            },
          },
        }
      : {}),
    ...(diskAlert?.usedThresholdBytes != null
      ? {
          disk: {
            total: {
              value: Math.round((diskAlert.usedThresholdBytes / GIB) * 100) / 100,
              label: `Low-disk alert threshold (${formatBytes(diskAlert.freeThresholdBytes)} free)`,
              tone: "amber",
            },
          },
        }
      : {}),
  };
  const notes: Partial<Record<ResourceMetric, string>> = {
    ...(summary.hostMemTotalBytes !== null || summary.containerMemLimitBytes !== null
      ? {
          memory: [
            summary.hostMemTotalBytes !== null && `Host total ${formatBytes(summary.hostMemTotalBytes)}`,
            summary.hostMemAvailableBytes !== null && `Available ${formatBytes(summary.hostMemAvailableBytes)}`,
            summary.containerMemLimitBytes !== null && `Container limit ${formatBytes(summary.containerMemLimitBytes)}`,
          ]
            .filter(Boolean)
            .join(" · "),
        }
      : {}),
    ...(summary.diskSizeBytes !== null || diskAlert
      ? {
          disk: [
            summary.diskSizeBytes !== null && `Capacity ${formatBytes(summary.diskSizeBytes)}`,
            summary.diskFreeBytes !== null && `Free ${formatBytes(summary.diskFreeBytes)}`,
            diskThresholdNote(diskAlert),
          ]
            .filter(Boolean)
            .join(" · "),
        }
      : {}),
  };
  return (
    <ResourceCharts
      points={summary.points}
      host="Host"
      thresholds={thresholds}
      notes={notes}
      ticks={
        <div className="ticks">
          {[summary.points[0]?.time, summary.points.at(-1)?.end].map(
            (t) => t != null && <span key={t}>{timestamp(t, tick(t))}</span>,
          )}
        </div>
      }
    />
  );
}

export function EdgePerformance({
  edge,
  demo,
  range,
}: Readonly<{
  edge: Data["edges"][number];
  demo: Session;
  range: TimeSpan;
}>) {
  const [tail, setTail] = useState(false);
  const chart = useMemo(() => demo.performance(edge.id, range), [demo, edge.id, range]);
  const intervals = useMemo(
    () => chartIntervals(chart, range, { completedOnly: true, now: Math.min(Date.now(), range.to) }),
    [chart, range],
  );
  const perf = useMemo(
    () => buildEdgePerformance(chart, edge.id, intervals, { tail }),
    [chart, edge.id, intervals, tail],
  );
  if (!edge.lastSeen) {
    return (
      <Section title="DNS performance">
        <p>Waiting for the first gateway report.</p>
      </Section>
    );
  }
  const start = intervals[0]?.time ?? range.from;
  const end = intervals.at(-1)?.end ?? range.to;
  const tick = tickTime(range);
  const ticks = (
    <div className="ticks">
      {timestamp(start, tick(start))}
      {timestamp(end, tick(end))}
    </div>
  );
  const metric = tail ? "99th percentile" : "Median";
  const stepText = chart.step_s >= 60 ? `${chart.step_s / 60}-minute` : `${chart.step_s}-second`;
  const memoryThresholds =
    perf.containerMemLimitBytes !== null
      ? {
          memory: {
            process: {
              value: Math.round((perf.containerMemLimitBytes / MIB) * 100) / 100,
              label: `Container memory limit (${formatBytes(perf.containerMemLimitBytes)})`,
              tone: "blue" as const,
            },
          },
        }
      : undefined;
  const memoryNotes =
    perf.hostMemTotalBytes !== null || perf.containerMemLimitBytes !== null
      ? {
          memory: [
            perf.hostMemTotalBytes !== null && `Router total ${formatBytes(perf.hostMemTotalBytes)}`,
            perf.hostMemAvailableBytes !== null && `Available ${formatBytes(perf.hostMemAvailableBytes)}`,
            perf.containerMemLimitBytes !== null && `Container limit ${formatBytes(perf.containerMemLimitBytes)}`,
          ]
            .filter(Boolean)
            .join(" · "),
        }
      : undefined;
  return (
    <>
      <Section title="DNS performance" action={<small>{rangeLabel(range)}</small>}>
        <p>
          All requests handled by this gateway.
          {!edge.online && " Offline · Showing past readings."}
        </p>
        {!range.hours && <p>Only complete {stepText} intervals are shown.</p>}
        <div className="edge-metric">
          <div className="section-title">
            <strong>Cache hit rate</strong>
            <strong>{perf.overallHitRate !== null ? fmt(perf.overallHitRate) + "%" : "—"}</strong>
          </div>
          {perf.hasCacheReadings ? (
            <>
              <ChartBars
                summary="Gateway cache hit rate"
                unit="Hit rate (%)"
                peak={100}
                empty="No cache hits"
                points={perf.points.map(({ time, end: pointEnd, hits, misses, hitRate, noLookups }) => ({
                  time,
                  end: pointEnd,
                  total: hitRate,
                  missing: hits === null || misses === null,
                  parts: hitRate === null ? [] : [["mint", hitRate, "Hit rate"]],
                  note: cachePointNote(hits, misses, noLookups),
                }))}
              />
              {ticks}
            </>
          ) : (
            <p>No cache readings in this time range.</p>
          )}
        </div>
        <div className="edge-metric">
          <div className="section-title">
            <strong>DNS latency</strong>
            <fieldset className="segments" aria-label="DNS latency">
              <button aria-pressed={!tail} onClick={() => setTail(false)}>
                Median
              </button>
              <button aria-pressed={tail} onClick={() => setTail(true)}>
                99th percentile
              </button>
            </fieldset>
          </div>
          {perf.lastLatency !== null ? (
            <>
              <div className="under">
                Last reading · {fmt(perf.lastLatency.ms)} ms · {timestamp(perf.lastLatency.time, tick(perf.lastLatency.time))}
              </div>
              <ChartBars
                summary={"Gateway DNS latency · " + metric}
                unit={metric + " (ms)"}
                empty="0 ms"
                points={perf.points.map(({ time, end: pointEnd, latencyMs }) => ({
                  time,
                  end: pointEnd,
                  total: latencyMs,
                  parts: latencyMs === null ? [] : [["blue-fill", latencyMs, metric]],
                }))}
              />
              {ticks}
            </>
          ) : (
            <p>No latency readings in this time range.</p>
          )}
        </div>
      </Section>
      <Section
        title={
          <SettingLabel
            label="Resource usage"
            help="Select one label to isolate it on both charts. Select it again to show all, or select another to compare. CPU is a share of all cores. Memory shares are estimates because processes can share memory. Grey bars show totals without a breakdown."
          />
        }
        action={<small>{rangeLabel(range)}</small>}
      >
        <ResourceCharts points={perf.points} host="Router" ticks={ticks} thresholds={memoryThresholds} notes={memoryNotes} />
      </Section>
    </>
  );
}

function ResourceCharts({
  points,
  host,
  ticks,
  thresholds,
  notes,
}: Readonly<{
  points: ResourceSample[];
  host: "Host" | "Router";
  ticks: ReactNode;
  thresholds?: MetricThresholdSet;
  notes?: Partial<Record<ResourceMetric, string>>;
}>) {
  const [selected, setSelected] = useState<string[]>([]);
  const metrics: ResourceMetric[] = host === "Host" ? ["cpu", "memory", "disk"] : ["cpu", "memory"];
  const processLabel = host === "Host" ? "Picket Core" : "Picket Edge";
  const isolatingProcess = selected.length === 1 && selected[0] === processLabel;
  return (
    <>
      <ChartFilters
        label="Filter resource usage"
        className="decision-figures resource-key"
        items={host === "Host" ? CORE_RESOURCE_KEYS : EDGE_RESOURCE_KEYS}
        selected={selected}
        onChange={setSelected}
      >
        {(name) => (
          <>
            <i className="chart-key" />
            {name}
          </>
        )}
      </ChartFilters>
      {metrics.map((key) => {
        const { label, unit } = RESOURCE_META[key];
        const samples = points.map(({ time, end, [key]: reading }) => {
          if (!reading) return { time, end, total: null, parts: [] };
          if (!selected.length) return { time, end, ...reading };
          const parts = reading.parts.filter(([, , partLabel]) => selected.includes(partLabel));
          const total = parts.length ? Math.round(parts.reduce((sum, [, n]) => sum + n, 0) * 100) / 100 : null;
          return { time, end, total, parts };
        });
        const latest = samples.findLast((sample) => sample.total !== null);
        const metricThreshold = activeThreshold(thresholds, key, selected.length, isolatingProcess);
        const detail = notes?.[key];
        return (
          <div className="edge-metric" key={key}>
            <div className="section-title">
              <strong>{label}</strong>
              {latest?.total != null && <strong>{timestamp(latest.time, fmt(latest.total) + unit)}</strong>}
            </div>
            {detail && <small className="muted">{detail}</small>}
            {latest ? (
              <>
                <ChartBars
                  summary={(selected.join(" + ") || host) + " " + label}
                  className="resource-bars"
                  peak={0.01}
                  threshold={metricThreshold}
                  unit={label + " (" + unit.trim() + ")"}
                  empty={"0" + unit}
                  points={samples}
                />
                {ticks}
              </>
            ) : (
              <p>No {label.toLowerCase()} readings in this time range.</p>
            )}
          </div>
        );
      })}
    </>
  );
}
