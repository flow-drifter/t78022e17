import { useState, type ReactNode } from "react";
import { formatBytes } from "../src/lib/format";
import {
  CORE_RESOURCE_KEYS,
  EDGE_RESOURCE_KEYS,
  type CoreResourceSummary,
  type EdgePerformanceSummary,
  type PluginPerformanceSummary,
  type ResourcePart,
  type ResourceSample,
} from "../src/features/status/metrics";
import type { DiskAlertSummary } from "../src/features/status/catalogue";
import { ChartBars, type ChartPoint, type ChartThreshold } from "./charts";
import { ChartFilters } from "./chart-filters";
import { Section, SettingLabel } from "./primitives";
import { fmt } from "./routes";
import { timestamp } from "./time";
import { rangeLabel, tickTime, type RangeAnswered, type TimeSpan } from "./time-span";

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;

export type ResourceMetric = "cpu" | "memory" | "disk";
export type MetricThresholdSet = Partial<Record<ResourceMetric, { total?: ChartThreshold; process?: ChartThreshold }>>;

const RESOURCE_META = {
  cpu: { label: "CPU", inText: "CPU", unit: "%" },
  memory: { label: "Memory", inText: "memory", unit: " MiB" },
  disk: { label: "Disk used", inText: "disk used", unit: " GiB" },
} as const;

/** Readings on one line, which breaks between them and not inside one. */
function readings(parts: readonly (string | false | undefined)[]) {
  return parts.filter((part) => typeof part === "string").map((part) => part.replaceAll(" ", "\u00a0")).join(" · ");
}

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
  return `${fmt(Math.round(hits))} hits · ${fmt(Math.round(misses))} misses`;
}

function formatStepDuration(stepS: number): string {
  if (stepS >= 3600 && stepS % 3600 === 0) return `${stepS / 3600}-hour`;
  if (stepS >= 60 && stepS % 60 === 0) return `${stepS / 60}-minute`;
  return `${stepS}-second`;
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

export function ResourceCharts({
  points,
  host,
  ticks,
  thresholds,
  notes,
  firstReading,
}: Readonly<{
  points: ResourceSample[];
  host: "Host" | "Router";
  ticks: ReactNode;
  thresholds?: MetricThresholdSet;
  notes?: Partial<Record<ResourceMetric, string>>;
  firstReading?: number;
}>) {
  const [selected, setSelected] = useState<string[]>([]);
  // Nothing says how much of the disk is the plugins'.
  const metrics: ResourceMetric[] = host === "Host" && !selected.includes("Plugins") ? ["cpu", "memory", "disk"] : ["cpu", "memory"];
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
        const samples = points.map((point) => {
          const { time, end, [key]: reading, hostMemAvailableBytes, hostMemTotalBytes } = point;
          if (!reading) return { time, end, total: null, parts: [] };
          const capacity = key === "memory" && reading.total !== null && hostMemAvailableBytes !== null && hostMemTotalBytes !== null
            ? `${host} available ${fmt(Math.round(hostMemAvailableBytes / MIB))} of ${fmt(Math.round(hostMemTotalBytes / MIB))} MiB`
            : undefined;
          if (!selected.length) {
            const note = [reading.note, capacity].filter(Boolean).join(" · ");
            return { time, end, total: reading.total, parts: reading.parts, note };
          }
          const chosen = (from: readonly ResourcePart[]) => from.filter(([, , partLabel]) => selected.includes(partLabel));
          // Several together stay within the host's reading, where there is one.
          const stack = selected.length > 1 ? chosen(reading.parts) : [];
          const parts = stack.length === selected.length ? stack : chosen(reading.measured ?? reading.parts);
          if (parts.length !== selected.length) return { time, end, total: null, parts: [] };
          const total = Math.round(parts.reduce((sum, [, n]) => sum + n, 0) * 100) / 100;
          return { time, end, total, parts, note: capacity };
        });
        const metricThreshold = activeThreshold(thresholds, key, selected.length, isolatingProcess);
        const detail = notes?.[key];
        return (
          <MetricChart
            key={key}
            metric={key}
            samples={samples}
            threshold={metricThreshold}
            detail={detail}
            of={selected.join(" + ") || host}
            ticks={ticks}
            firstReading={firstReading}
          />
        );
      })}
    </>
  );
}

/** One metric's bars, with its latest reading. */
function MetricChart({
  metric,
  samples,
  threshold,
  detail,
  of,
  ticks,
  firstReading,
}: Readonly<{
  metric: ResourceMetric;
  samples: ChartPoint[];
  threshold?: ChartThreshold;
  detail?: string;
  of: string;
  ticks: ReactNode;
  firstReading?: number;
}>) {
  const { label, inText, unit } = RESOURCE_META[metric];
  const latest = samples.findLast((sample) => sample.total !== null);
  // As its limit beside it is given.
  const reading = (total: number) => (metric === "memory" && total >= 1024 ? formatBytes(total * MIB) : fmt(total) + unit);
  return (
    <div className="edge-metric">
      <div className="section-title">
        <strong>{label}</strong>
        {latest?.total != null && <strong>{timestamp(latest.time, reading(latest.total))}</strong>}
      </div>
      {detail && <small className="muted">{detail}</small>}
      {latest ? (
        <>
          <ChartBars
            summary={of + " " + label}
            className="resource-bars"
            peak={0.01}
            threshold={threshold}
            unit={label + " (" + unit.trim() + ")"}
            empty={"0" + unit}
            points={samples}
            firstReading={firstReading}
          />
          {ticks}
        </>
      ) : (
        <p>No {inText} readings in this time range.</p>
      )}
    </div>
  );
}

export function CorePerformance({
  summary,
  diskAlert,
  range,
  firstReading,
}: Readonly<{
  summary: CoreResourceSummary;
  diskAlert?: DiskAlertSummary;
  range: TimeSpan;
  firstReading?: number;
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
          memory: readings([
            summary.hostMemTotalBytes !== null && `Host total ${formatBytes(summary.hostMemTotalBytes)}`,
            summary.hostMemAvailableBytes !== null && `Available ${formatBytes(summary.hostMemAvailableBytes)}`,
            summary.containerMemLimitBytes !== null && `Container limit ${formatBytes(summary.containerMemLimitBytes)}`,
          ]),
        }
      : {}),
    ...(summary.diskSizeBytes !== null || diskAlert
      ? {
          disk: readings([
            summary.diskSizeBytes !== null && `Capacity ${formatBytes(summary.diskSizeBytes)}`,
            summary.diskFreeBytes !== null && `Free ${formatBytes(summary.diskFreeBytes)}`,
            diskThresholdNote(diskAlert),
          ]),
        }
      : {}),
  };
  return (
    <ResourceCharts
      points={summary.points}
      host="Host"
      thresholds={thresholds}
      notes={notes}
      firstReading={firstReading}
      ticks={
        <div className="ticks">
          {[summary.points[0]?.time, summary.points.at(-1)?.end].map(
            (t) => t != null && <span key={t}>{timestamp(t, tick(t), { inline: true })}</span>,
          )}
        </div>
      }
    />
  );
}

/** What a plugin's processes used. */
export function PluginPerformanceView({
  perf,
  range,
  firstReading,
}: Readonly<{ perf: PluginPerformanceSummary; range: TimeSpan; firstReading?: number }>) {
  const tick = tickTime(range);
  const limit = perf.memoryLimitBytes;
  const ticks = (
    <div className="ticks">
      {[perf.cpu[0]?.time, perf.cpu.at(-1)?.end].map(
        (t) => t != null && <span key={t}>{timestamp(t, tick(t), { inline: true })}</span>,
      )}
    </div>
  );
  return (
    <Section title={<PluginResourceTitle />} action={<small>{rangeLabel(range)}</small>}>
      <MetricChart metric="cpu" samples={perf.cpu} of="Plugin" ticks={ticks} firstReading={firstReading} />
      <MetricChart
        metric="memory"
        samples={perf.memory}
        of="Plugin"
        detail={limit === null ? undefined : `Limit ${formatBytes(limit)} for each process`}
        threshold={limit === null ? undefined : { value: Math.round(limit / MIB), label: `Memory limit (${formatBytes(limit)})`, tone: "blue" }}
        ticks={ticks}
        firstReading={firstReading}
      />
    </Section>
  );
}

export function PluginResourceTitle() {
  return (
    <SettingLabel
      label="Resource usage"
      help="CPU is a share of all cores of the machine that Picket Core runs on. Memory is the most that the plugin was seen with in each step. Both are 0 while it doesn't run: a plugin for feeds runs during a check only."
    />
  );
}

export function EdgeResourceTitle() {
  return (
    <SettingLabel
      label="Resource usage"
      help="Select one label to isolate it on both charts. Select it again to show all, or select another to compare. CPU is a share of all cores. Memory shares are estimates because processes can share memory. Grey bars show totals or remainders without a full breakdown."
    />
  );
}

export function LatencyChoice({
  tail,
  onTailChange,
}: Readonly<{ tail: boolean; onTailChange: (tail: boolean) => void }>) {
  return (
    <fieldset className="segments" aria-label="DNS latency">
      <button type="button" aria-pressed={!tail} onClick={() => onTailChange(false)}>
        Median
      </button>
      <button type="button" aria-pressed={tail} onClick={() => onTailChange(true)}>
        99th percentile
      </button>
    </fieldset>
  );
}

export function EdgePerformanceView({
  perf,
  stepS,
  range,
  used,
  online,
  hasReported,
  firstReading,
  tail,
  onTailChange,
}: Readonly<{
  perf: EdgePerformanceSummary;
  stepS: number;
  range: TimeSpan;
  used?: RangeAnswered;
  online: boolean;
  hasReported: boolean;
  firstReading?: number;
  tail: boolean;
  onTailChange: (tail: boolean) => void;
}>) {
  if (!hasReported) {
    return (
      <Section title="DNS performance">
        <p>Waiting for the first gateway report.</p>
      </Section>
    );
  }
  const start = perf.points[0]?.time ?? range.from;
  const end = perf.points.at(-1)?.end ?? range.to;
  const tick = tickTime(range);
  const ticks = (
    <div className="ticks">
      {timestamp(start, tick(start), { inline: true })}
      {timestamp(end, tick(end), { inline: true })}
    </div>
  );
  const metric = tail ? "99th percentile" : "Median";
  const stepText = formatStepDuration(stepS);
  const memoryThresholds: MetricThresholdSet | undefined =
    perf.containerMemLimitBytes !== null
      ? {
          memory: {
            process: {
              value: Math.round((perf.containerMemLimitBytes / MIB) * 100) / 100,
              label: `Container memory limit (${formatBytes(perf.containerMemLimitBytes)})`,
              tone: "blue",
            },
          },
        }
      : undefined;
  const memoryNotes: Partial<Record<ResourceMetric, string>> | undefined =
    perf.hostMemTotalBytes !== null || perf.containerMemLimitBytes !== null
      ? {
          memory: readings([
            perf.hostMemTotalBytes !== null && `Router total ${formatBytes(perf.hostMemTotalBytes)}`,
            perf.hostMemAvailableBytes !== null && `Available ${formatBytes(perf.hostMemAvailableBytes)}`,
            perf.containerMemLimitBytes !== null && `Container limit ${formatBytes(perf.containerMemLimitBytes)}`,
          ]),
        }
      : undefined;

  return (
    <>
      <Section title="DNS performance" action={<small>{rangeLabel(range, used)}</small>}>
        <p>
          All requests handled by this gateway.
          {!online && " Offline · Showing past readings."}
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
                firstReading={firstReading}
                empty={perf.totalLookups === 0 ? "No cache lookups" : "No cache hits"}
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
            <LatencyChoice tail={tail} onTailChange={onTailChange} />
          </div>
          {perf.lastLatency !== null ? (
            <>
              <div className="under">
                Last reading · {fmt(perf.lastLatency.ms)} ms · {timestamp(perf.lastLatency.time, tick(perf.lastLatency.time))}
              </div>
              <ChartBars
                summary={"Gateway DNS latency · " + metric}
                unit={metric + " (ms)"}
                firstReading={firstReading}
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
        title={<EdgeResourceTitle />}
        action={<small>{rangeLabel(range, used)}</small>}
      >
        <ResourceCharts
          points={perf.points}
          host="Router"
          ticks={ticks}
          thresholds={memoryThresholds}
          notes={memoryNotes}
          firstReading={firstReading}
        />
      </Section>
    </>
  );
}
