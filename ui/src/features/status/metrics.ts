import type { Chart, ChartLine } from "@/api/types";
import { boundaryLimitBytes } from "./catalogue";

export interface TimeSpanLike {
  from: number;
  to: number;
  hours?: number;
}

export interface StepInterval {
  time: number;
  end: number;
}

export type ResourcePart = [colour: string, value: number, label: string];

export interface ResourceReading {
  total: number | null;
  parts: ResourcePart[];
  measured?: ResourcePart[];
  note?: string;
}

export interface ResourceSample {
  time: number;
  end: number;
  cpu: ResourceReading;
  memory: ResourceReading;
  hostMemTotalBytes: number | null;
  hostMemAvailableBytes: number | null;
  disk?: ResourceReading;
}

export interface CoreResourceSummary {
  points: ResourceSample[];
  cpuCount: number | null;
  hostMemTotalBytes: number | null;
  hostMemAvailableBytes: number | null;
  coreRssBytes: number | null;
  containerMemLimitBytes: number | null;
  diskSizeBytes: number | null;
  diskFreeBytes: number | null;
  diskUsedBytes: number | null;
}

export interface EdgeDnsPoint extends ResourceSample {
  hits: number | null;
  misses: number | null;
  hitRate: number | null;
  noLookups: boolean;
  latencyMs: number | null;
}

export interface EdgePerformanceSummary {
  points: EdgeDnsPoint[];
  totalLookups: number;
  totalHits: number;
  overallHitRate: number | null;
  hasCacheReadings: boolean;
  lastLatency: { time: number; ms: number } | null;
  hostMemTotalBytes: number | null;
  hostMemAvailableBytes: number | null;
  containerMemLimitBytes: number | null;
  edgeRssBytes: number | null;
  helperRssBytes: number | null;
}

export interface OverviewDnsBucket {
  time: number;
  end: number;
  total: number | null;
  allowed: number;
  blocked: number;
  refused: number;
  failed: number;
  rewritten: number;
}

export interface OverviewDnsSummary {
  points: OverviewDnsBucket[];
  totals: {
    total: number;
    allowed: number;
    blocked: number;
    refused: number;
    failed: number;
    rewritten: number;
  };
  hasSamples: boolean;
  hasGaps: boolean;
  stale: boolean;
}

export interface RecordChangeBucket {
  time: number;
  end: number;
  added: number | null;
  removed: number | null;
  changes: number | null;
}

export interface RecordChangesSummary {
  points: RecordChangeBucket[];
  totals: {
    added: number;
    removed: number;
  };
  hasSamples: boolean;
  hasGaps: boolean;
  stale: boolean;
}

export interface ExpectedDeliveryEdge {
  id: string;
  createdAt?: string | null;
  lastSeen?: string | null;
}

export interface LogDeliveryLine {
  line: ChartLine;
  values: (number | null)[];
  total: number | null;
}

export interface LogDeliveryPoint {
  time: number;
  end: number;
  total: number | null;
}

export interface LogDeliverySummary {
  points: LogDeliveryPoint[];
  lines: LogDeliveryLine[];
  last: LogDeliveryPoint | undefined;
  gap: "Data unavailable" | "Stale data" | "Incomplete data" | undefined;
  lost: number | null;
  missingEdgeIds: string[];
}

const CORE_RESOURCE_SERIES = [
  "core_rss",
  "core_cpu_ms",
  "plugin_mem",
  "plugin_cpu_ms",
  "core_host_cpu_busy_ratio",
  "core_host_cpu_count",
  "core_host_mem_size",
  "core_host_mem_available",
  "core_cgroup_mem_limit",
  "core_disk_free",
  "core_disk_size",
  "core_disk_used",
  "db_bytes",
  "log_dropped",
  "logs.dropped",
  "queue_depth",
] as const;

/** Core resource series plus per-edge `queries` heartbeat presence for `edge=each` System Status reads. */
export const CORE_STATUS_SERIES = [...CORE_RESOURCE_SERIES, "queries"] as const;

export const EDGE_PERFORMANCE_SERIES = [
  "cache_hits",
  "cache_misses",
  "latency_us.p50",
  "latency_us.p99",
  "host_cpu_busy_ratio",
  "host_cpu_count",
  "host_mem_size",
  "mem_available",
  "cgroup_mem_limit",
  "cpu_ms.edge",
  "cpu_ms.helper",
  "rss",
  "cgroup_mem.helper_rss",
] as const;

export const OVERVIEW_DNS_SERIES = [
  "queries",
  "by_decision.allow",
  "by_decision.block",
  "by_decision.rewrite",
  "by_decision.refused",
  "by_decision.servfail",
] as const;

export const OVERVIEW_FEED_CHANGE_SERIES = [
  "feed_records_added",
  "feed_records_deleted",
  "core_disk_used",
  "core_rss",
] as const;

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;

const OTHER_KEY = { id: "Other", colour: "blue", bar: "blue-fill" } as const;
export const CORE_RESOURCE_KEYS = [
  { id: "Picket Core", colour: "green", bar: "mint" },
  { id: "Plugins", colour: "violet", bar: "violet" },
  OTHER_KEY,
] as const;
export const EDGE_RESOURCE_KEYS = [
  { id: "Picket Edge", colour: "green", bar: "mint" },
  { id: "Firewall helper", colour: "violet", bar: "violet" },
  OTHER_KEY,
] as const;

/**
 * Converts a UI `TimeSpan` into Core's explicit RFC 3339 `[from, to)` parameters so every
 * panel on a page shares one resolved range (matching `apps/picket-core/src/web/range.rs`).
 */
export function metricsRangeParams(range: TimeSpanLike): { from: string; to: string } {
  return {
    from: new Date(range.from).toISOString(),
    to: new Date(range.to).toISOString(),
  };
}

function parseOptIso(iso: string | undefined): number | undefined {
  if (!iso) return undefined;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function seriesStepBounds(series: readonly ChartLine[], stepMs: number): [number, number] | null {
  let minTs = Infinity;
  let maxTs = -Infinity;
  for (const line of series) {
    for (const [ts] of line.points) {
      const ms = ts * 1000;
      if (ms < minTs) minTs = ms;
      if (ms > maxTs) maxTs = ms;
    }
  }
  return Number.isFinite(minTs) && Number.isFinite(maxTs) ? [minTs, maxTs + stepMs] : null;
}

function fallbackStepBounds(
  range: Partial<Chart["range"]> | undefined,
  fallbackRange: { from: number; to: number } | undefined,
  stepMs: number,
): [number, number] | null {
  const rawFrom = parseOptIso(range?.from) ?? fallbackRange?.from;
  const rawTo = parseOptIso(range?.to) ?? fallbackRange?.to;
  if (rawFrom === undefined || rawTo === undefined || rawTo <= rawFrom) return null;
  return [Math.floor(rawFrom / stepMs) * stepMs, Math.ceil(rawTo / stepMs) * stepMs];
}

/**
 * Builds aligned `[time, end)` step intervals (ms) from Core's chart response.
 * Uses the timestamps actually returned in `chart.series` when present, else aligns
 * `chart.range` or `fallbackRange` to `chart.step_s` so short custom ranges never collapse
 * to zero intervals.
 */
export function chartIntervals(
  chart: Pick<Chart, "step_s" | "series"> & { range?: Partial<Chart["range"]> },
  fallbackRange?: { from: number; to: number },
  opts: { completedOnly?: boolean; now?: number; includeClippedStart?: boolean } = {},
): StepInterval[] {
  const stepMs = Math.max(1, chart.step_s) * 1000;
  const bounds =
    seriesStepBounds(chart.series, stepMs) ?? fallbackStepBounds(chart.range, fallbackRange, stepMs);
  if (!bounds) return [];

  const [start, end] = bounds;
  const count = Math.max(1, Math.round((end - start) / stepMs));
  const all = Array.from({ length: count }, (_, i) => ({
    time: start + i * stepMs,
    end: start + (i + 1) * stepMs,
  }));

  if (!opts.completedOnly) return all;
  const lowerBound = parseOptIso(chart.range?.from) ?? fallbackRange?.from;
  const responseTo = parseOptIso(chart.range?.to);
  let upperBound: number;
  if (opts.now !== undefined && responseTo !== undefined) {
    upperBound = Math.min(opts.now, responseTo);
  } else {
    upperBound = opts.now ?? responseTo ?? end;
  }
  return all.filter(
    (interval) =>
      interval.end <= upperBound &&
      (lowerBound === undefined || interval.time >= lowerBound || (opts.includeClippedStart && interval.end > lowerBound)),
  );
}

/** Normalises a process CPU counter (`ms` used over `elapsedMs`) across `cpuCount` cores into `%` of total host CPU. */
export function normalizeProcessCpuPercent(
  cpuMs: number | null,
  elapsedMs: number,
  cpuCount: number | null,
): number | null {
  if (
    cpuMs === null ||
    !Number.isFinite(cpuMs) ||
    cpuMs < 0 ||
    !Number.isFinite(elapsedMs) ||
    elapsedMs <= 0 ||
    cpuCount === null ||
    !Number.isFinite(cpuCount) ||
    cpuCount <= 0
  ) {
    return null;
  }
  return (100 * cpuMs) / (elapsedMs * cpuCount);
}

/** Converts a host busy ratio (`0..1`) into `%` of all cores, returning `null` for missing or negative readings. */
export function hostCpuPercent(busyRatio: number | null): number | null {
  if (busyRatio === null || !Number.isFinite(busyRatio) || busyRatio < 0) return null;
  return Math.min(100, busyRatio * 100);
}

/** Computes host used memory (`total - available`) in MiB, returning `null` when either input is missing or invalid. */
export function hostUsedMemoryMib(
  totalBytes: number | null,
  availableBytes: number | null,
): number | null {
  if (
    totalBytes === null ||
    availableBytes === null ||
    !Number.isFinite(totalBytes) ||
    !Number.isFinite(availableBytes) ||
    totalBytes <= 0 ||
    availableBytes < 0 ||
    availableBytes > totalBytes
  ) {
    return null;
  }
  return (totalBytes - availableBytes) / MIB;
}

/** Computes filesystem used bytes (`size - free`) in GiB, returning `null` when either input is missing or invalid. */
export function filesystemUsedGib(
  sizeBytes: number | null,
  freeBytes: number | null,
): number | null {
  if (
    sizeBytes === null ||
    freeBytes === null ||
    !Number.isFinite(sizeBytes) ||
    !Number.isFinite(freeBytes) ||
    sizeBytes <= 0 ||
    freeBytes < 0 ||
    freeBytes > sizeBytes
  ) {
    return null;
  }
  return (sizeBytes - freeBytes) / GIB;
}

function isValidReading(value: number | null): value is number {
  return value !== null && Number.isFinite(value) && value >= 0;
}

function isInvalidReading(value: number | null): boolean {
  return value !== null && (!Number.isFinite(value) || value < 0);
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function unsplitResourceReading(rounded: number, hostLabel: "Host" | "Router"): ResourceReading {
  return {
    total: rounded / 100,
    parts: [["sub", rounded / 100, hostLabel]],
    note: "Breakdown unavailable",
  };
}

function coreResourceUsage(
  total: number,
  rounded: number,
  process: number | null,
  plugins: number | null,
): ResourceReading {
  if (!isValidReading(process) || isInvalidReading(plugins) || process > total) {
    return unsplitResourceReading(rounded, "Host");
  }
  const first = Math.min(Math.round(process * 100), rounded);
  // Without plugins there is no such reading. Their memory is the most of the step and the host's its last, so in the
  // stack it is held to what is left beside Core. A chart of chosen parts shows all of it.
  const used = Math.round((plugins ?? 0) * 100);
  const second = Math.min(used, rounded - first);
  const remainder = Math.max(0, rounded - first - second);
  const partsWith = (share: number): ResourcePart[] => [
    ["mint", first / 100, "Picket Core"],
    ...(plugins === null ? [] : [["violet", share / 100, "Plugins"] satisfies ResourcePart]),
    ["blue-fill", remainder / 100, "Other"],
  ];
  return {
    total: rounded / 100,
    parts: partsWith(second),
    ...(used > second ? { measured: partsWith(used) } : {}),
  };
}

function edgeResourceUsage(
  total: number,
  rounded: number,
  process: number | null,
  helper: number | null,
): ResourceReading {
  if (isInvalidReading(process) || isInvalidReading(helper)) {
    return unsplitResourceReading(rounded, "Router");
  }
  if (isValidReading(process) && isValidReading(helper)) {
    if (process + helper > total) return unsplitResourceReading(rounded, "Router");
    const first = Math.min(Math.round(process * 100), rounded);
    const second = Math.min(Math.round(helper * 100), rounded - first);
    const remainder = Math.max(0, rounded - first - second);
    return {
      total: rounded / 100,
      parts: [
        ["mint", first / 100, "Picket Edge"],
        ["violet", second / 100, "Firewall helper"],
        ["blue-fill", remainder / 100, "Other"],
      ],
    };
  }
  if (isValidReading(process) && helper === null && process <= total) {
    const first = Math.min(Math.round(process * 100), rounded);
    const remainder = Math.max(0, rounded - first);
    return {
      total: rounded / 100,
      parts: [
        ["mint", first / 100, "Picket Edge"],
        ["sub", remainder / 100, "Other + helper"],
      ],
      note: "Firewall helper not reported",
    };
  }
  if (isValidReading(helper) && process === null && helper <= total) {
    const second = Math.min(Math.round(helper * 100), rounded);
    const remainder = Math.max(0, rounded - second);
    return {
      total: rounded / 100,
      parts: [
        ["violet", second / 100, "Firewall helper"],
        ["sub", remainder / 100, "Unattributed"],
      ],
      note: "Picket Edge not reported",
    };
  }
  return unsplitResourceReading(rounded, "Router");
}

/**
 * Splits a host/router total into process shares + non-negative remainder without double counting.
 * - Missing total (`null`) -> gap (`total: null`, empty parts) while preserving any valid process/helper
 *   readings in `measured` for isolated filters; invalid total (`< 0` or non-finite) -> bare gap.
 * - Edge readings with an absent (`null`) helper keep Picket Edge visible alongside a grey
 *   `Other + helper` remainder marked `"Firewall helper not reported"` instead of fabricating zero.
 * - Invalid readings or parts exceeding the total omit the breakdown as an unsplit `Host`/`Router` total.
 */
export function resourceUsage(
  scope: "core" | "edge",
  total: number | null,
  process: number | null,
  helper: number | null = null,
): ResourceReading {
  const isCore = scope === "core";
  if (total === null) {
    const measured: ResourcePart[] = [];
    if (isValidReading(process)) {
      measured.push(["mint", round2(process), isCore ? "Picket Core" : "Picket Edge"]);
    }
    if (isValidReading(helper)) {
      measured.push(["violet", round2(helper), isCore ? "Plugins" : "Firewall helper"]);
    }
    return measured.length > 0 ? { total: null, parts: [], measured } : { total: null, parts: [] };
  }
  if (!Number.isFinite(total) || total < 0) {
    return { total: null, parts: [] };
  }
  const rounded = Math.round(total * 100);
  return isCore
    ? coreResourceUsage(total, rounded, process, helper)
    : edgeResourceUsage(total, rounded, process, helper);
}

/** Returns the newest finite non-null reading of `name` whose step falls inside `intervals`. */
export function latestInIntervals(
  lines: readonly ChartLine[],
  name: string,
  intervals: readonly StepInterval[],
  edge?: string,
): number | null {
  if (intervals.length === 0) return null;
  const indexed = indexSeries(
    lines,
    (line) => line.name === name && (edge === undefined || line.edge === edge),
  ).get(name);
  if (!indexed) return null;
  for (let i = intervals.length - 1; i >= 0; i--) {
    const interval = intervals[i];
    if (!interval) continue;
    const value = indexed.get(interval.time / 1000);
    if (value !== null && value !== undefined && Number.isFinite(value)) return value;
  }
  return null;
}

/** Returns the newest finite non-null reading on a single `ChartLine` inside `intervals`. */
export function latestLineValueInIntervals(
  line: ChartLine,
  intervals: readonly StepInterval[],
): number | null {
  if (intervals.length === 0) return null;
  const byTs = new Map<number, number | null>(line.points);
  for (let i = intervals.length - 1; i >= 0; i--) {
    const interval = intervals[i];
    if (!interval) continue;
    const value = byTs.get(interval.time / 1000);
    if (value !== null && value !== undefined && Number.isFinite(value)) return value;
  }
  return null;
}

function indexSeries(lines: readonly ChartLine[], predicate: (line: ChartLine) => boolean) {
  const map = new Map<string, Map<number, number | null>>();
  for (const line of lines) {
    if (!predicate(line)) continue;
    let bucket = map.get(line.name);
    if (!bucket) {
      bucket = new Map<number, number | null>();
      map.set(line.name, bucket);
    }
    for (const [ts, value] of line.points) {
      if (value === null || !Number.isFinite(value)) {
        if (!bucket.has(ts)) bucket.set(ts, null);
      } else {
        bucket.set(ts, value);
      }
    }
  }
  return map;
}

type ResourceChart = Pick<Chart, "step_s" | "series" | "boundaries">;

/** Computes aligned Core CPU, memory (with container limit metadata), and disk resource series. */
export function buildCoreResources(
  chart: ResourceChart,
  intervals: readonly StepInterval[],
): CoreResourceSummary {
  const lines = indexSeries(chart.series, (s) => s.name.startsWith("core_"));
  const pluginCpu = sumLinesByStep(chart.series, "plugin_cpu_ms");
  const pluginMemory = sumLinesByStep(chart.series, "plugin_mem");
  const points: ResourceSample[] = intervals.map(({ time, end }) => {
    const value = (name: string) => lines.get(name)?.get(time / 1000) ?? null;
    const busy = value("core_host_cpu_busy_ratio");
    const cores = value("core_host_cpu_count");
    const cpuMs = value("core_cpu_ms");
    const memTotal = value("core_host_mem_size");
    const memAvail = value("core_host_mem_available");
    const rss = value("core_rss");
    const diskSize = value("core_disk_size");
    const diskFree = value("core_disk_free");
    const diskUsed = value("core_disk_used");

    return {
      time,
      end,
      cpu: resourceUsage(
        "core",
        hostCpuPercent(busy),
        normalizeProcessCpuPercent(cpuMs, end - time, cores),
        normalizeProcessCpuPercent(pluginCpu.get(time / 1000) ?? null, end - time, cores),
      ),
      hostMemTotalBytes: memTotal,
      hostMemAvailableBytes: memAvail,
      memory: resourceUsage(
        "core",
        hostUsedMemoryMib(memTotal, memAvail),
        rss === null || rss < 0 ? null : rss / MIB,
        mib(pluginMemory.get(time / 1000)),
      ),
      disk: resourceUsage(
        "core",
        filesystemUsedGib(diskSize, diskFree),
        diskUsed === null || diskUsed < 0 ? null : diskUsed / GIB,
      ),
    };
  });

  const containerMemLimitBytes =
    latestInIntervals(chart.series, "core_cgroup_mem_limit", intervals) ??
    boundaryLimitBytes(chart, "core_rss", null);
  const hostMemTotalBytes =
    latestInIntervals(chart.series, "core_host_mem_size", intervals) ??
    boundaryLimitBytes(chart, "core_host_mem_available", null);
  const diskSizeBytes =
    latestInIntervals(chart.series, "core_disk_size", intervals) ??
    boundaryLimitBytes(chart, "core_disk_used", null);

  return {
    points,
    cpuCount: latestInIntervals(chart.series, "core_host_cpu_count", intervals),
    hostMemTotalBytes,
    hostMemAvailableBytes: latestInIntervals(chart.series, "core_host_mem_available", intervals),
    coreRssBytes: latestInIntervals(chart.series, "core_rss", intervals),
    containerMemLimitBytes,
    diskSizeBytes,
    diskFreeBytes: latestInIntervals(chart.series, "core_disk_free", intervals),
    diskUsedBytes: latestInIntervals(chart.series, "core_disk_used", intervals),
  };
}

const mib = (bytes: number | null | undefined) => (bytes === null || bytes === undefined ? null : bytes / MIB);

/** What the Performance tab of a plugin reads. The number of cores is that of Core's host. */
export const PLUGIN_PERFORMANCE_SERIES = ["plugin_cpu_ms", "plugin_mem", "core_host_cpu_count"] as const;

export interface PluginPerformanceSummary {
  cpu: ChartSample[];
  memory: ChartSample[];
  memoryLimitBytes: number | null;
}

type ChartSample = { time: number; end: number; total: number | null; parts: ResourcePart[] };

/** What the processes of one plugin used: its share of the CPU, and the most memory in each step. */
export function buildPluginPerformance(
  chart: ResourceChart,
  module: string,
  intervals: readonly StepInterval[],
): PluginPerformanceSummary {
  const lines = indexSeries(chart.series, (s) => s.name === "core_host_cpu_count" || s.labels.module === module);
  const samples = (reading: (value: (name: string) => number | null, ms: number) => number | null) =>
    intervals.map(({ time, end }): ChartSample => {
      const total = reading((name) => lines.get(name)?.get(time / 1000) ?? null, end - time);
      if (!isValidReading(total)) return { time, end, total: null, parts: [] };
      // Most use hundredths of a percent.
      const shown = Number(total.toPrecision(3));
      return { time, end, total: shown, parts: [["mint", shown, "Plugin"]] };
    });
  return {
    cpu: samples((value, ms) => normalizeProcessCpuPercent(value("plugin_cpu_ms"), ms, value("core_host_cpu_count"))),
    memory: samples((value) => mib(value("plugin_mem"))),
    memoryLimitBytes: boundaryLimitBytes(chart, "plugin_mem", null),
  };
}

function emptyEdgeDnsPoint(time: number, end: number): EdgeDnsPoint {
  return {
    time,
    end,
    hits: null,
    misses: null,
    hitRate: null,
    noLookups: false,
    latencyMs: null,
    cpu: { total: null, parts: [] },
    memory: { total: null, parts: [] },
    hostMemTotalBytes: null,
    hostMemAvailableBytes: null,
  };
}

function edgeProcessCpuPercent(rawMs: number | null, spanMs: number, cores: number | null): number | null {
  if (rawMs !== null && rawMs < 0) return rawMs;
  return normalizeProcessCpuPercent(rawMs, spanMs, cores);
}

/** Computes aligned gateway DNS cache hit rate, latency, CPU, and memory (with container limit). */
export function buildEdgePerformance(
  chart: ResourceChart & { range?: Partial<Chart["range"]> },
  edgeId: string,
  intervals: readonly StepInterval[],
  opts: { tail?: boolean; lastSeenMs?: number | null } = {},
): EdgePerformanceSummary {
  const edgeLines = chart.series.filter((s) => s.edge === edgeId);
  const lines = indexSeries(edgeLines, () => true);
  const latencySeries = opts.tail ? "latency_us.p99" : "latency_us.p50";
  const lastSeenCutoff =
    opts.lastSeenMs !== null && opts.lastSeenMs !== undefined && Number.isFinite(opts.lastSeenMs)
      ? opts.lastSeenMs
      : null;

  const points: EdgeDnsPoint[] = intervals.map(({ time, end }) => {
    // Only admit intervals completed by the gateway's last report; partial trailing buckets stay gaps.
    if (lastSeenCutoff !== null && end > lastSeenCutoff) {
      return emptyEdgeDnsPoint(time, end);
    }

    const value = (name: string) => lines.get(name)?.get(time / 1000) ?? null;

    const rawHits = value("cache_hits");
    const rawMisses = value("cache_misses");
    const hasCache = rawHits !== null && rawMisses !== null && rawHits >= 0 && rawMisses >= 0;
    const hits = hasCache ? rawHits : null;
    const misses = hasCache ? rawMisses : null;
    const lookupSum = hasCache ? rawHits + rawMisses : 0;
    const hitRate = hasCache && lookupSum > 0 ? Math.round((1000 * rawHits) / lookupSum) / 10 : null;
    const noLookups = hasCache && lookupSum === 0;

    const latencyUs = value(latencySeries);
    const latencyMs = latencyUs !== null && latencyUs >= 0 ? latencyUs / 1000 : null;

    const busy = value("host_cpu_busy_ratio");
    const cores = value("host_cpu_count");
    const edgeCpuMs = value("cpu_ms.edge");
    const helperCpuMs = value("cpu_ms.helper");
    const memTotal = value("host_mem_size");
    const memAvail = value("mem_available");
    const edgeRss = value("rss");
    const helperRss = value("cgroup_mem.helper_rss");

    const edgeCpu = edgeProcessCpuPercent(edgeCpuMs, end - time, cores);
    const helperCpu = edgeProcessCpuPercent(helperCpuMs, end - time, cores);

    return {
      time,
      end,
      hits,
      misses,
      hitRate,
      noLookups,
      latencyMs,
      cpu: resourceUsage("edge", hostCpuPercent(busy), edgeCpu, helperCpu),
      hostMemTotalBytes: memTotal,
      hostMemAvailableBytes: memAvail,
      memory: resourceUsage(
        "edge",
        hostUsedMemoryMib(memTotal, memAvail),
        edgeRss === null ? null : edgeRss / MIB,
        helperRss === null ? null : helperRss / MIB,
      ),
    };
  });

  let totalLookups = 0;
  let totalHits = 0;
  let hasCacheReadings = false;
  let lastLatency: { time: number; ms: number } | null = null;
  for (const p of points) {
    if (p.hits !== null && p.misses !== null) {
      hasCacheReadings = true;
      totalLookups += p.hits + p.misses;
      totalHits += p.hits;
    }
    if (p.latencyMs !== null) lastLatency = { time: p.time, ms: p.latencyMs };
  }

  const admittedIntervals =
    lastSeenCutoff !== null ? intervals.filter((iv) => iv.end <= lastSeenCutoff) : intervals;

  const containerMemLimitBytes =
    latestInIntervals(edgeLines, "cgroup_mem_limit", admittedIntervals, edgeId) ??
    boundaryLimitBytes(chart, "rss", edgeId);
  const hostMemTotalBytes =
    latestInIntervals(edgeLines, "host_mem_size", admittedIntervals, edgeId) ??
    boundaryLimitBytes(chart, "mem_available", edgeId);

  return {
    points,
    totalLookups,
    totalHits,
    overallHitRate: totalLookups > 0 ? Math.round((1000 * totalHits) / totalLookups) / 10 : null,
    hasCacheReadings,
    lastLatency,
    hostMemTotalBytes,
    hostMemAvailableBytes: latestInIntervals(edgeLines, "mem_available", admittedIntervals, edgeId),
    containerMemLimitBytes,
    edgeRssBytes: latestInIntervals(edgeLines, "rss", admittedIntervals, edgeId),
    helperRssBytes: latestInIntervals(edgeLines, "cgroup_mem.helper_rss", admittedIntervals, edgeId),
  };
}

function sumLinesByStep(lines: readonly ChartLine[], name: string): Map<number, number | null> {
  const matching = lines.filter((l) => l.name === name);
  const out = new Map<number, number | null>();
  if (matching.length === 0) return out;
  const times = new Set<number>();
  for (const line of matching) for (const [ts] of line.points) times.add(ts);
  const maps = matching.map((line) => new Map(line.points));
  for (const ts of times) {
    let total = 0;
    let present = false;
    for (const m of maps) {
      const value = m.get(ts);
      if (value !== null && value !== undefined && Number.isFinite(value)) {
        total += value;
        present = true;
      }
    }
    out.set(ts, present ? total : null);
  }
  return out;
}

/**
 * Where retention cuts into the range. It can cut through a completed grid step: look up that reading
 * by the original step timestamp, but only draw the portion Core still retains.
 */
function clippedStart(range: Partial<Chart["range"]> | undefined): number | undefined {
  return range?.clipped ? parseOptIso(range.from) : undefined;
}

/**
 * Maps Core's DNS metric series (`queries`, `by_decision.*`) into aligned Overview buckets,
 * treating steps with no edge heartbeat coverage as explicit `null` gaps while filling
 * absent decision lines (e.g. zero rewrites ever recorded) with `0` on covered steps.
 */
export function buildOverviewDnsMetrics(
  chart: Pick<Chart, "step_s" | "series"> & { range?: Partial<Chart["range"]> },
  fallbackRange?: { from: number; to: number },
  opts: { completedOnly?: boolean; now?: number } = {},
): OverviewDnsSummary {
  const clippedFrom = clippedStart(chart.range);
  const intervals = chartIntervals(chart, fallbackRange, {
    includeClippedStart: clippedFrom !== undefined,
    completedOnly: opts.completedOnly ?? true,
    now: opts.now,
  });
  const queriesMap = sumLinesByStep(chart.series, "queries");
  const allowMap = sumLinesByStep(chart.series, "by_decision.allow");
  const blockMap = sumLinesByStep(chart.series, "by_decision.block");
  const refusedMap = sumLinesByStep(chart.series, "by_decision.refused");
  const failedMap = sumLinesByStep(chart.series, "by_decision.servfail");
  const rewrittenMap = sumLinesByStep(chart.series, "by_decision.rewrite");

  const rawTotals = { total: 0, allowed: 0, blocked: 0, refused: 0, failed: 0, rewritten: 0 };

  const points: OverviewDnsBucket[] = intervals.map(({ time: step, end }) => {
    const ts = step / 1000;
    const time = Math.max(step, clippedFrom ?? step);
    const rawQ = queriesMap.get(ts) ?? null;
    const rawAllow = allowMap.get(ts) ?? null;
    const rawBlock = blockMap.get(ts) ?? null;
    const rawRefused = refusedMap.get(ts) ?? null;
    const rawFailed = failedMap.get(ts) ?? null;
    const rawRewritten = rewrittenMap.get(ts) ?? null;

    const covered =
      rawQ !== null ||
      rawAllow !== null ||
      rawBlock !== null ||
      rawRefused !== null ||
      rawFailed !== null ||
      rawRewritten !== null;

    if (!covered) {
      return { time, end, total: null, allowed: 0, blocked: 0, refused: 0, failed: 0, rewritten: 0 };
    }

    const rAllow = rawAllow ?? 0;
    const rBlock = rawBlock ?? 0;
    const rRefused = rawRefused ?? 0;
    const rFailed = rawFailed ?? 0;
    const rRewritten = rawRewritten ?? 0;
    const rTotal = rawQ ?? rAllow + rBlock + rRefused + rFailed + rRewritten;

    rawTotals.allowed += rAllow;
    rawTotals.blocked += rBlock;
    rawTotals.refused += rRefused;
    rawTotals.failed += rFailed;
    rawTotals.rewritten += rRewritten;
    rawTotals.total += rTotal;

    return {
      time,
      end,
      total: Math.round(rTotal),
      allowed: Math.round(rAllow),
      blocked: Math.round(rBlock),
      refused: Math.round(rRefused),
      failed: Math.round(rFailed),
      rewritten: Math.round(rRewritten),
    };
  });

  const totals = {
    total: Math.round(rawTotals.total),
    allowed: Math.round(rawTotals.allowed),
    blocked: Math.round(rawTotals.blocked),
    refused: Math.round(rawTotals.refused),
    failed: Math.round(rawTotals.failed),
    rewritten: Math.round(rawTotals.rewritten),
  };

  const hasSamples = points.some((p) => p.total !== null);
  const hasGaps = points.some((p) => p.total === null);
  const last = points.at(-1);
  return {
    points,
    totals,
    hasSamples,
    hasGaps,
    stale: hasSamples && last?.total === null,
  };
}

function isStepIntervals(
  value: readonly StepInterval[] | { from: number; to: number } | undefined,
): value is readonly StepInterval[] {
  return Array.isArray(value);
}

/**
 * Maps Core's `feed_records_added` and `feed_records_deleted` metrics across all feeds
 * into aligned Overview buckets, using Core presence (`core_disk_used` or `core_rss`) to
 * distinguish quiet intervals with zero changes from missing telemetry gaps.
 */
export function buildOverviewRecordChangesSummary(
  chart: Pick<Chart, "step_s" | "series"> & { range?: Partial<Chart["range"]> },
  intervals: readonly StepInterval[],
): RecordChangesSummary;
export function buildOverviewRecordChangesSummary(
  chart: Pick<Chart, "step_s" | "series"> & { range?: Partial<Chart["range"]> },
  fallbackRange?: { from: number; to: number },
  opts?: { completedOnly?: boolean; now?: number },
): RecordChangesSummary;
export function buildOverviewRecordChangesSummary(
  chart: Pick<Chart, "step_s" | "series"> & { range?: Partial<Chart["range"]> },
  intervalsOrRange?: readonly StepInterval[] | { from: number; to: number },
  opts: { completedOnly?: boolean; now?: number } = {},
): RecordChangesSummary {
  const clippedFrom = clippedStart(chart.range);
  const intervals = isStepIntervals(intervalsOrRange)
    ? intervalsOrRange
    : chartIntervals(chart, intervalsOrRange, {
        includeClippedStart: clippedFrom !== undefined,
        completedOnly: opts.completedOnly ?? true,
        now: opts.now,
      });
  const addedMap = sumLinesByStep(chart.series, "feed_records_added");
  const removedMap = sumLinesByStep(chart.series, "feed_records_deleted");
  const coreDiskMap = sumLinesByStep(chart.series, "core_disk_used");
  const coreRssMap = sumLinesByStep(chart.series, "core_rss");

  let rawAddedTotal = 0;
  let rawRemovedTotal = 0;

  const points: RecordChangeBucket[] = intervals.map(({ time: step, end }) => {
    const ts = step / 1000;
    const time = Math.max(step, clippedFrom ?? step);
    const rawAdded = addedMap.get(ts) ?? null;
    const rawRemoved = removedMap.get(ts) ?? null;
    const coreDisk = coreDiskMap.get(ts) ?? null;
    const coreRss = coreRssMap.get(ts) ?? null;

    const covered =
      rawAdded !== null || rawRemoved !== null || coreDisk !== null || coreRss !== null;
    if (!covered) {
      return { time, end, added: null, removed: null, changes: null };
    }

    const rAdded = rawAdded ?? 0;
    const rRemoved = rawRemoved ?? 0;
    rawAddedTotal += rAdded;
    rawRemovedTotal += rRemoved;
    const added = Math.round(rAdded);
    const removed = Math.round(rRemoved);
    return { time, end, added, removed, changes: added + removed };
  });

  const hasSamples = points.some((p) => p.changes !== null);
  const hasGaps = points.some((p) => p.changes === null);
  return {
    points,
    totals: {
      added: Math.round(rawAddedTotal),
      removed: Math.round(rawRemovedTotal),
    },
    hasSamples,
    hasGaps,
    stale: hasSamples && points.at(-1)?.changes === null,
  };
}

function sumStrict(values: readonly (number | null)[]): number | null {
  let total = 0;
  for (const v of values) {
    if (v === null || !Number.isFinite(v)) return null;
    total += v;
  }
  return total;
}

function mapLineToIntervals(line: ChartLine, intervals: readonly StepInterval[]): (number | null)[] {
  const byTs = new Map<number, number | null>(line.points);
  return intervals.map(({ time }) => {
    const v = byTs.get(time / 1000);
    return v !== null && v !== undefined && Number.isFinite(v) ? v : null;
  });
}

function parseFiniteTimestampMs(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : null;
}

interface EdgeDeliveryWindow {
  id: string;
  values: (number | null)[] | null;
  expectStart: number;
  expectEnd: number;
}

function normalizeExpectedEdges(
  expectedEdges: readonly (string | ExpectedDeliveryEdge)[],
): Map<string, ExpectedDeliveryEdge> {
  const out = new Map<string, ExpectedDeliveryEdge>();
  for (const entry of expectedEdges) {
    if (typeof entry === "string") {
      if (entry) out.set(entry, { id: entry });
      continue;
    }
    if (!entry.id) continue;
    // Skip approved edges that have never reported a heartbeat yet.
    if (entry.lastSeen === null) continue;
    out.set(entry.id, entry);
  }
  return out;
}

function resolveDeletedEdgeWindow(
  edgeId: string,
  vals: (number | null)[] | null,
  firstIdx: number,
  lastIdx: number,
  dropLinesForEdge: readonly (number | null)[][],
  intervalCount: number,
): EdgeDeliveryWindow | null {
  if (firstIdx !== -1) {
    return { id: edgeId, values: vals, expectStart: firstIdx, expectEnd: lastIdx };
  }
  let firstDrop = intervalCount;
  let lastDrop = -1;
  for (const dropVals of dropLinesForEdge) {
    const f = dropVals.findIndex((v) => v !== null);
    const l = dropVals.findLastIndex((v) => v !== null);
    if (f !== -1) firstDrop = Math.min(firstDrop, f);
    if (l !== -1) lastDrop = Math.max(lastDrop, l);
  }
  if (lastDrop === -1) return null;
  return { id: edgeId, values: vals, expectStart: firstDrop, expectEnd: lastDrop };
}

function resolveRegisteredEdgeWindow(
  edgeId: string,
  meta: ExpectedDeliveryEdge,
  intervals: readonly StepInterval[],
  vals: (number | null)[] | null,
  firstIdx: number,
): EdgeDeliveryWindow | null {
  const createdMs = parseFiniteTimestampMs(meta.createdAt);
  if (createdMs === null) {
    const start = firstIdx === -1 ? 0 : firstIdx;
    return { id: edgeId, values: vals, expectStart: start, expectEnd: intervals.length - 1 };
  }
  const createdIdx = intervals.findIndex((iv) => iv.end > createdMs);
  if (createdIdx === -1) return null;
  const start = firstIdx !== -1 && createdIdx === 0 ? 0 : Math.max(createdIdx, firstIdx);
  return { id: edgeId, values: vals, expectStart: start, expectEnd: intervals.length - 1 };
}

function resolveEdgeWindow(
  edgeId: string,
  meta: ExpectedDeliveryEdge | undefined,
  intervals: readonly StepInterval[],
  vals: (number | null)[] | null,
  dropLinesForEdge: readonly (number | null)[][],
): EdgeDeliveryWindow | null {
  if (intervals.length === 0) return null;
  const firstIdx = vals ? vals.findIndex((v) => v !== null) : -1;
  if (!meta) {
    const lastIdx = vals ? vals.findLastIndex((v) => v !== null) : -1;
    return resolveDeletedEdgeWindow(edgeId, vals, firstIdx, lastIdx, dropLinesForEdge, intervals.length);
  }
  return resolveRegisteredEdgeWindow(edgeId, meta, intervals, vals, firstIdx);
}

function hasMissingEdgeReading(win: EdgeDeliveryWindow): boolean {
  if (!win.values) return true;
  for (let i = win.expectStart; i <= win.expectEnd; i++) {
    if (win.values[i] === null) return true;
  }
  return false;
}

function isEdgeWindowOkAt(win: EdgeDeliveryWindow, i: number): boolean {
  if (i < win.expectStart || i > win.expectEnd) return true;
  return win.values !== null && win.values[i] !== null;
}

function computeDeliveryPoint(
  { time, end }: StepInterval,
  i: number,
  coreOk: boolean,
  edgeWindows: readonly EdgeDeliveryWindow[],
  rawDropLines: readonly { values: readonly (number | null)[] }[],
): LogDeliveryPoint {
  if (!coreOk || edgeWindows.some((win) => !isEdgeWindowOkAt(win, i))) {
    return { time, end, total: null };
  }
  let stepTotal = 0;
  for (const entry of rawDropLines) {
    const v = entry.values[i];
    if (v !== null && v !== undefined && Number.isFinite(v)) {
      stepTotal += v;
    }
  }
  return { time, end, total: stepTotal };
}

function summarizeDropLine(
  line: ChartLine,
  values: (number | null)[],
  intervalCount: number,
  coreOkAt: readonly boolean[],
  edgeWindowById: ReadonlyMap<string, EdgeDeliveryWindow>,
): LogDeliveryLine {
  const edgeWin = line.name === "logs.dropped" && line.edge ? edgeWindowById.get(line.edge) : undefined;
  let total = 0;
  for (let i = 0; i < intervalCount; i++) {
    const sourceOk = line.name === "log_dropped" ? Boolean(coreOkAt[i]) : !edgeWin || isEdgeWindowOkAt(edgeWin, i);
    if (!sourceOk) return { line, values, total: null };
    const v = values[i];
    if (v !== null && v !== undefined && Number.isFinite(v)) total += v;
  }
  return { line, values, total };
}

function classifyDeliveryGap(
  points: readonly LogDeliveryPoint[],
  last: LogDeliveryPoint | undefined,
  end: number,
  rangeIncomplete: boolean,
): LogDeliverySummary["gap"] {
  if (!last) return "Data unavailable";
  if (rangeIncomplete) return "Incomplete data";
  if (last.end < end) return "Stale data";
  if (points.some((p) => p.total === null)) return "Incomplete data";
  return undefined;
}

/**
 * Evaluates query log delivery over `intervals` from an `edge=each` chart:
 * - Sums `log_dropped` (Core ingest) and `logs.dropped` (Edge shipper) across every reported line.
 * - Verifies Core presence (`core_rss` or `core_disk_used`) and each reporting gateway's heartbeat
 *   (`queries`) across its active lifetime in the range, avoiding false gaps before an edge existed
 *   or after deletion while surfacing true dropouts, missing Core samples, and truncated responses.
 */
export function summarizeLogDelivery(
  chart: Pick<Chart, "step_s" | "series"> & {
    range?: Pick<Chart["range"], "complete" | "incomplete_reason">;
  },
  intervals: readonly StepInterval[],
  expectedEdges: readonly (string | ExpectedDeliveryEdge)[] = [],
): LogDeliverySummary {
  const dropMetricNames = new Set(["log_dropped", "logs.dropped"]);
  const rawDropLines = chart.series
    .filter((line) => dropMetricNames.has(line.name))
    .map((line) => ({ line, values: mapLineToIntervals(line, intervals) }));

  const corePresenceLines = chart.series
    .filter((line) => line.name === "core_rss" || line.name === "core_disk_used")
    .map((line) => mapLineToIntervals(line, intervals));

  const expectedMap = normalizeExpectedEdges(expectedEdges);
  const allEdgeIds = new Set<string>(expectedMap.keys());
  for (const line of chart.series) {
    if ((line.name === "queries" || line.name === "logs.dropped") && line.edge) {
      allEdgeIds.add(line.edge);
    }
  }

  const edgeWindows: EdgeDeliveryWindow[] = [];
  const edgeWindowById = new Map<string, EdgeDeliveryWindow>();
  for (const edgeId of allEdgeIds) {
    const qLine = chart.series.find((line) => line.name === "queries" && line.edge === edgeId);
    const vals = qLine ? mapLineToIntervals(qLine, intervals) : null;
    const edgeDrops = rawDropLines
      .filter((entry) => entry.line.name === "logs.dropped" && entry.line.edge === edgeId)
      .map((entry) => entry.values);
    const win = resolveEdgeWindow(edgeId, expectedMap.get(edgeId), intervals, vals, edgeDrops);
    if (win) {
      edgeWindows.push(win);
      edgeWindowById.set(edgeId, win);
    }
  }

  const missingEdgeIds = edgeWindows.filter(hasMissingEdgeReading).map((win) => win.id);
  const coreOkAt = intervals.map((_, i) => corePresenceLines.some((vals) => vals[i] !== null));
  const points = intervals.map((iv, i) => computeDeliveryPoint(iv, i, Boolean(coreOkAt[i]), edgeWindows, rawDropLines));
  const lines = rawDropLines.map(({ line, values }) =>
    summarizeDropLine(line, values, intervals.length, coreOkAt, edgeWindowById),
  );

  const end = intervals.at(-1)?.end ?? 0;
  const last = points.findLast((p) => p.total !== null);
  const gap = classifyDeliveryGap(points, last, end, chart.range?.complete === false);
  const lost = gap ? null : sumStrict(points.map((p) => p.total));
  return { points, lines, last, gap, lost, missingEdgeIds };
}

/** Core counts a call when it has ended, along with how it failed. */
const CORE_LOOKUPS = {
  calls: "lookup_calls",
  failed: ["lookup_timeouts", "lookup_errors", "lookup_rejected"],
  hits: ["lookup_cache_hits"],
  misses: "lookup_cache_misses",
  ms: "lookup_call_ms.p50",
};

/**
 * Of all gateways together. A gateway counts a call in `calls` when it starts, and in the histogram of its times when
 * it ends, along with how it failed. One that finds no route ends without a time. `timeouts` is left out: it counts
 * the queries that waited, not the calls.
 */
const gatewayLookups = (provider: string) => {
  const of = (field: string) => `lookups.${provider}.${field}`;
  return {
    started: of("calls"),
    calls: of("call_ms.count"),
    late: of("late"),
    failed: [of("errors"), of("rejected")],
    hits: [of("cache_hits"), of("set_hits")],
    misses: of("cache_misses"),
    ms: of("call_ms.p50"),
  };
};

/** What Core and the gateways record of their calls to a lookup provider. Core's memory says when Core ran. */
export function lookupHealthSeries(provider: string): string[] {
  return ["core_rss", ...Object.values(CORE_LOOKUPS).flat(), ...Object.values(gatewayLookups(provider)).flat()];
}

export interface LookupCallsPoint extends StepInterval {
  answered: number;
  late: number;
  failed: number;
  /** Nothing was recorded: neither Core nor a gateway reported. */
  missing: boolean;
}

/** The cache hit rate in percent, and the median call time in ms. */
interface LookupSender {
  hitRate: number | null;
  ms: number | null;
}

export interface LookupHealth {
  points: LookupCallsPoint[];
  answered: number;
  late: number;
  failed: number;
  gateways: LookupSender;
  core: LookupSender;
}

const LOOKUP_BARS = 48;

/**
 * The middle of the steps' medians, each counted as often as it had calls. Core times its self-tests too, which are no
 * lookups, so its steps without a lookup have to be left out, and its median over the whole range can't be taken.
 */
function medianOfSteps(steps: readonly { ms: number | null; calls: number }[]): number | null {
  const timed = steps.flatMap(({ ms, calls }) => (ms !== null && calls > 0 ? [{ ms, calls }] : [])).sort((a, b) => a.ms - b.ms);
  let left = timed.reduce((sum, { calls }) => sum + calls, 0) / 2;
  for (const { ms, calls } of timed) {
    left -= calls;
    if (left <= 0) return ms;
  }
  return null;
}

/** Calls to a lookup provider by how they ended. Each call counts once, in the step in which it ended. */
export function buildLookupHealth(
  chart: Pick<Chart, "step_s" | "series"> & { range?: Partial<Chart["range"]> },
  provider: string,
  range: { from: number; to: number },
): LookupHealth {
  const ofProvider = ({ labels }: ChartLine) => labels.provider === undefined || labels.provider === provider;
  const lines = indexSeries(chart.series, ofProvider);
  const gateway = gatewayLookups(provider);
  const clippedFrom = clippedStart(chart.range);
  const steps = chartIntervals(chart, range, { completedOnly: true, now: range.to, includeClippedStart: clippedFrom !== undefined }).map(({ time, end }) => {
    const at = (name: string) => lines.get(name)?.get(time / 1000) ?? null;
    const sum = (names: readonly string[]) => names.reduce((n, name) => n + (at(name) ?? 0), 0);
    const sender = (names: Omit<typeof CORE_LOOKUPS, "failed">) => ({ ms: at(names.ms), calls: sum([names.calls]), hits: sum(names.hits), misses: sum([names.misses]) });
    const [gateways, core] = [sender(gateway), sender(CORE_LOOKUPS)];
    const late = sum([gateway.late]);
    const failed = sum([...CORE_LOOKUPS.failed, ...gateway.failed]);
    return {
      time: Math.max(time, clippedFrom ?? time),
      end,
      missing: ["core_rss", CORE_LOOKUPS.calls, gateway.started].every((name) => at(name) === null),
      answered: Math.max(0, gateways.calls + core.calls - late - failed),
      late,
      failed,
      gateways,
      core,
    };
  });

  const total = (of: readonly (typeof steps)[number][], key: "answered" | "late" | "failed") =>
    Math.round(of.reduce((sum, step) => sum + step[key], 0));
  const perBar = Math.max(1, Math.ceil(steps.length / LOOKUP_BARS));
  const points: LookupCallsPoint[] = [];
  for (let i = 0; i < steps.length; i += perBar) {
    const bar = steps.slice(i, i + perBar);
    const [first, last] = [bar[0], bar.at(-1)];
    if (!first || !last) continue;
    points.push({
      time: first.time,
      end: last.end,
      answered: total(bar, "answered"),
      late: total(bar, "late"),
      failed: total(bar, "failed"),
      missing: bar.every((step) => step.missing),
    });
  }
  const overall = (of: "gateways" | "core"): LookupSender => {
    const all = steps.map((step) => step[of]);
    const hits = all.reduce((sum, step) => sum + step.hits, 0);
    const asked = all.reduce((sum, step) => sum + step.misses, hits);
    const wholeRange = () => chart.series.find((line) => line.name === gateway.ms && ofProvider(line))?.overall ?? null;
    return { hitRate: asked > 0 ? (100 * hits) / asked : null, ms: of === "core" ? medianOfSteps(all) : wholeRange() };
  };
  return {
    points,
    answered: total(steps, "answered"),
    late: total(steps, "late"),
    failed: total(steps, "failed"),
    gateways: overall("gateways"),
    core: overall("core"),
  };
}
