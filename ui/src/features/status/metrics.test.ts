import { describe, expect, it } from "vitest";
import type { Chart } from "@/api/types";
import {
  buildCoreResources,
  buildEdgePerformance,
  buildOverviewDnsMetrics,
  buildOverviewRecordChangesSummary,
  chartIntervals,
  filesystemUsedGib,
  hostCpuPercent,
  hostUsedMemoryMib,
  metricsRangeParams,
  normalizeProcessCpuPercent,
  OVERVIEW_FEED_CHANGE_SERIES,
  resourceUsage,
  summarizeLogDelivery,
} from "./metrics";

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;

function makeChart(
  step_s: number,
  series: Chart["series"],
  extra: Partial<Chart> = {},
): Chart {
  return {
    step_s,
    series,
    range: {
      from: "2026-12-18T00:00:00Z",
      to: "2026-12-18T01:00:00Z",
      step_s,
      retained_from: "2026-12-15T00:00:00Z",
      clipped: false,
      complete: true,
      incomplete_reason: null,
    },
    boundaries: [],
    scopes: {},
    stale_after_s: {},
    ...extra,
  };
}

describe("metricsRangeParams and chartIntervals", () => {
  it("always sends explicit RFC 3339 from/to so every panel shares one resolved range", () => {
    const now = Date.parse("2026-12-19T12:00:00Z");
    expect(metricsRangeParams({ from: now - 3600_000, to: now, hours: 1 })).toEqual({
      from: "2026-12-19T11:00:00.000Z",
      to: "2026-12-19T12:00:00.000Z",
    });
    expect(metricsRangeParams({ from: now - 48 * 3600_000, to: now, hours: 48 })).toEqual({
      from: "2026-12-17T12:00:00.000Z",
      to: "2026-12-19T12:00:00.000Z",
    });

    const histEnd = now - 3 * 3600_000;
    expect(metricsRangeParams({ from: histEnd - 24 * 3600_000, to: histEnd, hours: 24 })).toEqual({
      from: "2026-12-18T09:00:00.000Z",
      to: "2026-12-19T09:00:00.000Z",
    });

    expect(metricsRangeParams({ from: now - 10 * 60_000, to: now - 5 * 60_000 })).toEqual({
      from: "2026-12-19T11:50:00.000Z",
      to: "2026-12-19T11:55:00.000Z",
    });
  });

  it("aligns intervals from returned points, drops in-progress tail steps when completedOnly is set, and never collapses short custom ranges", () => {
    const t0 = Date.parse("2026-12-19T10:00:00Z");
    const emptyChart = makeChart(60, [], {
      range: {
        from: new Date(t0 + 15_000).toISOString(),
        to: new Date(t0 + 45_000).toISOString(),
        step_s: 60,
        retained_from: null,
        clipped: false,
        complete: true,
        incomplete_reason: null,
      },
    });
    const intervals = chartIntervals(emptyChart);
    expect(intervals).toEqual([{ time: t0, end: t0 + 60_000 }]);

    // Unaligned custom range [00:00:20, 00:01:20) with 30s steps excludes steps starting before `from`
    // and steps ending after `to`, keeping only [00:00:30, 00:01:00).
    const u0 = Date.parse("2026-12-19T00:00:00Z");
    const unalignedChart = makeChart(
      30,
      [
        {
          name: "queries",
          labels: {},
          edge: null,
          points: [[u0 / 1000, 500], [(u0 + 30_000) / 1000, 42], [(u0 + 60_000) / 1000, 999]],
        },
      ],
      {
        range: {
          from: "2026-12-19T00:00:20Z",
          to: "2026-12-19T00:01:20Z",
          step_s: 30,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      },
    );
    const bounded = chartIntervals(unalignedChart, undefined, { completedOnly: true });
    expect(bounded).toEqual([{ time: u0 + 30_000, end: u0 + 60_000 }]);
    expect(buildOverviewDnsMetrics(unalignedChart).totals.total).toBe(42);

    // When no complete interval fits inside the range, completedOnly returns [] instead of an unfinished step.
    expect(chartIntervals(emptyChart, undefined, { completedOnly: true })).toEqual([]);

    // Partial in-progress last step (30s into a 300s step) is dropped so process CPU isn't understated,
    // and summary gauges ignore excluded tail values (e.g. diskFreeBytes stays 80, not excluded tail 5).
    const step0 = t0 / 1000;
    const step1 = step0 + 300;
    const step2 = step0 + 600;
    const partialChart = makeChart(
      300,
      [
        { name: "core_host_cpu_busy_ratio", labels: {}, edge: null, points: [[step0, 0.2], [step1, 0.2], [step2, 0.2]] },
        { name: "core_host_cpu_count", labels: {}, edge: null, points: [[step0, 4], [step1, 4], [step2, 4]] },
        // Full 300s steps had 60_000 ms (5%); partial step2 only accumulated 6_000 ms (0.5%) so far.
        { name: "core_cpu_ms", labels: {}, edge: null, points: [[step0, 60_000], [step1, 60_000], [step2, 6_000]] },
        { name: "core_disk_free", labels: {}, edge: null, points: [[step0, 90], [step1, 80], [step2, 5]] },
      ],
      {
        range: {
          from: new Date(t0).toISOString(),
          to: new Date(step2 * 1000 + 30_000).toISOString(),
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      },
    );
    const completed = chartIntervals(partialChart, undefined, { completedOnly: true, now: step2 * 1000 + 30_000 });
    expect(completed).toEqual([
      { time: step0 * 1000, end: step1 * 1000 },
      { time: step1 * 1000, end: step2 * 1000 },
    ]);
    const res = buildCoreResources(partialChart, completed);
    expect(res.points).toHaveLength(2);
    expect(res.points[1]?.cpu.parts[0]).toEqual(["mint", 5, "Picket Core"]);
    expect(res.diskFreeBytes).toBe(80);

    // When rendering crosses a step boundary while holding a previous chart response
    // (keepPreviousData), chartIntervals caps at chart.range.to so the old in-progress tail
    // does not appear as a false stale gap.
    const crossBoundary = chartIntervals(partialChart, undefined, {
      completedOnly: true,
      now: (step2 + 300) * 1000 + 20_000,
    });
    expect(crossBoundary).toEqual([
      { time: step0 * 1000, end: step1 * 1000 },
      { time: step1 * 1000, end: step2 * 1000 },
    ]);
  });
});

describe("CPU, memory, disk normalisation and breakdown rules", () => {
  it("normalises process CPU by elapsed step time and processor count", () => {
    // 1 core fully busy for 300 s on a 4-core machine = 25% of host CPU.
    expect(normalizeProcessCpuPercent(300_000, 300_000, 4)).toBeCloseTo(25, 6);
    expect(normalizeProcessCpuPercent(15_000, 60_000, 2)).toBeCloseTo(12.5, 6);
    expect(normalizeProcessCpuPercent(null, 60_000, 4)).toBeNull();
    expect(normalizeProcessCpuPercent(1000, 60_000, 0)).toBeNull();
    expect(normalizeProcessCpuPercent(1000, 60_000, null)).toBeNull();
    expect(normalizeProcessCpuPercent(-5, 60_000, 4)).toBeNull();
    expect(normalizeProcessCpuPercent(1000, 0, 4)).toBeNull();
  });

  it("validates host CPU busy ratio, host memory used, and filesystem used", () => {
    expect(hostCpuPercent(0.425)).toBeCloseTo(42.5, 6);
    expect(hostCpuPercent(1.0001)).toBe(100);
    expect(hostCpuPercent(-0.1)).toBeNull();
    expect(hostCpuPercent(null)).toBeNull();

    expect(hostUsedMemoryMib(8_192 * MIB, 5_192 * MIB)).toBe(3_000);
    expect(hostUsedMemoryMib(null, 5_000 * MIB)).toBeNull();
    expect(hostUsedMemoryMib(8_192 * MIB, null)).toBeNull();
    expect(hostUsedMemoryMib(4_000 * MIB, 5_000 * MIB)).toBeNull();
    expect(hostUsedMemoryMib(0, 0)).toBeNull();

    expect(filesystemUsedGib(100 * GIB, 60 * GIB)).toBe(40);
    expect(filesystemUsedGib(100 * GIB, 120 * GIB)).toBeNull();
    expect(filesystemUsedGib(null, 60 * GIB)).toBeNull();
  });

  it("subtracts processes without double counting, distinguishes absent vs invalid helper readings, and preserves measured parts when totals are missing", () => {
    // Missing total -> gap for all-selected view, while preserving valid separately measured parts.
    expect(resourceUsage("core", null, null)).toEqual({ total: null, parts: [] });
    expect(resourceUsage("core", null, 10)).toEqual({
      total: null,
      parts: [],
      measured: [["mint", 10, "Picket Core"]],
    });
    expect(resourceUsage("edge", null, 12.345, null)).toEqual({
      total: null,
      parts: [],
      measured: [["mint", 12.35, "Picket Edge"]],
    });
    expect(resourceUsage("edge", null, 12, 3)).toEqual({
      total: null,
      parts: [],
      measured: [
        ["mint", 12, "Picket Edge"],
        ["violet", 3, "Firewall helper"],
      ],
    });
    expect(resourceUsage("edge", null, null, 3)).toEqual({
      total: null,
      parts: [],
      measured: [["violet", 3, "Firewall helper"]],
    });
    // Invalid (negative/non-finite) total -> bare gap without measured parts.
    expect(resourceUsage("core", -1, 10)).toEqual({ total: null, parts: [] });
    expect(resourceUsage("core", Number.NaN, 10)).toEqual({ total: null, parts: [] });
    expect(resourceUsage("edge", -1, 12, 3)).toEqual({ total: null, parts: [] });
    expect(resourceUsage("edge", Number.NaN, 12, 3)).toEqual({ total: null, parts: [] });

    // Core valid breakdown: Host 40%, Picket Core 12.34% -> Other 27.66%.
    const core = resourceUsage("core", 40, 12.34);
    expect(core.total).toBe(40);
    expect(core.note).toBeUndefined();
    expect(core.parts).toEqual([
      ["mint", 12.34, "Picket Core"],
      ["blue-fill", 27.66, "Other"],
    ]);

    // The most that the plugins used in the step can be more than the host's last reading has room for.
    // It is cut to fit in a stack only.
    expect(resourceUsage("core", 40, 30, 25)).toEqual({
      total: 40,
      parts: [["mint", 30, "Picket Core"], ["violet", 10, "Plugins"], ["blue-fill", 0, "Other"]],
      measured: [["mint", 30, "Picket Core"], ["violet", 25, "Plugins"], ["blue-fill", 0, "Other"]],
    });
    expect(resourceUsage("core", 40, 30, 10).measured).toBeUndefined();

    // Edge valid breakdown: Router 50%, Edge 12%, Helper 3% -> Other 35%.
    const edge = resourceUsage("edge", 50, 12, 3);
    expect(edge.total).toBe(50);
    expect(edge.note).toBeUndefined();
    expect(edge.parts).toEqual([
      ["mint", 12, "Picket Edge"],
      ["violet", 3, "Firewall helper"],
      ["blue-fill", 35, "Other"],
    ]);

    // Edge truly zero helper (0) yields a full 3-part breakdown with Other and no missing-helper note.
    expect(resourceUsage("edge", 50, 12, 0)).toEqual({
      total: 50,
      parts: [
        ["mint", 12, "Picket Edge"],
        ["violet", 0, "Firewall helper"],
        ["blue-fill", 38, "Other"],
      ],
    });

    // Edge absent helper (null) keeps Picket Edge visible and labels the remainder "Other + helper".
    expect(resourceUsage("edge", 50, 12, null)).toEqual({
      total: 50,
      parts: [
        ["mint", 12, "Picket Edge"],
        ["sub", 38, "Other + helper"],
      ],
      note: "Firewall helper not reported",
    });

    // Edge absent process (null) with valid helper keeps Firewall helper visible and labels remainder "Unattributed".
    expect(resourceUsage("edge", 50, null, 3)).toEqual({
      total: 50,
      parts: [
        ["violet", 3, "Firewall helper"],
        ["sub", 47, "Unattributed"],
      ],
      note: "Picket Edge not reported",
    });

    // Missing Core process, both Edge parts absent, or explicitly invalid readings -> grey Host/Router total.
    expect(resourceUsage("core", 40, null)).toEqual({
      total: 40,
      parts: [["sub", 40, "Host"]],
      note: "Breakdown unavailable",
    });
    expect(resourceUsage("edge", 50, null, null)).toEqual({
      total: 50,
      parts: [["sub", 50, "Router"]],
      note: "Breakdown unavailable",
    });
    expect(resourceUsage("edge", 50, 12, -1)).toEqual({
      total: 50,
      parts: [["sub", 50, "Router"]],
      note: "Breakdown unavailable",
    });
    expect(resourceUsage("edge", 50, 12, Number.NaN)).toEqual({
      total: 50,
      parts: [["sub", 50, "Router"]],
      note: "Breakdown unavailable",
    });
    expect(resourceUsage("edge", 50, -1, 3)).toEqual({
      total: 50,
      parts: [["sub", 50, "Router"]],
      note: "Breakdown unavailable",
    });

    // Parts exceed total (e.g. overlapping RSS or sampling skew) -> omit breakdown without measured fallback.
    expect(resourceUsage("core", 100, 105)).toEqual({
      total: 100,
      parts: [["sub", 100, "Host"]],
      note: "Breakdown unavailable",
    });
    expect(resourceUsage("edge", 100, 70, 35)).toEqual({
      total: 100,
      parts: [["sub", 100, "Router"]],
      note: "Breakdown unavailable",
    });
    expect(resourceUsage("edge", 50, 55, null)).toEqual({
      total: 50,
      parts: [["sub", 50, "Router"]],
      note: "Breakdown unavailable",
    });
    expect(resourceUsage("edge", 50, null, 55)).toEqual({
      total: 50,
      parts: [["sub", 50, "Router"]],
      note: "Breakdown unavailable",
    });
  });

  it("builds aligned Core resources including container memory limits, missing totals, and data-directory estimates", () => {
    const t0 = 1_700_000_000;
    const t1 = t0 + 300;
    const t2 = t0 + 600;
    const intervals = [
      { time: t0 * 1000, end: t1 * 1000 },
      { time: t1 * 1000, end: t2 * 1000 },
      { time: t2 * 1000, end: (t2 + 300) * 1000 },
    ];
    const chart = makeChart(
      300,
      [
        { name: "core_host_cpu_busy_ratio", labels: {}, edge: null, points: [[t0, 0.25], [t1, null], [t2, 0.1]] },
        { name: "core_host_cpu_count", labels: {}, edge: null, points: [[t0, 4], [t1, 4], [t2, 4]] },
        // t0: 60_000 ms / (300_000 ms * 4) = 5% of host CPU; t2: 200_000 ms = 16.67% > 10% host -> omit breakdown!
        { name: "core_cpu_ms", labels: {}, edge: null, points: [[t0, 60_000], [t1, 60_000], [t2, 200_000]] },
        { name: "core_host_mem_size", labels: {}, edge: null, points: [[t0, 8192 * MIB], [t1, null], [t2, 8192 * MIB]] },
        { name: "core_host_mem_available", labels: {}, edge: null, points: [[t0, 6192 * MIB], [t1, 6192 * MIB], [t2, 6192 * MIB]] },
        { name: "core_rss", labels: {}, edge: null, points: [[t0, 200 * MIB], [t1, 200 * MIB], [t2, null]] },
        { name: "core_cgroup_mem_limit", labels: {}, edge: null, points: [[t0, 1024 * MIB], [t2, 1024 * MIB]] },
        { name: "core_disk_size", labels: {}, edge: null, points: [[t0, 100 * GIB], [t1, null], [t2, 100 * GIB]] },
        { name: "core_disk_free", labels: {}, edge: null, points: [[t0, 70 * GIB], [t1, 70 * GIB], [t2, 70 * GIB]] },
        { name: "core_disk_used", labels: {}, edge: null, points: [[t0, 5 * GIB], [t1, 5 * GIB], [t2, 5 * GIB]] },
      ],
    );

    const res = buildCoreResources(chart, intervals);
    expect(res.containerMemLimitBytes).toBe(1024 * MIB);
    expect(res.cpuCount).toBe(4);
    expect(res.diskSizeBytes).toBe(100 * GIB);
    expect(res.diskFreeBytes).toBe(70 * GIB);
    expect(res.diskUsedBytes).toBe(5 * GIB);

    // Step 0: full breakdown across CPU (5% Core + 20% Other = 25%), Memory (200 + 1800 = 2000 MiB), Disk (5 + 25 = 30 GiB).
    expect(res.points[0]?.cpu).toEqual({
      total: 25,
      parts: [["mint", 5, "Picket Core"], ["blue-fill", 20, "Other"]],
    });
    expect(res.points[0]?.memory).toEqual({
      total: 2000,
      parts: [["mint", 200, "Picket Core"], ["blue-fill", 1800, "Other"]],
    });
    expect(res.points[0]?.disk).toEqual({
      total: 30,
      parts: [["mint", 5, "Picket Core"], ["blue-fill", 25, "Other"]],
    });

    // Step 1: unknown host totals -> gaps (total: null) with valid process readings kept in `measured`.
    expect(res.points[1]?.cpu).toEqual({
      total: null,
      parts: [],
      measured: [["mint", 5, "Picket Core"]],
    });
    expect(res.points[1]?.memory).toEqual({
      total: null,
      parts: [],
      measured: [["mint", 200, "Picket Core"]],
    });
    expect(res.points[1]?.disk).toEqual({
      total: null,
      parts: [],
      measured: [["mint", 5, "Picket Core"]],
    });

    // Step 2: CPU process exceeds host total -> omitted breakdown; Memory process absent -> omitted breakdown.
    expect(res.points[2]?.cpu).toEqual({ total: 10, parts: [["sub", 10, "Host"]], note: "Breakdown unavailable" });
    expect(res.points[2]?.memory).toEqual({ total: 2000, parts: [["sub", 2000, "Host"]], note: "Breakdown unavailable" });
  });

  it("builds gateway cache hit ratios, latency percentiles, CPU/memory breakdowns, and distinguishes zero-lookup intervals from gaps", () => {
    const t0 = 1_700_000_000;
    const t1 = t0 + 60;
    const t2 = t0 + 120;
    const intervals = [
      { time: t0 * 1000, end: t1 * 1000 },
      { time: t1 * 1000, end: t2 * 1000 },
      { time: t2 * 1000, end: (t2 + 60) * 1000 },
    ];
    const chart = makeChart(
      60,
      [
        { name: "cache_hits", labels: {}, edge: "e-home", points: [[t0, 75], [t1, 0], [t2, null]] },
        { name: "cache_misses", labels: {}, edge: "e-home", points: [[t0, 25], [t1, 0], [t2, null]] },
        { name: "latency_us.p50", labels: {}, edge: "e-home", points: [[t0, 1250], [t1, null], [t2, null]] },
        { name: "latency_us.p99", labels: {}, edge: "e-home", points: [[t0, 18500], [t1, null], [t2, null]] },
        { name: "host_cpu_busy_ratio", labels: {}, edge: "e-home", points: [[t0, 0.2], [t1, 0.2], [t2, null]] },
        { name: "host_cpu_count", labels: {}, edge: "e-home", points: [[t0, 2], [t1, 2], [t2, null]] },
        // 6_000 ms / (60_000 * 2) = 5%, helper 1_200 ms = 1% -> Other 14%.
        { name: "cpu_ms.edge", labels: {}, edge: "e-home", points: [[t0, 6_000], [t1, 6_000], [t2, null]] },
        { name: "cpu_ms.helper", labels: {}, edge: "e-home", points: [[t0, 1_200], [t1, null], [t2, null]] },
        { name: "host_mem_size", labels: {}, edge: "e-home", points: [[t0, 2048 * MIB], [t1, 2048 * MIB], [t2, null]] },
        { name: "mem_available", labels: {}, edge: "e-home", points: [[t0, 1048 * MIB], [t1, 1048 * MIB], [t2, null]] },
        { name: "rss", labels: {}, edge: "e-home", points: [[t0, 200 * MIB], [t1, 200 * MIB], [t2, null]] },
        { name: "cgroup_mem.helper_rss", labels: {}, edge: "e-home", points: [[t0, 20 * MIB], [t1, 20 * MIB], [t2, null]] },
        // Fleet-wide (edge: null) lines must never be merged into a single gateway's readings.
        { name: "host_cpu_busy_ratio", labels: {}, edge: null, points: [[t0, 0.99], [t1, 0.99], [t2, 0.99]] },
      ],
      {
        boundaries: [
          {
            series: "rss",
            kind: "limit",
            label: "Memory limit",
            direction: "above",
            value: 512 * MIB,
            unit: "bytes",
            edge: "e-home",
            alert_kind: null,
            delay_s: null,
            recovers: null,
            source: "edge_report",
            as_of: "current",
          },
        ],
      },
    );

    const p50 = buildEdgePerformance(chart, "e-home", intervals, { tail: false });
    expect(p50.overallHitRate).toBe(75);
    expect(p50.totalHits).toBe(75);
    expect(p50.totalLookups).toBe(100);
    expect(p50.lastLatency).toEqual({ time: t0 * 1000, ms: 1.25 });
    expect(p50.containerMemLimitBytes).toBe(512 * MIB);
    // t1 had 0 hits and 0 misses -> not a missing gap, marked noLookups=true.
    expect(p50.points[1]?.noLookups).toBe(true);
    expect(p50.points[1]?.hits).toBe(0);
    expect(p50.points[2]?.noLookups).toBe(false);
    expect(p50.points[2]?.hits).toBeNull();
    // CPU breakdown at t0 (5 + 1 + 14 = 20), partial with Picket Edge kept visible at t1 when helper CPU is absent, gap at t2.
    expect(p50.points[0]?.cpu).toEqual({
      total: 20,
      parts: [["mint", 5, "Picket Edge"], ["violet", 1, "Firewall helper"], ["blue-fill", 14, "Other"]],
    });
    expect(p50.points[1]?.cpu).toEqual({
      total: 20,
      parts: [["mint", 5, "Picket Edge"], ["sub", 15, "Other + helper"]],
      note: "Firewall helper not reported",
    });
    expect(p50.points[2]?.cpu).toEqual({ total: null, parts: [] });
    // Memory breakdown at t0 (200 + 20 + 780 = 1000 MiB).
    expect(p50.points[0]?.memory).toEqual({
      total: 1000,
      parts: [["mint", 200, "Picket Edge"], ["violet", 20, "Firewall helper"], ["blue-fill", 780, "Other"]],
    });

    const p99 = buildEdgePerformance(chart, "e-home", intervals, { tail: true });
    expect(p99.lastLatency).toEqual({ time: t0 * 1000, ms: 18.5 });
  });

  it("keeps Picket Edge CPU and memory visible when helper readings are absent, zero, invalid, or router totals are missing", () => {
    const t0 = 1_700_000_000;
    const t1 = t0 + 60;
    const t2 = t0 + 120;
    const t3 = t0 + 180;
    const intervals = [
      { time: t0 * 1000, end: t1 * 1000 },
      { time: t1 * 1000, end: t2 * 1000 },
      { time: t2 * 1000, end: t3 * 1000 },
      { time: t3 * 1000, end: (t3 + 60) * 1000 },
    ];
    const chart = makeChart(60, [
      { name: "host_cpu_busy_ratio", labels: {}, edge: "e-home", points: [[t0, 0.2], [t1, 0.2], [t2, 0.2], [t3, null]] },
      { name: "host_cpu_count", labels: {}, edge: "e-home", points: [[t0, 2], [t1, 2], [t2, 2], [t3, 2]] },
      { name: "cpu_ms.edge", labels: {}, edge: "e-home", points: [[t0, 6_000], [t1, 6_000], [t2, 6_000], [t3, 6_000]] },
      // t0: absent helper, t1: truly zero helper, t2: invalid negative helper, t3: missing router total with valid helper.
      { name: "cpu_ms.helper", labels: {}, edge: "e-home", points: [[t0, null], [t1, 0], [t2, -100], [t3, 1_200]] },
      { name: "host_mem_size", labels: {}, edge: "e-home", points: [[t0, 2048 * MIB], [t1, 2048 * MIB], [t2, 2048 * MIB], [t3, null]] },
      { name: "mem_available", labels: {}, edge: "e-home", points: [[t0, 1048 * MIB], [t1, 1048 * MIB], [t2, 1048 * MIB], [t3, null]] },
      { name: "rss", labels: {}, edge: "e-home", points: [[t0, 200 * MIB], [t1, 200 * MIB], [t2, 200 * MIB], [t3, 200 * MIB]] },
      { name: "cgroup_mem.helper_rss", labels: {}, edge: "e-home", points: [[t0, null], [t1, 0], [t2, -10 * MIB], [t3, 20 * MIB]] },
    ]);

    const perf = buildEdgePerformance(chart, "e-home", intervals);
    // t0: absent helper -> partial breakdown with grey "Other + helper".
    expect(perf.points[0]?.cpu).toEqual({
      total: 20,
      parts: [["mint", 5, "Picket Edge"], ["sub", 15, "Other + helper"]],
      note: "Firewall helper not reported",
    });
    expect(perf.points[0]?.memory).toEqual({
      total: 1000,
      parts: [["mint", 200, "Picket Edge"], ["sub", 800, "Other + helper"]],
      note: "Firewall helper not reported",
    });
    // t1: truly zero helper -> full 3-part breakdown without note.
    expect(perf.points[1]?.cpu).toEqual({
      total: 20,
      parts: [["mint", 5, "Picket Edge"], ["violet", 0, "Firewall helper"], ["blue-fill", 15, "Other"]],
    });
    expect(perf.points[1]?.memory).toEqual({
      total: 1000,
      parts: [["mint", 200, "Picket Edge"], ["violet", 0, "Firewall helper"], ["blue-fill", 800, "Other"]],
    });
    // t2: explicitly negative helper -> honest "Breakdown unavailable".
    expect(perf.points[2]?.cpu).toEqual({
      total: 20,
      parts: [["sub", 20, "Router"]],
      note: "Breakdown unavailable",
    });
    expect(perf.points[2]?.memory).toEqual({
      total: 1000,
      parts: [["sub", 1000, "Router"]],
      note: "Breakdown unavailable",
    });
    // t3: missing router total -> gap in all-selected view with measured Edge + helper preserved.
    expect(perf.points[3]?.cpu).toEqual({
      total: null,
      parts: [],
      measured: [["mint", 5, "Picket Edge"], ["violet", 1, "Firewall helper"]],
    });
    expect(perf.points[3]?.memory).toEqual({
      total: null,
      parts: [],
      measured: [["mint", 200, "Picket Edge"], ["violet", 20, "Firewall helper"]],
    });
  });

  it("admits only complete intervals up to lastSeenMs for cache, latency and resource metrics, honoring exact end boundaries and gaps", () => {
    const b0 = Date.parse("2026-12-19T08:15:00Z");
    const b1 = Date.parse("2026-12-19T08:30:00Z");
    const b2 = Date.parse("2026-12-19T08:45:00Z");
    const b3 = Date.parse("2026-12-19T09:00:00Z");
    const b4 = Date.parse("2026-12-19T09:15:00Z");
    const intervals = [
      { time: b0, end: b1 },
      { time: b1, end: b2 },
      { time: b2, end: b3 },
      { time: b3, end: b4 },
    ];
    const [s0, s1, s2, s3] = [b0 / 1000, b1 / 1000, b2 / 1000, b3 / 1000];
    // Gateway had an interior gap at b1 (08:30-08:45) and reported partial data in b2 (08:45-09:00).
    const chart = makeChart(900, [
      { name: "cache_hits", labels: {}, edge: "e-cabin", points: [[s0, 80], [s1, null], [s2, 10], [s3, null]] },
      { name: "cache_misses", labels: {}, edge: "e-cabin", points: [[s0, 20], [s1, null], [s2, 90], [s3, null]] },
      { name: "latency_us.p50", labels: {}, edge: "e-cabin", points: [[s0, 1500], [s1, null], [s2, 9500], [s3, null]] },
      { name: "host_cpu_busy_ratio", labels: {}, edge: "e-cabin", points: [[s0, 0.25], [s1, null], [s2, 0.6], [s3, null]] },
      { name: "host_cpu_count", labels: {}, edge: "e-cabin", points: [[s0, 4], [s1, null], [s2, 4], [s3, null]] },
      { name: "cpu_ms.edge", labels: {}, edge: "e-cabin", points: [[s0, 180_000], [s1, null], [s2, 36_000], [s3, null]] },
      { name: "cpu_ms.helper", labels: {}, edge: "e-cabin", points: [[s0, 36_000], [s1, null], [s2, 18_000], [s3, null]] },
      { name: "host_mem_size", labels: {}, edge: "e-cabin", points: [[s0, 2048 * MIB], [s1, null], [s2, 2048 * MIB], [s3, null]] },
      { name: "mem_available", labels: {}, edge: "e-cabin", points: [[s0, 1048 * MIB], [s1, null], [s2, 548 * MIB], [s3, null]] },
      { name: "rss", labels: {}, edge: "e-cabin", points: [[s0, 200 * MIB], [s1, null], [s2, 300 * MIB], [s3, null]] },
      { name: "cgroup_mem.helper_rss", labels: {}, edge: "e-cabin", points: [[s0, 20 * MIB], [s1, null], [s2, 30 * MIB], [s3, null]] },
    ]);

    // Last seen at 08:48 -> 08:45-09:00 is partial and must stay a gap across every metric.
    const partial = buildEdgePerformance(chart, "e-cabin", intervals, {
      lastSeenMs: Date.parse("2026-12-19T08:48:00Z"),
    });
    expect(partial.points[0]?.hitRate).toBe(80);
    expect(partial.points[0]?.latencyMs).toBe(1.5);
    expect(partial.points[0]?.cpu.total).toBe(25);
    expect(partial.points[0]?.memory.total).toBe(1000);
    // Genuine interior gap preserved.
    expect(partial.points[1]?.hits).toBeNull();
    expect(partial.points[1]?.cpu.total).toBeNull();
    // Incomplete 08:45-09:00 bucket rejected across cache, latency and resources.
    expect(partial.points[2]).toMatchObject({
      hits: null,
      misses: null,
      hitRate: null,
      noLookups: false,
      latencyMs: null,
      cpu: { total: null, parts: [] },
      memory: { total: null, parts: [] },
    });
    expect(partial.overallHitRate).toBe(80);
    expect(partial.lastLatency).toEqual({ time: b0, ms: 1.5 });
    expect(partial.hostMemAvailableBytes).toBe(1048 * MIB);
    expect(partial.edgeRssBytes).toBe(200 * MIB);

    // Exact end boundary 09:00 -> 08:45-09:00 is complete and admitted; 09:00-09:15 stays a gap.
    const exact = buildEdgePerformance(chart, "e-cabin", intervals, {
      lastSeenMs: Date.parse("2026-12-19T09:00:00Z"),
    });
    expect(exact.points[1]?.hits).toBeNull();
    expect(exact.points[2]?.hitRate).toBe(10);
    expect(exact.points[2]?.latencyMs).toBe(9.5);
    expect(exact.points[2]?.cpu.total).toBe(60);
    expect(exact.points[2]?.memory.total).toBe(1500);
    expect(exact.points[3]?.hits).toBeNull();
    expect(exact.points[3]?.cpu.total).toBeNull();
    expect(exact.overallHitRate).toBe(45);
    expect(exact.lastLatency).toEqual({ time: b2, ms: 9.5 });
    expect(exact.hostMemAvailableBytes).toBe(548 * MIB);
    expect(exact.edgeRssBytes).toBe(300 * MIB);
  });

  it("treats negative cache counters as missing samples rather than zero-lookup readings", () => {
    const t0 = 1_700_000_000;
    const intervals = [{ time: t0 * 1000, end: (t0 + 60) * 1000 }];
    const chart = makeChart(60, [
      { name: "cache_hits", labels: {}, edge: "e-home", points: [[t0, -1]] },
      { name: "cache_misses", labels: {}, edge: "e-home", points: [[t0, 5]] },
    ]);
    const perf = buildEdgePerformance(chart, "e-home", intervals);
    expect(perf.hasCacheReadings).toBe(false);
    expect(perf.totalLookups).toBe(0);
    expect(perf.points[0]).toMatchObject({ hits: null, misses: null, hitRate: null, noLookups: false });
  });

  it("maps Overview DNS totals without fractional rounding drift, ignores in-progress tail steps, and preserves gaps", () => {
    const t0 = 1_700_000_000;
    const t1 = t0 + 300;
    const t2 = t0 + 600;
    const t3 = t0 + 900;
    const dnsChart = makeChart(
      300,
      [
        // Fractional counter splits sum cleanly without per-step rounding drift; t3 is in progress.
        { name: "queries", labels: {}, edge: null, points: [[t0, 100.4], [t1, null], [t2, 50.4], [t3, null]] },
        { name: "by_decision.allow", labels: {}, edge: null, points: [[t0, 80.4], [t1, null], [t2, 45.4], [t3, null]] },
        { name: "by_decision.block", labels: {}, edge: null, points: [[t0, 20], [t1, null], [t2, 5], [t3, null]] },
      ],
      {
        range: {
          from: new Date(t0 * 1000).toISOString(),
          to: new Date(t3 * 1000 + 30_000).toISOString(),
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      },
    );
    const dns = buildOverviewDnsMetrics(dnsChart, undefined, { now: t3 * 1000 + 30_000 });
    expect(dns.points).toHaveLength(3);
    expect(dns.hasSamples).toBe(true);
    expect(dns.hasGaps).toBe(true);
    expect(dns.stale).toBe(false);
    // Raw sums: 150.8 -> 151, 125.8 -> 126 (per-step rounding would have produced 150 and 125).
    expect(dns.totals).toEqual({ total: 151, allowed: 126, blocked: 25, refused: 0, failed: 0, rewritten: 0 });
    expect(dns.points[1]?.total).toBeNull();

    const changeChart = makeChart(
      300,
      [
        { name: "feed_records_added", labels: { feed: "f1", type: "dns" }, edge: null, points: [[t0, 10], [t1, null], [t2, 3]] },
        { name: "feed_records_added", labels: { feed: "f2", type: "dns" }, edge: null, points: [[t0, 5], [t1, null], [t2, 0]] },
        { name: "feed_records_deleted", labels: { feed: "f1", type: "dns" }, edge: null, points: [[t0, 2], [t1, null], [t2, 1]] },
      ],
      {
        range: {
          from: new Date(t0 * 1000).toISOString(),
          to: new Date((t2 + 300) * 1000).toISOString(),
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      },
    );
    const changes = buildOverviewRecordChangesSummary(changeChart, undefined, { now: (t2 + 300) * 1000 }).points;
    expect(changes[0]).toMatchObject({ added: 15, removed: 2, changes: 17 });
    expect("total" in changes[0]!).toBe(false);
    expect(changes[1]).toMatchObject({ added: null, removed: null, changes: null });
    expect(changes[2]).toMatchObject({ added: 3, removed: 1, changes: 4 });
  });

  it("distinguishes quiet Core intervals from missing telemetry in buildOverviewRecordChangesSummary", () => {
    expect(OVERVIEW_FEED_CHANGE_SERIES).toEqual([
      "feed_records_added",
      "feed_records_deleted",
      "core_disk_used",
      "core_rss",
    ]);

    const t0 = 1_700_000_000;
    const t1 = t0 + 300;
    const t2 = t0 + 600;
    const intervals = [
      { time: t0 * 1000, end: t1 * 1000 },
      { time: t1 * 1000, end: t2 * 1000 },
      { time: t2 * 1000, end: (t2 + 300) * 1000 },
    ];

    // Quiet Core covered by core_disk_used / core_rss with zero feed delta series -> zero changes, no gaps.
    const quietChart = makeChart(300, [
      { name: "core_disk_used", labels: {}, edge: null, points: [[t0, 4_096], [t1, 4_096]] },
      { name: "core_rss", labels: {}, edge: null, points: [[t2, 64 * MIB]] },
    ]);
    const quiet = buildOverviewRecordChangesSummary(quietChart, intervals);
    expect(quiet.points).toEqual([
      { time: t0 * 1000, end: t1 * 1000, added: 0, removed: 0, changes: 0 },
      { time: t1 * 1000, end: t2 * 1000, added: 0, removed: 0, changes: 0 },
      { time: t2 * 1000, end: (t2 + 300) * 1000, added: 0, removed: 0, changes: 0 },
    ]);
    expect(quiet.totals).toEqual({ added: 0, removed: 0 });
    expect(quiet.hasSamples).toBe(true);
    expect(quiet.hasGaps).toBe(false);
    expect(quiet.stale).toBe(false);

    // Interior missing telemetry gap vs quiet step vs active feed delta step.
    const mixedChart = makeChart(300, [
      { name: "feed_records_added", labels: { feed: "f1" }, edge: null, points: [[t0, 12], [t1, null], [t2, null]] },
      { name: "feed_records_deleted", labels: { feed: "f1" }, edge: null, points: [[t0, 3], [t1, null], [t2, null]] },
      { name: "core_disk_used", labels: {}, edge: null, points: [[t0, 4_096], [t1, null], [t2, 4_096]] },
    ]);
    const mixed = buildOverviewRecordChangesSummary(mixedChart, intervals);
    expect(mixed.points[0]).toMatchObject({ added: 12, removed: 3, changes: 15 });
    expect(mixed.points[1]).toMatchObject({ added: null, removed: null, changes: null });
    expect(mixed.points[2]).toMatchObject({ added: 0, removed: 0, changes: 0 });
    expect(mixed.totals).toEqual({ added: 12, removed: 3 });
    expect(mixed.hasSamples).toBe(true);
    expect(mixed.hasGaps).toBe(true);
    expect(mixed.stale).toBe(false);

    // Trailing missing step marks summary stale.
    const staleChart = makeChart(300, [
      { name: "core_disk_used", labels: {}, edge: null, points: [[t0, 4_096], [t1, 4_096], [t2, null]] },
    ]);
    const stale = buildOverviewRecordChangesSummary(staleChart, intervals);
    expect(stale.hasSamples).toBe(true);
    expect(stale.hasGaps).toBe(true);
    expect(stale.stale).toBe(true);

    // No feed or Core presence at all -> hasSamples=false, hasGaps=true, stale=false.
    const empty = buildOverviewRecordChangesSummary(makeChart(300, []), intervals);
    expect(empty.hasSamples).toBe(false);
    expect(empty.hasGaps).toBe(true);
    expect(empty.stale).toBe(false);
    expect(empty.totals).toEqual({ added: 0, removed: 0 });
  });
});

describe("summarizeLogDelivery", () => {
  const intervals = [
    { time: 1_700_000_000_000, end: 1_700_000_300_000 },
    { time: 1_700_000_300_000, end: 1_700_000_600_000 },
  ];

  it("reports zero losses when Core and every registered edge reported with no drop series", () => {
    const chart: Pick<Chart, "step_s" | "series"> = {
      step_s: 300,
      series: [
        {
          name: "core_rss",
          labels: {},
          edge: null,
          points: [
            [1_700_000_000, 64_000_000],
            [1_700_000_300, 64_000_000],
          ],
        },
        {
          name: "queries",
          labels: {},
          edge: "e-home",
          points: [
            [1_700_000_000, 12],
            [1_700_000_300, 15],
          ],
        },
      ],
    };
    const res = summarizeLogDelivery(chart, intervals, ["e-home"]);
    expect(res.gap).toBeUndefined();
    expect(res.lost).toBe(0);
    expect(res.missingEdgeIds).toEqual([]);
  });

  it("flags stale/incomplete gaps when a registered edge drops out even with zero drop series", () => {
    const chart: Pick<Chart, "step_s" | "series"> = {
      step_s: 300,
      series: [
        {
          name: "core_rss",
          labels: {},
          edge: null,
          points: [
            [1_700_000_000, 64_000_000],
            [1_700_000_300, 64_000_000],
          ],
        },
        {
          name: "queries",
          labels: {},
          edge: "e-home",
          points: [
            [1_700_000_000, 12],
            [1_700_000_300, null],
          ],
        },
      ],
    };
    const res = summarizeLogDelivery(chart, intervals, ["e-home"]);
    expect(res.gap).toBe("Stale data");
    expect(res.lost).toBeNull();
    expect(res.missingEdgeIds).toEqual(["e-home"]);
  });

  it("sums log_dropped and logs.dropped across edges when all readings are complete", () => {
    const chart: Pick<Chart, "step_s" | "series"> = {
      step_s: 300,
      series: [
        {
          name: "core_rss",
          labels: {},
          edge: null,
          points: [
            [1_700_000_000, 64_000_000],
            [1_700_000_300, 64_000_000],
          ],
        },
        {
          name: "queries",
          labels: {},
          edge: "e-home",
          points: [
            [1_700_000_000, 12],
            [1_700_000_300, 15],
          ],
        },
        {
          name: "log_dropped",
          labels: { reason: "invalid" },
          edge: "e-home",
          points: [
            [1_700_000_000, 2],
            [1_700_000_300, 0],
          ],
        },
        {
          name: "logs.dropped",
          labels: { reason: "spool_full" },
          edge: "e-home",
          points: [
            [1_700_000_000, 0],
            [1_700_000_300, 5],
          ],
        },
      ],
    };
    const res = summarizeLogDelivery(chart, intervals, ["e-home"]);
    expect(res.gap).toBeUndefined();
    expect(res.lost).toBe(7);
    expect(res.lines).toHaveLength(2);
  });

  it("does not report false gaps before an edge existed, for never-seen edges, or after an edge was deleted", () => {
    const three = [
      { time: 1_700_000_000_000, end: 1_700_000_300_000 },
      { time: 1_700_000_300_000, end: 1_700_000_600_000 },
      { time: 1_700_000_600_000, end: 1_700_000_900_000 },
    ];
    const chart: Pick<Chart, "step_s" | "series"> = {
      step_s: 300,
      series: [
        {
          name: "core_rss",
          labels: {},
          edge: null,
          points: [
            [1_700_000_000, 64_000_000],
            [1_700_000_300, 64_000_000],
            [1_700_000_600, 64_000_000],
          ],
        },
        {
          name: "queries",
          labels: {},
          edge: "e-new",
          points: [
            [1_700_000_300, 4],
            [1_700_000_600, 8],
          ],
        },
        {
          name: "queries",
          labels: {},
          edge: "e-deleted",
          points: [
            [1_700_000_000, 9],
            [1_700_000_300, 7],
          ],
        },
        {
          name: "log_dropped",
          labels: { reason: "too_old" },
          edge: "e-new",
          points: [[1_700_000_600, 3]],
        },
      ],
    };

    const res = summarizeLogDelivery(chart, three, [
      {
        id: "e-new",
        createdAt: new Date(1_700_000_300_000).toISOString(),
        lastSeen: new Date(1_700_000_900_000).toISOString(),
      },
      { id: "e-never", createdAt: new Date(1_700_000_000_000).toISOString(), lastSeen: null },
    ]);
    expect(res.gap).toBeUndefined();
    expect(res.lost).toBe(3);
    expect(res.missingEdgeIds).toEqual([]);
  });

  it("never accepts a drop line as Core presence when core_rss and core_disk_used are absent", () => {
    const chart: Pick<Chart, "step_s" | "series"> = {
      step_s: 300,
      series: [
        {
          name: "logs.dropped",
          labels: { reason: "spool_full" },
          edge: "e-home",
          points: [
            [1_700_000_000, 0],
            [1_700_000_300, 0],
          ],
        },
        {
          name: "queries",
          labels: {},
          edge: "e-home",
          points: [
            [1_700_000_000, 10],
            [1_700_000_300, 12],
          ],
        },
      ],
    };
    const res = summarizeLogDelivery(chart, intervals, ["e-home"]);
    expect(res.gap).toBe("Data unavailable");
    expect(res.lost).toBeNull();
  });

  it("accepts core_disk_used as Core presence fallback when core_rss is absent", () => {
    const chart: Pick<Chart, "step_s" | "series"> = {
      step_s: 300,
      series: [
        {
          name: "core_disk_used",
          labels: {},
          edge: null,
          points: [
            [1_700_000_000, 1024],
            [1_700_000_300, 1024],
          ],
        },
        {
          name: "queries",
          labels: {},
          edge: "e-home",
          points: [
            [1_700_000_000, 10],
            [1_700_000_300, 12],
          ],
        },
      ],
    };
    const res = summarizeLogDelivery(chart, intervals, ["e-home"]);
    expect(res.gap).toBeUndefined();
    expect(res.lost).toBe(0);
  });

  it("marks truncated chart responses (range.complete === false) as Incomplete data instead of reporting zero losses", () => {
    const baseSeries: Chart["series"] = [
      {
        name: "core_rss",
        labels: {},
        edge: null,
        points: [
          [1_700_000_000, 64_000_000],
          [1_700_000_300, 64_000_000],
        ],
      },
      {
        name: "queries",
        labels: {},
        edge: "e-home",
        points: [
          [1_700_000_000, 10],
          [1_700_000_300, 12],
        ],
      },
    ];

    const truncatedNoDrops = summarizeLogDelivery(
      {
        step_s: 300,
        series: baseSeries,
        range: { complete: false, incomplete_reason: "series_limit" },
      },
      intervals,
      ["e-home"],
    );
    expect(truncatedNoDrops.gap).toBe("Incomplete data");
    expect(truncatedNoDrops.lost).toBeNull();

    const truncatedWithDrops = summarizeLogDelivery(
      {
        step_s: 300,
        series: [
          ...baseSeries,
          {
            name: "log_dropped",
            labels: { reason: "invalid" },
            edge: "e-home",
            points: [
              [1_700_000_000, 2],
              [1_700_000_300, 1],
            ],
          },
        ],
        range: { complete: false, incomplete_reason: "series_limit" },
      },
      intervals,
      ["e-home"],
    );
    expect(truncatedWithDrops.gap).toBe("Incomplete data");
    expect(truncatedWithDrops.lost).toBeNull();

    // Still reports "Data unavailable" when no complete intervals exist at all.
    const truncatedUnavailable = summarizeLogDelivery(
      {
        step_s: 300,
        series: [],
        range: { complete: false, incomplete_reason: "series_limit" },
      },
      intervals,
      ["e-home"],
    );
    expect(truncatedUnavailable.gap).toBe("Data unavailable");
    expect(truncatedUnavailable.lost).toBeNull();
  });

  it("tells a reading missing within a day from one missing at its end, for Core and for a gateway", () => {
    const step = 3600;
    const start = Date.parse("2026-12-18T12:00:00Z") / 1000;
    const times = Array.from({ length: 24 }, (_, i) => start + i * step);
    const day = times.map((t) => ({ time: t * 1000, end: (t + step) * 1000 }));
    const summary = (core: number[], gateway: number[]) =>
      summarizeLogDelivery(
        {
          step_s: step,
          series: [
            { name: "core_rss", labels: {}, edge: null, points: core.map((t) => [t, 1]) },
            { name: "queries", labels: {}, edge: "e-home", points: gateway.map((t) => [t, 1]) },
            { name: "log_dropped", labels: {}, edge: null, points: core.map((t) => [t, 1]) },
            { name: "logs.dropped", labels: {}, edge: "e-home", points: gateway.map((t) => [t, 2]) },
          ],
        },
        day,
        ["e-home"],
      );
    const without = (i: number) => times.filter((_, k) => k !== i);

    expect(summary(times, times)).toMatchObject({ gap: undefined, lost: 72 });
    for (const [core, gateway] of [
      [without(5), times],
      [times, without(5)],
    ] as const) {
      expect(summary(core, gateway)).toMatchObject({ gap: "Incomplete data", lost: null });
    }
    for (const [core, gateway] of [
      [without(23), times],
      [times, without(23)],
    ] as const) {
      expect(summary(core, gateway)).toMatchObject({ gap: "Stale data", lost: null });
    }
    expect(summary([], []).gap).toBe("Data unavailable");
  });

  it("judges completeness at the end of the requested range, not at a step that ends after it", () => {
    const step = 900;
    // Asked just before 09:00, drawn just after: the step to 09:00 isn't in the answer.
    const to = Date.parse("2026-12-19T08:59:50Z");
    const drawn = Date.parse("2026-12-19T09:00:10Z");
    const from = to - 86_400_000;
    const lastEnd = Date.parse("2026-12-19T08:45:00Z") / 1000;
    const times = Array.from({ length: 96 }, (_, i) => lastEnd - 86_400 + i * step);
    const gap = (read: number[]) => {
      const chart = makeChart(
        step,
        [
          { name: "core_rss", labels: {}, edge: null, points: times.map((t) => [t, 1]) },
          { name: "queries", labels: {}, edge: "e-home", points: [...times, lastEnd].map((t) => [t, read.includes(t) ? 1 : null]) },
        ],
      );
      chart.range = { ...chart.range, from: new Date(from).toISOString(), to: new Date(to).toISOString() };
      return summarizeLogDelivery(chart, chartIntervals(chart, { from, to: drawn }, { completedOnly: true, now: drawn }), ["e-home"]).gap;
    };
    expect(gap(times)).toBeUndefined();
    // The step to 08:45 did end in the range.
    expect(gap(times.slice(0, -1))).toBe("Stale data");
  });
});
