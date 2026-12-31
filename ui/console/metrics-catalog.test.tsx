// Verifies Core's OpenAPI MetricSeries catalog, per-surface chart series ownership for SystemStatus
// and EdgePerformance, rendered telemetry views, and family-level disposition accounting.
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import doc from "../src/api/openapi.json";
import { preset, session } from "./model";
import { EdgePerformance } from "./performance";
import { SystemStatus } from "./status";

interface Catalog {
  enum: string[];
  "x-picket-series": Record<string, { kind: string; labels: string[]; family: string }>;
}

const CATALOG = (doc as unknown as { components: { schemas: { MetricSeries: Catalog } } }).components.schemas.MetricSeries;
const KNOWN = new Set(CATALOG.enum);
const stripPercentile = (name: string) => name.replace(/\.(p50|p99)$/, "");

const CORE_STATUS_SERIES = new Set([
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
  "queries",
]);

const EDGE_PERFORMANCE_SERIES = new Set([
  "cache_hits",
  "cache_misses",
  "latency_us.p50",
  "latency_us.p99",
  "host_cpu_busy_ratio",
  "host_cpu_count",
  "host_mem_size",
  "mem_available",
  "cpu_ms.edge",
  "cpu_ms.helper",
  "rss",
  "cgroup_mem.helper_rss",
  "cgroup_mem_limit",
]);

// Exact non-console MetricSeries names (live-deferred #1005 / Prometheus-only / retired chart walls).
// Any new or removed OpenAPI MetricSeries fails the catalog test until classified explicitly.
const ACCOUNTED_NON_CONSOLE_SERIES = new Set([
  // DNS volume / decisions / transport (Overview & live telemetry #1005)
  "by_decision.allow", "by_decision.block", "by_decision.rewrite",
  "by_decision.refused", "by_decision.servfail", "rejected", "refused",
  "stale_served", "panics", "queries_by_transport",
  // Upstreams & firewall (Upstreams / Gateway details #997/#999/#1005)
  "fw_ack_late", "fw_servfail", "fw.entries", "fw.max", "fw.rejects", "fw.mon_rejects",
  "fw_repairs", "fw_drift", "activations_failed", "tls_refused_unlogged", "convergence_lag_s",
  "upstream.queries", "upstream.hedges", "upstream.rtt_ms", "upstream.errors",
  "upstream.invalid", "upstream.scrubbed",
  "core_upstream_queries", "core_upstream_errors", "core_upstream_rtt_ms",
  // Lookup providers & rechecks (#1000/#1005)
  "lookups.calls", "lookups.call_ms", "lookups.timeouts", "lookups.late", "lookups.errors",
  "lookups.rejected", "lookups.refused", "lookups.auth_errors", "lookups.breaker_open", "lookups.paused",
  "lookups.cache_hits", "lookups.set_hits", "lookups.cache_misses", "lookups.evictions", "lookups.entries",
  "lookups.bytes", "lookups.inflight", "lookup_calls", "lookup_timeouts", "lookup_errors",
  "lookup_rejected", "lookup_refused", "lookup_auth_errors", "lookup_cache_hits", "lookup_cache_misses",
  "lookup_verdicts", "lookup_dropped", "lookup_queue",
  "lookup_breaker_open", "lookup_paused", "rechecks", "recheck_blocks", "lookup_call_ms",
  // Cold storage, spool, bundle RAM & edge disk/cgroup/swap (Prometheus / retired walls)
  "cold.blocks", "cold.unchecked", "cold.page_reads", "cold.slow", "spool.bytes", "spool.oldest_ts",
  "bundle_mem", "cgroup_mem.unit", "disk.data_dir.used", "disk.data_dir.free",
  "disk.ssd_dir.used", "disk.ssd_dir.free", "disk.data_dir.size", "disk.data_dir.reserved",
  "disk.ssd_dir.size", "disk.ssd_dir.reserved", "disk.data_dir.floor", "disk.ssd_dir.floor",
  "disk.ssd_dir.parts", "host_swap_size", "host_swap_used", "host_zram_mem_used",
  "cgroup_cpu_throttled_ms",
  // Core ingest, queues, verdict sets, evidence, DNSSEC, crosscheck & Core swap/storage (#1001/#1002/#1004/#1005)
  "log_records", "log_answer_missing", "log_checks", "feed_checks", "feed_records_added",
  "feed_records_deleted", "feed_records", "feed_parse_errors", "feed_held_runs",
  "queue_dropped", "verdict_set_deltas", "verdict_set_bases", "verdict_set_records",
  "verdict_set_overlay_bytes", "feed_hits", "trial_would_block", "retro_hits",
  "wire_mismatch", "cold_missed_blocks", "attribution_self_checks", "evidence_bytes",
  "analysis_skipped", "dnssec_results", "dnssec_fallback", "dnssec_answers",
  "dnssec_coverage", "dnssec_dropped", "crosscheck", "core_host_swap_size",
  "core_host_swap_used", "core_host_zram_mem_used",
  "store_bytes", "core_db_maintenance", "job_ms",
]);

afterEach(() => {
  cleanup();
});

describe("Core MetricSeries catalog and console telemetry rendering", () => {
  it("carries complete x-picket-series metadata and accounts for every OpenAPI MetricSeries entry", () => {
    expect(CATALOG.enum.length).toBeGreaterThan(100);
    const consoleSeries = new Set([...CORE_STATUS_SERIES, ...EDGE_PERFORMANCE_SERIES].map(stripPercentile));
    const unaccounted: string[] = [];

    for (const s of CATALOG.enum) {
      const meta = CATALOG["x-picket-series"][s];
      expect(meta, `missing x-picket-series metadata for ${s}`).toBeDefined();
      expect(meta!.family, s).toMatch(/^picket_/);
      expect(Array.isArray(meta!.labels), s).toBe(true);
      if (!consoleSeries.has(s) && !ACCOUNTED_NON_CONSOLE_SERIES.has(s)) {
        unaccounted.push(s);
      }
    }
    expect(unaccounted).toEqual([]);
    const staleOrOverlapping = [...ACCOUNTED_NON_CONSOLE_SERIES].filter((s) => !KNOWN.has(s) || consoleSeries.has(s));
    expect(staleOrOverlapping).toEqual([]);
    expect(CATALOG["x-picket-series"]["lookup_call_ms"]).toEqual({
      kind: "corehistogram",
      labels: ["provider"],
      family: "picket_lookup_call_ms",
    });
  });

  it("owns exact OpenAPI MetricSeries sets per telemetry surface (SystemStatus vs EdgePerformance)", () => {
    const demo = session();
    const data = demo.read();
    expect(data.edges.length).toBeGreaterThan(0);

    const statusChart = demo.systemStatus().chart;
    expect(statusChart.step_s).toBeGreaterThan(0);
    const statusNames = new Set(statusChart.series.map((s) => s.name));
    expect(statusNames).toEqual(CORE_STATUS_SERIES);
    for (const line of statusChart.series) {
      expect(KNOWN.has(stripPercentile(line.name)), `unknown status series: ${line.name}`).toBe(true);
      expect(line.points.length, `empty status series: ${line.name}`).toBeGreaterThan(0);
    }

    const edgeChart = demo.performance(data.edges[0]!.id, preset(24));
    expect(edgeChart.step_s).toBeGreaterThan(0);
    const edgeNames = new Set(edgeChart.series.map((s) => s.name));
    expect(edgeNames).toEqual(EDGE_PERFORMANCE_SERIES);
    for (const line of edgeChart.series) {
      expect(KNOWN.has(stripPercentile(line.name)), `unknown edge series: ${line.name}`).toBe(true);
      expect(line.points.length, `empty edge series: ${line.name}`).toBeGreaterThan(0);
    }
  });

  it("renders SystemStatus and EdgePerformance metrics including Median/p99 latency toggle and resource breakdowns", () => {
    const demo = session();
    const data = demo.read();

    const statusRender = render(<SystemStatus demo={demo} data={data} range={preset(24)} onRangeChange={() => {}} />);
    expect(screen.getByText("Background jobs")).toBeInTheDocument();
    expect(screen.getByText("Storage")).toBeInTheDocument();
    expect(screen.getByText("CPU")).toBeInTheDocument();
    expect(screen.getByText("Memory")).toBeInTheDocument();
    expect(screen.getByText("Disk used")).toBeInTheDocument();
    expect(screen.getByText(/Query log delivery/i)).toBeInTheDocument();
    statusRender.unmount();

    const onlineEdge = data.edges.find((e) => e.lastSeen);
    expect(onlineEdge).toBeDefined();
    render(<EdgePerformance edge={onlineEdge!} demo={demo} range={preset(24)} />);
    expect(screen.getByText("Cache hit rate")).toBeInTheDocument();
    expect(screen.getByText("DNS latency")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Picket Edge" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Firewall helper" })).toBeInTheDocument();

    const medianBtn = screen.getByRole("button", { name: "Median" });
    const p99Btn = screen.getByRole("button", { name: "99th percentile" });
    expect(medianBtn).toHaveAttribute("aria-pressed", "true");
    expect(p99Btn).toHaveAttribute("aria-pressed", "false");
    const medianReading = screen.getByText(/Last reading ·.*ms/).textContent;
    fireEvent.click(p99Btn);
    expect(p99Btn).toHaveAttribute("aria-pressed", "true");
    const p99Reading = screen.getByText(/Last reading ·.*ms/).textContent;
    expect(p99Reading).toMatch(/ms/);
    expect(p99Reading).not.toBe(medianReading);
  });
});
