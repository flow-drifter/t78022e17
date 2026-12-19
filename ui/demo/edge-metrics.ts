const MIB = 1024 * 1024;

/**
 * An edge's own measurements in their real units. The rest of the demo draws every series as a
 * small wave (`v`, about 0 to 12); here each named series gets the size it has on an edge, so
 * memory is in bytes, a counter in its step's units and the limits sit where they would.
 */
const FW_MAXELEM = 262_144;

const EDGE_SERIES: Record<string, (v: number, t: number, step: number) => number> = {
  "cgroup_mem.unit": (v) => Math.round((300 + v * 9) * MIB),
  rss: (v) => Math.round((210 + v * 7) * MIB),
  bundle_mem: (v) => Math.round((96 + v) * MIB),
  "cgroup_mem.helper_rss": (v) => Math.round((14 + v * 0.4) * MIB),
  mem_available: (v) => Math.round((1_450 - v * 25) * MIB),
  "cpu_ms.edge": (v, _t, step) => Math.round(step * 1000 * (0.015 + v * 0.008)),
  "cpu_ms.helper": (v, _t, step) => Math.round(step * 1000 * (0.002 + v * 0.0008)),
  "spool.bytes": (v) => Math.round(v * 48 * 1024),
  "spool.oldest_ts": (v, t) => t - Math.round(4 + v * 2),
  "disk.data_dir.used": (v) => Math.round((420 + v) * MIB),
  "disk.data_dir.free": (v) => Math.round((5_300 - v) * MIB),
  "disk.ssd_dir.used": (v) => Math.round((2_100 + v * 3) * MIB),
  "disk.ssd_dir.free": (v) => Math.round((112_000 - v * 3) * MIB),
  "disk.data_dir.size": () => 6_144 * MIB,
  "disk.data_dir.reserved": () => 308 * MIB,
  "disk.data_dir.floor": () => 512 * MIB,
  "disk.ssd_dir.size": () => 120_000 * MIB,
  "disk.ssd_dir.reserved": () => 5_900 * MIB,
  "disk.ssd_dir.floor": () => 2_048 * MIB,
  host_mem_size: () => 3_000_000_000,
  cgroup_mem_limit: () => 768 * MIB,
  host_zram_mem_used: (v) => Math.round((28 + v) * MIB),
  host_cpu_busy_ratio: (v) => Math.round((0.08 + v * 0.02) * 1000) / 1000,
  host_cpu_count: () => 4,
  cgroup_cpu_throttled_ms: (v) => (v > 9 ? Math.round(v * 6) : 0),
  tls_refused_unlogged: (v) => (v > 9 ? 1 : 0),
  panics: () => 0,
  fw_repairs: (v) => (v > 10 ? 1 : 0),
};

/** The series an edge splits by a label, with its values' lines, each sized as above. */
const SPLIT_SERIES: Record<string, { label: string; lines: Record<string, (v: number) => number> }> = {
  "fw.entries": { label: "set", lines: { picket4: (v) => Math.round(9_000 + v * 1_400), picket6: (v) => Math.round(2_500 + v * 400), "picket-g4": () => 0, "picket-g6": () => 0 } },
  "fw.max": { label: "set", lines: { picket4: () => FW_MAXELEM, picket6: () => FW_MAXELEM, "picket-g4": () => FW_MAXELEM, "picket-g6": () => FW_MAXELEM } },
  convergence_lag_s: { label: "kind", lines: { config: (v) => Math.round((2 + v * 0.5) * 10) / 10, bundle: (v) => Math.round((5 + v * 0.7) * 10) / 10, verdict_set: (v) => Math.round((1 + v * 0.2) * 10) / 10 } },
  activations_failed: { label: "kind", lines: { config: () => 0, bundle: () => 0 } },
  fw_drift: { label: "kind", lines: { missing: () => 0, unknown: () => 0, longer: () => 0 } },
  fw_servfail: { label: "cause", lines: { ack_timeout: (v) => (v > 10 ? 1 : 0), set_full: () => 0 } },
  host_swap_used: { label: "backing", lines: { disk: (v) => Math.round((6 + v) * MIB), zram: (v) => Math.round((90 + v * 4) * MIB) } },
  host_swap_size: { label: "backing", lines: { disk: () => 512 * MIB, zram: () => 1_024 * MIB } },
  "disk.ssd_dir.parts": { label: "part", lines: { bundles: (v) => Math.round((1_950 + v * 2) * MIB), spool: (v) => Math.round(v * 48 * 1024), verdicts: () => 2 * MIB, logs: (v) => Math.round((140 + v) * MIB) } },
};

export function edgeMetrics(body: {
  step_s: number;
  series: { name: string; labels: Record<string, string>; points: [number, number | null][] }[];
  range?: unknown;
  boundaries?: unknown[];
  scopes?: Record<string, string>;
  stale_after_s?: Record<string, number>;
}) {
  return {
    ...body,
    series: body.series.flatMap((l) => {
      const split = SPLIT_SERIES[l.name];
      if (split) {
        return Object.entries(split.lines).map(([value, f]) => ({
          ...l,
          labels: { ...l.labels, [split.label]: value },
          points: l.points.map(([t, v]): [number, number | null] => [t, v === null ? null : f(v)]),
        }));
      }
      const f = EDGE_SERIES[l.name];
      return f
        ? {
            ...l,
            points: l.points.map(([t, v]): [number, number | null] => [
              t,
              v === null ? null : f(v, t, body.step_s),
            ]),
          }
        : l;
    }),
  };
}
