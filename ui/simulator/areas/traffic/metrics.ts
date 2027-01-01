// The series of Core's charts. Those about DNS are counted from the queries, so that they agree with the log. The
// others are made up, in the sizes they have on a small server and on a gateway.
import type { ChartLine } from "../../../src/api/types";
import type { Core } from "../../core";
import { seedOf } from "../../ids";
import { Refusal, type Call, type Schemas } from "../../routes";
import { DAY, HOUR, rangeOf, rangeUsed } from "../../time";
import { PLUGIN } from "../../world";
import type { Query } from "./queries";
import { isCached } from "./record";
import { queueRows } from "./queues";
import { alertKinds, CORE_DISK } from "../alerts/catalogue";
import { metricsFrom } from "./retention";
import { load, Steps, wander } from "./steps";

type Name = Schemas["MetricSeries"];
type Make = (s: Steps, name: string) => ChartLine[];

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;
const PLUGIN_MEMORY = 512 * MIB;
const FIREWALL_SET = 262_144;

/** A count of each gateway's queries. */
const counted = (test: (q: Query) => boolean): Make => (s, name) => {
  const { of } = s.tally((q) => (test(q) ? [q.edge] : []));
  return s.ofGateways(name, {}, of);
};

/** A count by another label: of each of `all`, or of the values that occur. */
const countedBy = (label: string, valuesOf: (q: Query) => readonly string[], all?: (core: Core) => readonly string[]): Make => (s, name) => {
  const { of, keys } = s.tally((q) => valuesOf(q).map((value) => `${q.edge} ${value}`));
  const values = all?.(s.core) ?? [...new Set(keys.map((k) => k.slice(k.indexOf(" ") + 1)))];
  return values.flatMap((value) => s.ofGateways(name, { [label]: value }, (edge, i) => of(`${edge} ${value}`, i)));
};

type Shape = (at: number, stepS: number, seed: string) => number;
/** A level that wanders around `base`. */
const level = (base: number, by: number): Shape => (at, _step, seed) => Math.round(base * (1 + by * wander(seed, at)));
/** A count of so many an hour, more while the house is busy. */
const hourly = (count: number, by = 0.3): Shape => (at, stepS, seed) => Math.round(count * (stepS / 3600) * (0.4 + load(at)) * (1 + by * wander(seed, at)));
/** Grows a little from day to day. */
const growing = (base: number, perDay: number): Shape => (at, _step, seed) => Math.round(base + perDay * ((at / DAY) % 60) + base * 0.002 * wander(seed, at));
/** Once in so many hours. */
const seldom = (hours: number): Shape => (at, stepS, seed) => {
  const first = (seedOf(seed) % hours) * HOUR;
  const times = (t: number) => Math.floor((t - first) / (hours * HOUR));
  return times(at + stepS * 1000) - times(at);
};
const zero: Shape = () => 0;
const ratio = (base: number): Shape => (at, _step, seed) => Math.round(base * (0.5 + load(at)) * (1 + 0.3 * wander(seed, at)) * 1000) / 1000;

/** What Core measures of itself: one line, or one for each value of a label. */
const core = (shape: Shape): Make => (s, name) => [s.ofCore(name, {}, (at) => shape(at, s.stepS, name))];
const coreBy = (label: string, shapes: Record<string, Shape>, more: Record<string, string> = {}): Make => (s, name) =>
  Object.entries(shapes).map(([value, shape]) => s.ofCore(name, { [label]: value, ...more }, (at) => shape(at, s.stepS, name + value)));
/** What each gateway measures of itself. */
const gateway = (shape: Shape, together: "sum" | "mean" = "sum"): Make => (s, name) =>
  s.ofGateways(name, {}, (edge, i) => shape(s.at(i), s.stepS, name + edge), together);
const gatewayBy = (label: string, shapes: Record<string, Shape>): Make => (s, name) =>
  Object.entries(shapes).flatMap(([value, shape]) => s.ofGateways(name, { [label]: value }, (edge, i) => shape(s.at(i), s.stepS, name + value + edge)));

/** One line for each entity that Core measures: a feed or a lookup provider. */
const each = (label: string, idsOf: (core: Core) => readonly string[], shape: Shape, more: Record<string, string> = {}): Make => (s, name) =>
  idsOf(s.core).map((id) => s.ofCore(name, { [label]: id, ...more }, (at) => shape(at, s.stepS, name + id)));
const eachOnGateways = (idsOf: (core: Core) => readonly string[], label: string, shape: Shape): Make => (s, name) =>
  idsOf(s.core).flatMap((id) => s.ofGateways(name, { [label]: id }, (edge, i) => shape(s.at(i), s.stepS, name + id + edge)));

const feeds = (c: Core) => c.config.feeds.ids();
const downloaded = (c: Core) => c.config.feeds.list().filter((f) => f.provider && f.enabled !== false).map((f) => f.id ?? "");
const providers = (c: Core) => c.config["lookup-providers"].ids();
const bundles = (c: Core) => c.config.bundles.ids();

const TYPES = ["dns", "ip"] as const;
const acceptedRuns = (c: Core, feed: string) =>
  c.areas.lists.state.feed(feed).runs.flatMap((r) => (r.status === "accepted" && r.confirmed_at ? [{ ...r, at: Date.parse(r.confirmed_at) }] : []));
/** What the updates of each feed changed: those that its page lists. */
const changes = (what: "added" | "removed"): Make => (s, name) => downloaded(s.core).flatMap((feed) => {
  const runs = acceptedRuns(s.core, feed);
  return TYPES.filter((type) => type === "dns" || runs.some((r) => r[what][type])).map((type) => {
    const sums = s.sums(runs.map((r) => ({ at: r.at, n: r[what][type] ?? 0 })));
    return s.line(name, { feed, type }, null, (i) => (s.measured(i) ? (sums[i] ?? 0) : null));
  });
});
/** How much each feed holds, as far back as its updates are kept. */
const held: Make = (s, name) => feeds(s.core).map((feed) => {
  const runs = acceptedRuns(s.core, feed).reverse();
  let n = 0;
  return s.line(name, { feed, type: "dns" }, null, (i) => {
    while (n + 1 < runs.length && (runs[n + 1]?.at ?? Infinity) < s.at(i + 1)) n += 1;
    return s.measured(i) ? (runs[n]?.total.dns ?? 0) : null;
  });
});

/** The checks that a gateway makes while the query waits, or Core makes after the answer. */
const checks = (waited: boolean, test: (c: Query["checks"][number]) => boolean) => (q: Query) => q.checks.filter((c) => c.waited === waited && test(c)).map((c) => c.provider);
const onGateway = (test: (c: Query["checks"][number]) => boolean) => countedBy("provider", checks(true, test), providers);
/** Core's own calls are of all gateways' queries together. */
const onCore = (test: (c: Query["checks"][number]) => boolean, labels: Record<string, string> = {}): Make => (s, name) => {
  const { of } = s.tally(checks(false, test));
  return providers(s.core).map((provider) => s.line(name, { provider, ...labels }, null, (i) => (s.measured(i) ? of(provider, i) : null)));
};

/** The time of a gateway's calls to each lookup provider, in the steps that have any. */
const lookupTime = (usual: number): Make => (s, name) => {
  const { of } = s.tally((q) => checks(true, () => true)(q).map((provider) => `${q.edge} ${provider}`));
  return providers(s.core).flatMap((provider) => s.ofGateways(name, { provider }, (edge, i) =>
    (of(`${edge} ${provider}`, i) > 0 ? level(usual, 0.2)(s.at(i), s.stepS, name + provider + edge) : null), "mean"));
};

/** A time that only steps with a query have. */
const latency = (usual: number): Make => (s, name) => {
  const { of } = s.tally((q) => [q.edge]);
  return s.ofGateways(name, {}, (edge, i) => (of(edge, i) > 0 ? level(usual, 0.35)(s.at(i), s.stepS, name + edge) : null), "mean");
};
const upstreamTime = (usual: number): Make => (s, name) => {
  const { of, keys } = s.tally(asked((q) => !q.failed));
  return [...new Set(keys)].flatMap((upstream) =>
    s.ofGateways(name, { upstream }, (edge, i) => (of(upstream, i) > 0 ? level(usual, 0.2)(s.at(i), s.stepS, name + upstream + edge) : null), "mean"));
};
const asked = (test: (q: Query) => boolean) => (q: Query) => (q.answerer && !isCached(q) && test(q) ? [q.answerer.upstream] : []);

const feedHits: Make = (s, name) => {
  const { of } = s.tally((q) => (q.rule ? [q.rule.feed] : []));
  return feeds(s.core).map((feed) => s.line(name, { feed, role: "decisive" }, null, (i) => (s.measured(i) ? of(feed, i) : null)));
};
const wouldBlock: Make = (s, name) => {
  const { of, keys } = s.tally((q) => q.trials.map((t) => `${q.edge} ${q.access.profile} ${t.bundle}`));
  const pairs = [...new Set(keys.map((k) => k.slice(k.indexOf(" ") + 1)))];
  return pairs.flatMap((pair) => {
    const [profile = "", bundle = ""] = pair.split(" ");
    return s.ofGateways(name, { profile, bundle }, (edge, i) => of(`${edge} ${pair}`, i));
  });
};
const queueDepth: Make = (s, name) => queueRows(s.core).filter((r) => r.lane === "light" || r.id === "heavy")
  .map((r) => s.ofCore(name, { queue: r.id }, (at) => Math.max(0, level(r.ready + r.in_flight, 0.8)(at, s.stepS, r.id))));
const dnssecResults: Make = (s, name) => ["secure", "insecure", "bogus", "indeterminate"].map((outcome) => {
  const sums = s.sums(s.core.areas.alerts.dnssecResults().filter((r) => r.outcome === outcome).map((r) => ({ at: Date.parse(r.at), n: 1 })));
  return s.line(name, { outcome }, null, (i) => (s.measured(i) ? (sums[i] ?? 0) : null));
});

/** A plugin for feeds runs for seconds every few hours, one for lookups stays. */
const plugins = (example: number, reputation: number): Make => (s, name) => {
  if (s.core.sample === "new") return [];
  const memory = name === "plugin_mem";
  // Without a process there is no memory to measure.
  const idle = memory ? null : 0;
  return [
    s.ofCore(name, { module: PLUGIN.example }, (at) => (seldom(3)(at, s.stepS, PLUGIN.example) > 0 ? example : idle)),
    s.ofCore(name, { module: PLUGIN.reputation }, (at) => (memory ? level(reputation, 0.1) : hourly(reputation))(at, s.stepS, PLUGIN.reputation)),
  ];
};

const cpu = (perS: number): Shape => (at, stepS, seed) => Math.round(perS * stepS * (0.5 + load(at)) * (1 + 0.4 * wander(seed, at)));
const decided = (decision: Query["decision"]) => counted((q) => q.decision === decision);
const backing = (disk: number, zram: number, by = 0) => ({ disk: level(disk * MIB, by), zram: level(zram * MIB, by) });
const parts = (sizes: Record<string, number>) => Object.fromEntries(Object.entries(sizes).map(([part, mib]) => [part, level(mib * MIB, 0.02)]));
const fixed = (value: number) => level(value, 0);

const SERIES: Record<Name, Make> = {
  queries: counted(() => true),
  "by_decision.allow": decided("allow"),
  "by_decision.block": decided("block"),
  "by_decision.rewrite": decided("rewrite"),
  "by_decision.refused": decided("refused"),
  "by_decision.servfail": decided("servfail"),
  refused: decided("refused"),
  cache_hits: counted((q) => q.answerer !== undefined && isCached(q)),
  cache_misses: counted((q) => q.answerer !== undefined && !isCached(q)),
  stale_served: counted((q) => q.rare === "stale"),
  log_records: counted((q) => q.logged),
  log_checks: counted((q) => !q.logged),
  log_answer_missing: counted((q) => q.rare === "missing"),
  dnssec_answers: counted((q) => q.fetched === q.at),
  queries_by_transport: countedBy("transport", (q) => [q.listener], () => ["dns", "dot", "doh"]),
  fw_servfail: countedBy("cause", (q) => (q.rare === "firewall" ? ["ack_timeout"] : []), () => ["ack_timeout", "set_full"]),
  wire_mismatch: countedBy("kind", (q) => (q.rare === "wire" ? ["answers"] : []), () => ["answers", "cname", "targets"]),
  latency_us: latency(900),
  "upstream.queries": countedBy("upstream", asked(() => true)),
  "upstream.errors": countedBy("upstream", asked((q) => q.failed === "timeout")),
  "upstream.hedges": countedBy("upstream", asked((q) => q.ms > 50)),
  "upstream.rtt_ms": upstreamTime(16),
  "upstream.invalid": countedBy("upstream", () => []),
  "upstream.scrubbed": countedBy("upstream", () => []),
  "lookups.calls": onGateway((c) => !c.cached),
  "lookups.cache_misses": onGateway((c) => !c.cached),
  "lookups.cache_hits": onGateway((c) => c.cached),
  "lookups.timeouts": onGateway((c) => c.verdict === "timeout"),
  "lookups.late": onGateway((c) => c.verdict === "timeout"),
  "lookups.call_ms": lookupTime(15),
  "lookups.entries": eachOnGateways(providers, "provider", level(640, 0.1)),
  "lookups.bytes": eachOnGateways(providers, "provider", level(92_000, 0.1)),
  ...(Object.fromEntries(["errors", "rejected", "refused", "auth_errors", "breaker_open", "paused", "set_hits", "evictions", "inflight"]
    .map((field) => [`lookups.${field}`, eachOnGateways(providers, "provider", zero)])) as Record<`lookups.${"errors" | "rejected" | "refused" | "auth_errors" | "breaker_open" | "paused" | "set_hits" | "evictions" | "inflight"}`, Make>),
  lookup_calls: onCore((c) => !c.cached),
  lookup_cache_misses: onCore((c) => !c.cached),
  lookup_cache_hits: onCore((c) => c.cached),
  lookup_timeouts: onCore((c) => c.verdict === "timeout"),
  lookup_verdicts: (s, name) => [...onCore((c) => c.verdict === "clean", { result: "clean" })(s, name), ...onCore((c) => c.verdict === "block", { result: "block" })(s, name)],
  lookup_call_ms: each("provider", providers, level(14, 0.2)),
  lookup_errors: each("provider", providers, zero),
  lookup_rejected: each("provider", providers, zero),
  lookup_refused: each("provider", providers, zero),
  lookup_auth_errors: each("provider", providers, zero),
  lookup_dropped: each("provider", providers, zero, { reason: "attempts" }),
  lookup_queue: each("provider", providers, zero),
  lookup_breaker_open: each("provider", providers, zero),
  lookup_paused: each("provider", providers, zero),
  rechecks: each("provider", providers, hourly(20), { result: "run" }),
  recheck_blocks: each("provider", providers, zero),
  verdict_set_deltas: each("provider", providers, hourly(8)),
  verdict_set_bases: each("provider", providers, seldom(24)),
  verdict_set_records: each("provider", providers, level(1_840, 0.02)),
  verdict_set_overlay_bytes: each("provider", providers, level(18_400, 0.1)),

  rejected: gateway(zero),
  panics: gateway(zero),
  fw_ack_late: gateway(seldom(30)),
  "cold.blocks": eachOnGateways(bundles, "bundle", zero),
  "cold.unchecked": countedBy("bundle", (q) => (q.rare === "cold" ? ["block-common"] : []), bundles),
  "cold.page_reads": eachOnGateways(bundles, "bundle", zero),
  "cold.slow": eachOnGateways(bundles, "bundle", zero),
  cold_missed_blocks: eachOnGateways(bundles, "bundle", zero),
  "spool.bytes": gateway(level(190_000, 0.8)),
  "spool.oldest_ts": (s, name) => s.ofGateways(name, {}, (edge, i) => Math.floor(s.at(i) / 1000) - level(6, 0.6)(s.at(i), s.stepS, edge), "mean"),
  "logs.dropped": gatewayBy("reason", { evicted: zero }),
  log_dropped: gatewayBy("reason", { store_failed: zero }),
  rss: gateway(level(250 * MIB, 0.08)),
  bundle_mem: gateway(level(102 * MIB, 0.03)),
  mem_available: gateway(level(1_320 * MIB, 0.06)),
  "cpu_ms.edge": gateway(cpu(38)),
  "cpu_ms.helper": gateway(cpu(5)),
  "cgroup_mem.unit": gateway(level(345 * MIB, 0.08)),
  "cgroup_mem.helper_rss": gateway(level(16 * MIB, 0.1)),
  "disk.data_dir.used": gateway(level(426 * MIB, 0.01)),
  "disk.data_dir.free": gateway(level(5_290 * MIB, 0.002)),
  "disk.data_dir.size": gateway(fixed(6_144 * MIB)),
  "disk.data_dir.reserved": gateway(fixed(308 * MIB)),
  "disk.data_dir.floor": gateway(fixed(512 * MIB)),
  "disk.ssd_dir.used": gateway(level(2_120 * MIB, 0.01)),
  "disk.ssd_dir.free": gateway(level(111_900 * MIB, 0.001)),
  "disk.ssd_dir.size": gateway(fixed(120_000 * MIB)),
  "disk.ssd_dir.reserved": gateway(fixed(5_900 * MIB)),
  "disk.ssd_dir.floor": gateway(fixed(2_048 * MIB)),
  "disk.ssd_dir.parts": gatewayBy("part", parts({ bundles: 1_960, spool: 1, verdicts: 2, logs: 146 })),
  host_mem_size: gateway(fixed(3_000_000_000)),
  host_swap_size: gatewayBy("backing", backing(512, 1_024)),
  host_swap_used: gatewayBy("backing", backing(9, 108, 0.1)),
  host_zram_mem_used: gateway(level(33 * MIB, 0.1)),
  host_cpu_busy_ratio: gateway(ratio(0.16), "mean"),
  host_cpu_count: gateway(fixed(4)),
  cgroup_mem_limit: gateway(fixed(810 * MIB)),
  cgroup_cpu_throttled_ms: gateway(zero),
  "fw.entries": gatewayBy("set", { picket4: level(15_200, 0.3), picket6: level(4_300, 0.3), "picket-g4": zero, "picket-g6": zero }),
  "fw.max": gatewayBy("set", { picket4: fixed(FIREWALL_SET), picket6: fixed(FIREWALL_SET), "picket-g4": fixed(FIREWALL_SET), "picket-g6": fixed(FIREWALL_SET) }),
  "fw.rejects": gateway(hourly(6)),
  "fw.mon_rejects": gateway(hourly(3)),
  activations_failed: gatewayBy("kind", { config: zero, bundle: zero }),
  fw_repairs: gateway(seldom(40)),
  tls_refused_unlogged: gateway(zero),
  fw_drift: gatewayBy("kind", { missing: zero, unknown: zero, longer: zero }),
  convergence_lag_s: gatewayBy("kind", { config: level(4, 0.4), bundle: level(8, 0.4), verdict_set: level(2, 0.4) }),
  trial_would_block: wouldBlock,
  attribution_self_checks: (s, name) => { const { of } = s.tally((q) => (q.rule ? [q.edge] : [])); return s.ofGateways(name, { result: "ok", reason: "" }, of); },
  dnssec_coverage: (s, name) => { const { of } = s.tally((q) => (q.fetched === q.at ? [q.edge] : [])); return s.ofGateways(name, { class: "secure", outcome: "" }, of); },

  feed_hits: feedHits,
  feed_checks: each("feed", downloaded, seldom(3), { result: "ok" }),
  feed_records_added: changes("added"),
  feed_records_deleted: changes("removed"),
  feed_records: held,
  feed_parse_errors: each("feed", downloaded, zero),
  feed_held_runs: each("feed", downloaded, zero),
  retro_hits: each("feed", downloaded, zero),

  core_rss: core(level(186 * MIB, 0.05)),
  core_cpu_ms: core(cpu(9)),
  plugin_mem: plugins(41 * MIB, 22 * MIB),
  plugin_cpu_ms: plugins(1_900, 2_500),
  core_disk_used: core(growing(2_300 * MIB, 6 * MIB)),
  core_disk_free: core((at, stepS, seed) => 41_400 * MIB - growing(0, 6 * MIB)(at, stepS, seed)),
  core_disk_size: core(fixed(CORE_DISK)),
  core_host_mem_size: core(fixed(8 * GIB)),
  core_host_mem_available: core(level(5_300 * MIB, 0.05)),
  core_host_swap_size: coreBy("backing", backing(2_048, 1_024)),
  core_host_swap_used: coreBy("backing", backing(4, 40, 0.1)),
  core_host_zram_mem_used: core(level(12 * MIB, 0.1)),
  core_host_cpu_busy_ratio: core(ratio(0.07)),
  core_host_cpu_count: core(fixed(4)),
  core_cgroup_mem_limit: core(fixed(2 * GIB)),
  db_bytes: coreBy("db", { core: growing(38 * MIB, 20_000), metrics: growing(410 * MIB, MIB), logs: growing(1_640 * MIB, 3 * MIB) }),
  store_bytes: coreBy("part", { ...parts({ segments: 310, downloads: 120, blobs: 260, key_sets: 45 }), staging: zero }),
  core_db_maintenance: coreBy("measure", { free_before: level(9 * MIB, 0.2), freed: level(3 * MIB, 0.5), free_after: level(6 * MIB, 0.05), reserve: fixed(6 * MIB), build_work: level(5 * MIB, 0.1), wal_before: level(4 * MIB, 0.4), wal_after: zero }),
  evidence_bytes: core(growing(44 * MIB, 90_000)),
  analysis_skipped: coreBy("work", { trial_pending: zero, metric_outbox: zero }),
  queue_depth: queueDepth,
  queue_dropped: coreBy("queue", { attribution: zero }, { reason: "full" }),
  job_ms: coreBy("kind", { feed_ingest: level(900, 0.2), bundle_build: level(2_400, 0.2) }),
  dnssec_results: dnssecResults,
  dnssec_fallback: core(hourly(3)),
  dnssec_dropped: coreBy("reason", { full: zero }),
  crosscheck: coreBy("check", { negative: hourly(4), sinkhole: hourly(1) }, { result: "ok" }),
  core_upstream_queries: coreBy("upstream", { "cloudflare--dot-v4a": hourly(40) }),
  core_upstream_errors: coreBy("upstream", { "cloudflare--dot-v4a": zero }),
  core_upstream_rtt_ms: coreBy("upstream", { "cloudflare--dot-v4a": level(15, 0.2) }),
};

/** Series that hold the times of many events, which a chart asks for as one of these. */
const TIMES = new Set<string>(["latency_us", "upstream.rtt_ms", "lookups.call_ms", "lookup_call_ms", "job_ms", "core_upstream_rtt_ms"] satisfies Name[]);
const SLOWEST = 12;
/** The label of a key in the middle of a name: `lookups.<provider>.calls`. */
const KEYED: Record<string, string> = { upstream: "upstream", lookups: "provider", cold: "bundle" };

const isName = (name: string): name is Name => Object.hasOwn(SERIES, name);

/** How often a gateway or Core called: what a histogram of times counts. */
function countsOf(s: Steps, base: Name, name: string): ChartLine[] {
  const counted: Partial<Record<Name, Name>> = { latency_us: "queries", "upstream.rtt_ms": "upstream.queries", "lookups.call_ms": "lookups.calls", lookup_call_ms: "lookup_calls" };
  return SERIES[counted[base] ?? base](s, name);
}

/** The median over a range: the middle of its steps' medians, each counted as often as something was timed. */
function medianOf(points: ChartLine["points"], counts: ChartLine["points"] = []): number | null {
  const timed = points.flatMap(([, ms], i) => {
    const calls = counts[i]?.[1] ?? 0;
    return typeof ms === "number" && calls > 0 ? [{ ms, calls }] : [];
  }).sort((a, b) => a.ms - b.ms);
  let left = timed.reduce((n, { calls }) => n + calls, 0) / 2;
  return timed.find(({ calls }) => (left -= calls) <= 0)?.ms ?? null;
}

function linesOf(s: Steps, requested: string): ChartLine[] {
  const [, base = requested, of] = /^(.*)\.(p50|p99|count)$/.exec(requested) ?? [];
  const [, family = "", key = "", field = ""] = isName(base) ? [] : (/^(upstream|lookups|cold)\.(.+)\.([a-z_]+)$/.exec(base) ?? []);
  const name = family ? `${family}.${field}` : base;
  if (!isName(name) || TIMES.has(name) !== (of !== undefined)) throw new Refusal(400, "bad_request", `unknown series "${requested}"`);
  const asked = (made: ChartLine[]) => (family ? made.filter((l) => l.labels[KEYED[family] ?? ""] === key) : made);
  if (of === "count") return asked(countsOf(s, name, requested));
  const lines = asked(SERIES[name](s, requested));
  if (of === undefined) return lines;
  const counts = asked(countsOf(s, name, requested));
  const times = of === "p99" ? SLOWEST : 1;
  return lines.map((l) => {
    const points = l.points.map(([t, v]): ChartLine["points"][number] => [t, typeof v === "number" ? v * times : null]);
    const counted = counts.find((c) => c.edge === l.edge && Object.entries(l.labels).every(([label, value]) => c.labels[label] === value));
    const overall = medianOf(points, counted?.points);
    return { ...l, points, ...(overall === null ? {} : { overall }) };
  });
}

/** The lines worth drawing beside a series: where Core raises an alert, and what there is at most. */
function boundariesOf(s: Steps, name: string): Schemas["Boundary"][] {
  const alerts = alertKinds(s.core).flatMap(({ kind, title, boundary, delay }): Schemas["Boundary"][] => {
    if (boundary?.series !== name || typeof boundary.value !== "number") return [];
    const other = boundary.direction === "below" ? "above" : "below";
    return [{
      series: name, kind: "alert_boundary", label: `${title} alert`, direction: boundary.direction, value: boundary.value, unit: boundary.unit, edge: null, alert_kind: kind,
      delay_s: delay.effective_s, recovers: typeof boundary.recovers_at !== "number" ? null : { direction: other, value: boundary.recovers_at }, source: boundary.source, as_of: "current",
    }];
  });
  const limit = (label: string, value: number, source: string, edge: string | null = null, unit = "bytes"): Schemas["Boundary"] =>
    ({ series: name, kind: "limit", label, direction: "above", value, unit, edge, alert_kind: null, delay_s: null, recovers: null, source, as_of: "current" });
  const ofCore: Record<string, [label: string, value: number, source: string]> = {
    core_disk_used: ["Disk size", CORE_DISK, "disk_size"], core_rss: ["Memory limit", 2 * GIB, "cgroup"],
    plugin_mem: ["Memory limit", PLUGIN_MEMORY, "plugin"], core_host_mem_available: ["Host memory", 8 * GIB, "host"],
  };
  const ofGateway: Record<string, [label: string, value: number, unit?: string]> = {
    "disk.data_dir.used": ["Disk size", 6_144 * MIB], "disk.ssd_dir.used": ["SSD size", 120_000 * MIB], mem_available: ["Host memory", 3_000_000_000],
    rss: ["Memory limit", 810 * MIB], "cgroup_mem.unit": ["Memory limit", 810 * MIB], "fw.entries": ["Firewall set size", FIREWALL_SET, "entries"],
  };
  const [own, theirs] = [ofCore[name], ofGateway[name]];
  return [
    ...alerts,
    ...(own ? [limit(...own)] : []),
    ...(theirs && s.apart ? s.edges.map((edge) => limit(theirs[0], theirs[1], "edge_report", edge, theirs[2])) : []),
  ];
}

const SCOPES: readonly (readonly [RegExp, string])[] = [
  [/^(rss|bundle_mem|cpu_ms\..*|cgroup_mem\.helper_rss|core_rss|core_cpu_ms|plugin_.*)$/, "process"],
  [/^(cgroup_.*|core_cgroup_.*)$/, "service"],
  [/^(mem_available|host_.*|core_host_.*)$/, "host"],
  [/^(disk\..*\.(free|size|reserved|floor)|core_disk_(free|size))$/, "filesystem"],
  [/^(disk\..*|core_disk_used|db_bytes|store_bytes)$/, "directory"],
];
/** What the gateways' heartbeats bring: everything up to the log's counts in Core's own list. */
const OF_HEARTBEATS = ["by_decision.", "cache_", "latency_us", "upstream.", "lookups.", "cold.", "spool.", "cpu_ms.", "cgroup_", "disk.", "host_", "fw."];
const ALSO_OF_HEARTBEATS = new Set(["queries", "rejected", "refused", "stale_served", "panics", "fw_ack_late", "fw_servfail", "logs.dropped", "rss", "bundle_mem", "mem_available"]);
const comesByHeartbeat = (name: string) => ALSO_OF_HEARTBEATS.has(name) || OF_HEARTBEATS.some((start) => name.startsWith(start));
const OFFLINE_AFTER_S = 90;
const MOST_SERIES = 32;

export function metrics(core: Core, { query, now }: Call<"GET /metrics">): Schemas["Chart"] {
  const range = rangeOf(query, now, metricsFrom(core));
  const asked = (query.series ?? "").split(",").filter(Boolean);
  if (asked.length === 0 || asked.length > MOST_SERIES) throw new Refusal(400, "bad_request", "1 to 32 series per chart");
  const steps = new Steps(core, range, query.edge);
  const scopes = asked.flatMap((name) => SCOPES.filter(([names]) => names.test(name)).slice(0, 1).map(([, scope]) => [name, scope]));
  return {
    step_s: range.stepS,
    series: asked.flatMap((name) => linesOf(steps, name)),
    range: rangeUsed(range, range.stepS),
    boundaries: asked.flatMap((name) => boundariesOf(steps, name)),
    scopes: Object.fromEntries(scopes) as Record<string, string>,
    stale_after_s: Object.fromEntries(asked.filter(comesByHeartbeat).map((name) => [name, OFFLINE_AFTER_S])),
  };
}
