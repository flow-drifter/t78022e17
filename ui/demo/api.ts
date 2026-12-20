import { required } from "./required";
// The demo's stand-in for core's UI API (DESIGN §10): answers `/api/ui/v1/*` from the seeded
// state, applies the changes the validated journeys make (profiles, a bundle's
// feeds) and lets them travel to the edges over a few seconds, the way a real save is
// built, published and applied. Everything else is answered from core's captured fixtures.
import type { BundleDef, LogRecord } from "../src/api/types";
import type { components, LogTotals, Protection, Reach } from "../src/api/schema";
import { diagnostics } from "./diagnostics";
import { withInvestigate } from "./investigate";
import { edgeMetrics } from "./edge-metrics";
import { withNetwork } from "./network";
import { lists, safetyChecks } from "./lists";
import { protect, wouldBlocks } from "./protect";
import { withSession } from "./session";
import { demoRetentionH, withRevisions, withSettingsVersion, withSystem } from "./system";
import { APPLY_MS, LISTED, PUBLISH_MS, feedRuns, hex, iso, lastSeenOf, logCursorKey, pageByKey, publishConfig, settleBuild, startBuild, type DemoBundle, type DemoState } from "./seed";
import { rolloutFromNamed, rolloutItem } from "../src/test/rollout";
import { lookupsOf, traceOf } from "./trace";
import { deviceIdOf, deviceMacOf, gatewayOf, uniFi } from "./unifi";
import { presetLayerOf, resolveLayers } from "../src/test/layers";
import { intents } from "./intents";
import { rangeOf, type ResolvedRange } from "./window";
import { edgeIntentView, edgeView as edgeResolvedView, profileIntentView, profileView } from "../src/test/local-core";

export interface Answer {
  status: number;
  body: unknown;
}

const ok = (body: unknown): Answer => ({ status: 200, body });

type Rec = Record<string, unknown>;

/** A lookup provider's managed fields (features/lists/inherit.ts `LOOKUP_LAYERS`): never a layer. */
const LOOKUP_MANAGED = new Set(["id", "name", "module", "preset", "cache_generation", "last_self_test"]);

/**
 * The preset layer a `dns` draft's reference gives, as core's presets build it (the captured
 * `quad9`; `cloudflare-security` and `nextdns` from the module's code,
 * providers/lookup/dns/src/presets.rs), null for none, or undefined for a reference the demo
 * cannot build.
 */
function dnsPresetLayer(fixtures: Record<string, unknown>, preset: unknown): { id: string; layer: Rec } | null | undefined {
  if (preset === undefined || preset === null) return null;
  const ref = preset as { id?: unknown; params?: unknown };
  const params = (ref.params ?? {}) as Rec;
  if (typeof params !== "object" || Array.isArray(params)) return undefined;
  if (ref.id === "quad9" && Object.keys(params).length === 0) {
    return { id: "quad9", layer: presetLayerOf((fixtures["POST /lookup-providers/resolve (quad9)"] as { body: Parameters<typeof presetLayerOf>[0] }).body) };
  }
  if (ref.id === "cloudflare-security" && Object.keys(params).length === 0) {
    const config: Rec = {
      qtype: "A",
      rules: [{ id: "blocked", when: { ede: [15, 16, 17] }, verdict: "block" }],
      self_test: { name: "malware.testcategory.com", expect: "block", cron: "0 * * * *" },
    };
    return { id: "cloudflare-security", layer: { config, category: "security" } };
  }
  if (ref.id === "nextdns" && Object.keys(params).every((k) => k === "self_test")) {
    const name = typeof params.self_test === "string" ? params.self_test.trim() : "";
    const config: Rec = {
      qtype: "A",
      rules: [
        { id: "blocked", when: { ede: [15, 16, 17] }, verdict: "block" },
        { id: "sinkhole", when: { answers_in: ["0.0.0.0", "::"] }, verdict: "block" },
      ],
      ...(name ? { self_test: { name, expect: "block", cron: "0 * * * *" } } : {}),
    };
    return { id: "nextdns", layer: { config, category: "mixed" } };
  }
  return undefined;
}

/**
 * A `dns` draft's view (`POST lookup-modules/dns/resolve`): its overrides over the preset it names
 * over the module's defaults (core's captured answer for a draft without a preset), by core's rules
 * (test/layers.ts), so what a draft sets is in `effective` and `provenance`. Null for a preset the
 * demo cannot build.
 */
function lookupDraft(fixtures: Record<string, unknown>, module: string, body: unknown) {
  const draft: Rec = { ...((body ?? {}) as Rec), module };
  const preset = module === "dns" ? dnsPresetLayer(fixtures, draft.preset) : null;
  if (preset === undefined) return null;
  const defaults = (fixtures["POST /lookup-providers/resolve (dns)"] as { body: { inherited: Rec } }).body.inherited;
  const base = module === "dns" ? defaults : { ...defaults, config: { method: "GET" } };
  const managed = Object.fromEntries(Object.entries(draft).filter(([k]) => LOOKUP_MANAGED.has(k)));
  const overrides = Object.fromEntries(Object.entries(draft).filter(([k]) => !LOOKUP_MANAGED.has(k)));
  const { inherited, effective, provenance } = resolveLayers(base, preset, overrides);
  const title = ({ quad9: "Quad9", "cloudflare-security": "Cloudflare Security" } as Record<string, string>)[preset?.id ?? ""] ?? "NextDNS";
  return {
    stored: draft,
    inherited,
    effective: { ...effective, ...managed },
    provenance,
    chain: [{ layer: "defaults" }, ...(preset ? [{ layer: "preset", id: preset.id, title }] : []), { layer: "provider", ...(typeof draft.id === "string" ? { id: draft.id } : {}) }],
  };
}
const notFound = (what: string): Answer => ({ status: 404, body: { error: { code: "not_found", message: `no such ${what}` } } });
const page = <T>(items: T[]) => ({ items, next_cursor: null });

/** The ids the captured fixtures know, to answer a detail read of a seeded object with a real shape. */
const FIXTURE_ID: Record<string, string> = { edges: "e-cacc845b", bundles: "block-common", feeds: "manual-block", "feed-providers": "hagezi", profiles: "default" };

/** Moves builds and rollouts forward to `now`. */
function settle(s: DemoState, now: number) {
  for (const b of s.bundles) settleBuild(s, b, now);
  for (const e of s.edges) {
    const c = s.config[e.def.id ?? ""];
    if (c?.activeAt === null && e.online && now >= c.namedAt + APPLY_MS - PUBLISH_MS) c.activeAt = c.namedAt + APPLY_MS - PUBLISH_MS;
  }
}

/** A bundle's entries as its build stored them: shards in memory, none on disk. */
function bundleShards(b: DemoBundle) {
  const keys = Object.values(b.built).reduce((n, x) => n + x, 0);
  const count = Math.ceil(keys / 200_000);
  return Array.from({ length: count }, (_, shard) => {
    const mine = Math.floor(keys / count) + (shard < keys % count ? 1 : 0);
    return { part: "hot", shard, keys: mine, base: hex(`shard:${b.def.id}:${shard}`), created_at: iso(b.builtAt - 3 * 86_400_000), deltas: 2, overlay_entries: Math.min(mine, 310), mem_bytes: mine * 11, disk_bytes: 0 };
  });
}

function bundleStatus(s: DemoState, b: DemoBundle, now: number, detail: boolean) {
  const shards = bundleShards(b);
  const keys = shards.reduce((n, x) => n + x.keys, 0);
  const bytes = shards.reduce((n, x) => n + x.mem_bytes, 0);
  const captured = (s.fixtures["/bundle-status"] as { bundle: string; stats: object }[]).find((x) => x.bundle === "block-common");
  const online = Object.fromEntries(s.edges.map((e) => [e.def.id ?? "", e.online]));
  const currentRuns = feedRuns(s, b);
  const behind_feeds = Object.entries(currentRuns)
    .filter(([feed, run]) => !Object.hasOwn(b.runs, feed) || b.runs[feed]! < run)
    .map(([feed]) => feed)
    .sort((a, b) => a.localeCompare(b));
  return {
    purpose: b.def.purpose,
    browser_list: null,
    building: !!b.next && now < b.next.builtAt,
    built_at: iso(b.builtAt),
    bundle: b.def.id,
    error: null,
    feed_runs: b.runs,
    behind_feeds,
    head: b.head,
    open_alerts: 0,
    stats: { ...captured?.stats, entries_read: keys, hot_keys: keys, hot_bytes: bytes, edge_mem_bytes: bytes, shards: shards.length },
    status: "ok",
    ...(detail ? { edges: bundleEdges(b, online), ip_shards: [], shards, dry_run: null, safety_checks: safetyChecks(s, b.def.id ?? "") } : {}),
  };
}

/** A bundle's rollout item per edge that uses it (`BundleDetail.edges`, API-NEEDS A-3). */
function bundleEdges(b: DemoBundle, online: Record<string, boolean>) {
  return Object.fromEntries(
    Object.entries(b.named).map(([edge, head]) => [
      edge,
      rolloutItem({ kind: "bundle", target: b.def.id ?? "", id: head, named_at: iso(b.builtAt), active_at: b.active[edge] === head ? iso(b.builtAt + APPLY_MS) : null }, online[edge] ?? true),
    ]),
  );
}

function edgeStatus(s: DemoState, id: string, template: Record<string, unknown>) {
  const e = s.edges.find((x) => x.def.id === id);
  if (!e) return null;
  const c = s.config[id];
  if (!c) return null;
  const named = [
    ...s.bundles.map((b) => ({
      kind: "bundle",
      target: b.def.id ?? "",
      id: required(b.named[id], "named bundle"),
      named_at: iso(b.builtAt),
      active_at: b.active[id] === b.named[id] ? iso(b.builtAt + APPLY_MS) : null,
      lag_s: 9,
    })),
    { kind: "config", target: "", id: c.id, named_at: iso(c.namedAt), active_at: c.activeAt === null ? null : iso(c.activeAt), lag_s: 4 },
  ];
  return { ...template, edge: id, name: e.def.name, online: e.online, last_seen: lastSeenOf(e), config: c.id, config_revision: s.configSeq, config_published_at: iso(c.namedAt), named, rollout: rolloutFromNamed(named, e.online) };
}

function edgeView(e: DemoState["edges"][number], s: DemoState) {
  // The log retention is core's, as the renderer sends it from the settings (#71).
  return { ...e.def, logging: { ...e.def.logging, retention_h: demoRetentionH(s) }, status: { conditions: [], edge: e.def.id, last_seen: lastSeenOf(e), online: e.online }, gateway_id: gatewayOf(s, e.def.id) };
}

function responseRecords(r: LogRecord): string[] {
  const question = `;${r.qname} IN ${r.qtype}`;
  if (r.decision === "allow") return [question, `${r.qname} 120 IN A 203.0.113.10`];
  if (r.decision === "block") return [question, `${r.qname} 10 IN A 0.0.0.0`];
  return [question];
}

function detailOf(s: DemoState, r: LogRecord) {
  const listed = LISTED[r.qname];
  const blocked = r.decision === "block" && listed;
  // The same trials the trial pages count the record under (demo/protect.ts).
  const trials = wouldBlocks(s, r);
  return {
    ...r,
    device_context: s.unifi.contexts.get(r.id),
    device_id: deviceIdOf(s, r.device),
    answer: null,
    attribution: blocked
      ? {
          state: "complete",
          decisive: [3, listed.bundle],
          self_check: "ok",
          unavailable: [],
          matches: [{ bundle: listed.bundle, feed: listed.feed, text: listed.rule, line: listed.line, format: "adblock", role: "decisive", rule_type: "dns", stage: "query", value: r.qname, entry: 1 }],
        }
      : null,
    lookups: lookupsOf(r),
    trace: traceOf(r),
    response: {
      source: r.decision === "allow" ? "answer" : "response",
      incomplete: false,
      wire: null,
      records: responseRecords(r),
      rcode: r.rcode,
      tc: false,
    },
    versions: { bundles: { "block-common": hex("bundle:block-common:1").slice(0, 16) }, config: hex("config:1").slice(0, 16) },
    would_blocks: trials.map((t) => ({
      bundle: t.bundle,
      head: hex(`bundle:${t.bundle}:1`),
      key: r.qname,
      stage: "query",
      status: "complete",
      matches: [{ bundle: t.bundle, feed: t.feed, text: t.rule, line: t.line, format: "adblock", role: "would_block", rule_type: "dns", stage: "query", value: r.qname, entry: 2 }],
    })),
  };
}

function inRange(s: DemoState, q: URLSearchParams, range: ResolvedRange): LogRecord[] {
  const edge = q.get("edge");
  return s.logs.filter((r) => {
    const t = Date.parse(r.ts);
    return t >= range.from && t < range.to && (!edge || edge === "all" || r.edge === edge);
  });
}

function top(records: LogRecord[], key: (r: LogRecord) => string | null | undefined, n = 10) {
  const counts = new Map<string, { count: number; bundle?: string }>();
  for (const r of records) {
    const k = key(r);
    if (!k) continue;
    const c = counts.get(k) ?? { count: 0 };
    c.count += 1;
    const b = (r.reason as { bundle?: string } | null)?.bundle;
    if (b) c.bundle = b;
    counts.set(k, c);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, n)
    .map(([k, v]) => ({ key: k, count: v.count, ...(v.bundle ? { bundle: v.bundle } : {}) }));
}

function decisionStepSeconds(span: number): number {
  if (span <= 3600) return 60;
  if (span <= 21_600) return 300;
  if (span <= 86_400) return 900;
  return 3600;
}

function decisionLines(records: LogRecord[], span: number, now: number) {
  const step = decisionStepSeconds(span);
  const start = Math.floor((now / 1000 - span) / step) * step;
  const buckets = Math.ceil(span / step);
  return {
    step,
    lines: ["allow", "block", "rewrite", "refused", "servfail"].map((d) => {
      const points: [number, number][] = Array.from({ length: buckets }, (_, i) => [start + i * step, 0]);
      for (const r of records) {
        if (r.decision !== d) continue;
        const i = Math.floor((Date.parse(r.ts) / 1000 - start) / step);
        const point = points[i];
        if (point) point[1] += 1;
      }
      return { name: "decisions", labels: { decision: d }, edge: null, points };
    }),
  };
}

function qnameMatches(name: string, qname: string, match: string): boolean {
  if (match === "exact") return name === qname;
  if (match === "suffix") return name === qname || name.endsWith(`.${qname}`);
  return name.includes(qname);
}

function matching(s: DemoState, q: URLSearchParams) {
  const from = q.get("from");
  const to = q.get("to");
  const qname = q.get("qname")?.toLowerCase().replace(/\.$/, "");
  const match = q.get("match") ?? "suffix";
  const mac = deviceMacOf(s, q.get("device"));
  const excludeMac = deviceMacOf(s, q.get("exclude_device"));
  return s.logs.filter((r) => {
    if (from && r.ts < from) return false;
    if (to && r.ts >= to) return false;
    if (q.get("edge") && q.get("edge") !== "all" && r.edge !== q.get("edge")) return false;
    if (q.get("source_addr") && r.source_addr !== q.get("source_addr")) return false;
    if (mac && r.device !== mac) return false;
    if (excludeMac && r.device === excludeMac) return false;
    if (q.get("decision") && r.decision !== q.get("decision")) return false;
    if (q.get("profile") && r.profile !== q.get("profile")) return false;
    if (q.get("bundle") && (r.reason as { bundle?: string } | null)?.bundle !== q.get("bundle")) return false;
    if (qname && !qnameMatches(r.qname.toLowerCase(), qname, match)) return false;
    return true;
  });
}

const searchLogs = (s: DemoState, q: URLSearchParams) => pageByKey(matching(s, q), q, logCursorKey);

/** `GET logs/totals`: the same records, counted by decision, over time and (asked for) by name and device. */
function totalsOf(s: DemoState, q: URLSearchParams, now: number): LogTotals {
  const records = matching(s, q);
  const from = Date.parse(q.get("from") ?? iso(now - 3 * DAY));
  const to = Date.parse(q.get("to") ?? iso(now));
  const step_s = [60, 120, 300, 600, 900, 1800, 3600].find((x) => x * 100_000 >= to - from) ?? 3600;
  const at = (ms: number) => Math.floor(ms / 1000 / step_s);
  const by_decision: LogTotals["by_decision"] = {};
  const over_time = ["allow", "block", "refused", "rewrite", "servfail"].map((decision) => {
    const mine = records.filter((r) => r.decision === decision);
    by_decision[decision] = mine.length;
    const points: [number, number][] = Array.from({ length: at(to) - at(from) + 1 }, (_, i) => [(at(from) + i) * step_s, 0]);
    for (const r of mine) {
      const point = points[at(Date.parse(r.ts)) - at(from)];
      if (point) point[1] += 1;
    }
    return { name: "decisions", labels: { decision }, edge: null, points };
  });
  const most = q.get("most") === "true" ? {
    names: top(records, (r) => r.qname),
    blocked_names: top(records.filter((r) => r.decision === "block"), (r) => r.qname),
    devices: top(records, (r) => r.device ?? r.source_addr).map((t) => ({ ...t, id: deviceIdOf(s, t.key) })),
    profiles: top(records.filter((r) => Boolean(r.profile)), (r) => r.profile ?? ""),
  } : null;
  return {
    total: records.length,
    traced: records.filter((r) => r.has_trace).length,
    by_decision,
    complete: true,
    from: iso(from),
    to: iso(to),
    over_time,
    step_s,
    most,
  };
}

const DAY = 86_400_000;
const lastDay = (now: number) => ({ from: iso(now - DAY), to: iso(now), step_s: 3600, retained_from: null, clipped: false, complete: true, incomplete_reason: null });

/** A device's protection: the profiles its retained queries got, and how the edge chose each. */
function protectionOf(s: DemoState, device: string, q: URLSearchParams, range: ResolvedRange): Protection {
  const observed: Protection["observed"] = [];
  for (const r of inRange(s, q, range)) {
    if (r.device !== device) continue;
    const row = observed.find((o) => o.edge === r.edge && o.listener === r.listener && o.profile === r.profile && o.selected === r.selected);
    if (row) row.queries++;
    else observed.push({ edge: r.edge, listener: r.listener, profile: r.profile, selected: r.selected, queries: 1, last_seen: r.ts });
  }
  return {
    device,
    observed,
    complete: true,
    range: {
      from: iso(range.from),
      to: iso(range.to),
      step_s: range.stepS,
      retained_from: iso(range.retainedFrom),
      clipped: range.clipped,
      complete: true,
      incomplete_reason: null,
    },
  };
}

/** The seen devices, each last seen at its newest record. */
const devicesOf = (s: DemoState) => s.devices.map((d) => ({ ...d, last_seen: s.logs.reduce<string | null>((last, r) => ((r.device ?? r.source_addr) === d.key && (!last || r.ts > last) ? r.ts : last), null) ?? d.last_seen }));

/** A profile's reach: the devices whose retained queries got it, by how the edge chose it. */
function reachOf(s: DemoState, profile: string, now: number): Reach {
  const devices: Reach["devices"] = [];
  for (const r of s.logs) {
    if (r.profile !== profile || Date.parse(r.ts) < now - DAY) continue;
    const device = r.device ?? r.source_addr;
    const row = devices.find((d) => d.device === device && d.selected === r.selected);
    if (row) row.queries++;
    else devices.push({ device, selected: r.selected, queries: 1, last_seen: r.ts });
  }
  devices.sort((a, b) => b.queries - a.queries || a.device.localeCompare(b.device));
  const by_reason: Record<string, number> = {};
  for (const d of devices) by_reason[d.selected ?? "not_recorded"] = (by_reason[d.selected ?? "not_recorded"] ?? 0) + 1;
  return { profile, devices, by_reason, devices_total: new Set(devices.map((d) => d.device)).size, complete: true, range: lastDay(now) };
}

function offlineCutoffOf(edgeEntry: DemoState["edges"][number] | undefined): number | null {
  if (!edgeEntry || edgeEntry.online) return null;
  const lastSeen = lastSeenOf(edgeEntry);
  return lastSeen === null ? -Infinity : Date.parse(lastSeen);
}

function metricScale(name: string): number {
  if (name.includes("block")) return 12;
  if (name.includes("allow")) return 60;
  if (name.includes("ms") || name.includes("p9") || name.includes("p5")) return 20;
  return 6;
}

function metrics(s: DemoState, q: URLSearchParams, range: ResolvedRange) {
  const step = range.stepS;
  const start = range.explicit
    ? Math.floor(range.from / 1000 / step) * step
    : Math.floor((range.to / 1000 - range.spanS) / step) * step;
  const end = range.explicit
    ? Math.ceil(range.to / 1000 / step) * step
    : start + Math.ceil(range.spanS / step) * step;
  const n = Math.max(1, Math.round((end - start) / step));
  const edge = q.get("edge");
  const edgeEntry = edge && edge !== "all" && edge !== "each" ? s.edges.find((e) => e.def.id === edge) : undefined;
  const offlineCutoff = offlineCutoffOf(edgeEntry);
  const names = (q.get("series") ?? "").split(",").filter(Boolean);
  const series = names.map((name, k) => {
    const scale = metricScale(name);
    const points: [number, number | null][] = Array.from({ length: n }, (_, i) => {
      const ts = start + i * step;
      if (offlineCutoff !== null && (ts + step) * 1000 > offlineCutoff) return [ts, null];
      const day = Math.sin(((ts % 86_400) / 86_400) * Math.PI * 2 - 1.2);
      const wobble = Math.sin(i * 1.7 + k * 2.1) * 0.25 + Math.sin(i * 0.31 + k) * 0.2;
      return [ts, Math.max(0, Math.round(scale * (0.75 + 0.5 * day + wobble) * 10) / 10)];
    });
    return { name, labels: {}, edge: edge && edge !== "all" ? edge : null, points };
  });
  const body = {
    step_s: step,
    series,
    range: {
      from: iso(range.from),
      to: iso(range.to),
      step_s: step,
      retained_from: iso(range.retainedFrom),
      clipped: range.clipped,
      complete: true,
      incomplete_reason: null,
    },
    boundaries: [] as unknown[],
    scopes: {} as Record<string, string>,
    stale_after_s: {} as Record<string, number>,
  };
  return edge && edge !== "all" ? edgeMetrics(body) : body;
}

function fixture(s: DemoState, path: string, q: URLSearchParams): Answer | null {
  const fx = s.fixtures;
  const withQuery = q.toString() ? `${path}?${q.toString()}` : path;
  if (withQuery in fx) return ok(fx[withQuery]);
  if (path in fx) return ok(fx[path]);
  // A detail read of a seeded object: the captured object of the same kind, for its shape.
  const m = /^\/([a-z-]+)\/([^/]+)(\/.*)?$/.exec(path);
  if (m?.[1] && FIXTURE_ID[m[1]]) {
    const alt = `/${m[1]}/${FIXTURE_ID[m[1]]}${m[3] ?? ""}`;
    if (alt in fx) return ok(fx[alt]);
  }
  return null;
}

/**
 * The demo's answer to a UI API request: its sign-in (demo/session.ts) in front of the
 * Investigate area's (demo/investigate.ts), the Network area's (demo/network.ts) and the System
 * area's (demo/system.ts) around everything else. Each answers what is its own and passes on the rest.
 */
export function handle(s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now = Date.now()): Answer {
  // What earlier changes set off by now comes first, so the effects below are this request's own.
  settle(s, now);
  const before = { config: { ...s.config }, builds: new Map(s.bundles.map((b) => [b, b.next])) };
  const a = withSession(withInvestigate(withRevisions(withSettingsVersion(withNetwork(withSystem(rest), publishConfig)))))(s, method, rawPath, q, body, now);
  return method === "GET" ? a : withEffects(s, rawPath, before, a);
}

/**
 * A configuration write's answer with what the change sets in motion (`Effects`): the bundles it
 * builds again, the edges it names a new configuration for (now, or once those builds are
 * published) and the revision their statuses report from then on. A bundle's save has none: it
 * reaches the edges with its build, not with a configuration.
 */
function withEffects(s: DemoState, path: string, before: { config: DemoState["config"]; builds: Map<DemoBundle, DemoBundle["next"]> }, a: Answer): Answer {
  const changed = Object.entries(s.config).filter(([edge, c]) => c.id !== before.config[edge]?.id);
  const outcome = Array.isArray((a.body as { warnings?: unknown } | undefined)?.warnings) && !path.startsWith("/bundles");
  if (a.status >= 300 || !(outcome || (path === "/settings" && changed.length > 0))) return a;
  const builds = s.bundles.filter((b) => b.next && b.next !== before.builds.get(b));
  const edges = s.edges.map((e) => e.def.id ?? "").filter((edge) => changed.some(([x]) => x === edge) || builds.some((b) => Object.hasOwn(b.named, edge)));
  const effects: components["schemas"]["Effects"] = {
    builds: builds.map((b) => b.def.id ?? ""),
    edges,
    edge_configs: Object.fromEntries(changed.map(([edge, c]) => [edge, c.id])),
    blocked: {},
    none: builds.length === 0 && edges.length === 0,
    // A change that waits for its builds is in the configuration named once they are published.
    revision: changed.length === 0 && builds.length > 0 ? s.configSeq + 1 : s.configSeq,
  };
  return { ...a, body: { ...(a.body as object), effects } };
}

/**
 * The UI events core has sent by `now` that the demo has not yet (demo/plugin.ts sends them on the
 * events socket): a `bundle_version` for each build that ended, so a page showing the bundle
 * reads it again.
 */
export function uiEvents(s: DemoState, now = Date.now()): components["schemas"]["UiEventFrame"][] {
  settle(s, now);
  return s.builtSince.splice(0).map((b) => ({ type: "bundle_version", data: { bundle: b.def.id ?? "", head: b.head, published: true, stats: bundleStatus(s, b, now, false).stats } }));
}

function rest(s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number): Answer {
  settle(s, now);
  const path = rawPath.replace(/\/$/, "") || "/";
  const seg = path.split("/").filter(Boolean).map(decodeURIComponent);

  if (seg[0] === "unifi") return uniFi(s, method, seg, q, body, now);

  const req = { method, path, seg, q, body, now, publish: () => publishConfig(s, now) };
  // Profiles, trials and the change journal (demo/protect.ts).
  const protection = protect(s, req);
  if (protection) return protection;
  // Feed providers, their review and the feeds they add (demo/lists.ts).
  const listed = lists(s, req);
  if (listed) return listed;

  if (method === "GET") {
    if (path === "/identity") return ok({ ...(s.fixtures["/identity"] as object), services: { downloads: "", root: "", downloads_http: null, metrics: null }, version: "0.1.0-demo" });
    if (path === "/browser-extension") return ok({ items: s.extension().map((b) => b.view) });
    if (path === "/edges") return ok(page(s.edges.map((e) => edgeView(e, s))));
    if (path === "/edges/pending") return ok(page([]));
    if (seg[0] === "edges" && seg.length === 2) {
      const e = s.edges.find((x) => x.def.id === seg[1]);
      return e ? ok(edgeView(e, s)) : notFound("edge");
    }
    if (seg[0] === "edges" && seg[2] === "status") {
      const st = edgeStatus(s, seg[1] ?? "", s.fixtures["/edges/e-cacc845b/status"] as Record<string, unknown>);
      return st ? ok(st) : notFound("edge");
    }
    // Profiles and edges with live defaults (#71): what each sets here, what it inherits.
    if (seg[0] === "profiles" && seg[2] === "resolved") {
      const p = s.profiles.find((x) => x.id === seg[1]);
      const intent = intents(s, "profiles").get(seg[1] ?? "");
      if (!p) return notFound("profile");
      // What it runs with is what a read of it answers (its `system` included).
      if (intent) return ok({ ...profileIntentView({ ...intent, system: p.system }), effective: p });
      return ok(profileView(p as Record<string, unknown>));
    }
    if (seg[0] === "edges" && seg[2] === "resolved") {
      const e = s.edges.find((x) => x.def.id === seg[1]);
      if (!e) return notFound("edge");
      const intent = intents(s, "edges").get(seg[1] ?? "");
      const runs = edgeView(e, s) as Record<string, unknown>;
      const { status: _status, gateway_id: _gateway, ...def } = runs;
      return ok(intent ? { ...edgeIntentView(intent, demoRetentionH(s)), effective: def } : edgeResolvedView(runs));
    }
    if (path === "/profiles") return ok(page(s.profiles));
    if (seg[0] === "profiles" && seg.length === 2) {
      const p = s.profiles.find((x) => x.id === seg[1]);
      return p ? ok(p) : notFound("profile");
    }
    const named = q.get("device");
    const excluded = q.get("exclude_device");
    if (named && excluded) return { status: 400, body: { error: { code: "bad_request", message: "send either device or exclude_device, not both" } } };
    if (named && !deviceMacOf(s, named)) return { status: 400, body: { error: { code: "bad_request", message: "device: no edge's UniFi controller lists a device with this ID" } } };
    if (excluded && !deviceMacOf(s, excluded)) return { status: 400, body: { error: { code: "bad_request", message: "exclude_device: no edge's UniFi controller lists a device with this ID" } } };
    if (path === "/devices") return ok({ items: devicesOf(s).map((d) => ({ ...d, id: deviceIdOf(s, d.mac) })), total: s.devices.length, complete: true, next_cursor: null });
    if (seg[0] === "devices" && seg.length === 2) {
      const mac = deviceMacOf(s, seg[1] ?? "");
      if (!mac) return notFound("device");
      const seen = devicesOf(s).find((x) => x.key === mac) ?? { key: mac, mac, macs: [mac], addresses: [], queries: 0, blocked: 0 };
      return ok({ ...seen, id: seg[1] });
    }
    // The endpoints that take a chart window or [from, to) range refuse ones core does not know.
    const parsedRange = () => rangeOf(q, now);
    if (seg[0] === "devices" && seg[2] === "protection") {
      const mac = deviceMacOf(s, seg[1] ?? "");
      if (!mac) return notFound("device");
      const r = parsedRange();
      return r.ok ? ok(protectionOf(s, mac, q, r.range)) : r.answer;
    }
    if (seg[0] === "profiles" && seg[2] === "reach") return ok(reachOf(s, seg[1] ?? "", now));
    if (path === "/feeds") return ok(page(s.feeds));
    if (seg[0] === "feeds" && seg.length === 2) {
      const f = s.feeds.find((x) => x.id === seg[1]);
      return f ? ok(f) : notFound("feed");
    }
    if (seg[0] === "diagnostics") return diagnostics(s, seg, q, now) ?? notFound("UI API endpoint");
    if (path === "/bundles") return ok(page(s.bundles.map((b) => b.def)));
    if (path === "/bundle-status") return ok(s.bundles.map((b) => bundleStatus(s, b, now, false)));
    if (seg[0] === "bundles" && seg.length >= 2) {
      const b = s.bundles.find((x) => x.def.id === seg[1]);
      if (!b) return notFound("bundle");
      if (seg.length === 2) return ok(b.def);
      if (seg[2] === "status") return ok(bundleStatus(s, b, now, true));
      if (seg[2] === "safety-findings") return ok({ alerts: [], counts: { warn: 0, allow: 0, complete: true }, findings: page([]) });
    }
    if (path === "/logs") return ok(searchLogs(s, q));
    if (path === "/logs/totals") return ok(totalsOf(s, q, now));
    if (seg[0] === "logs" && seg.length === 2) {
      const r = s.logs.find((x) => x.id === seg[1]);
      return r ? ok(detailOf(s, r)) : notFound("record");
    }
    if (path === "/alerts") {
      const state = q.get("state");
      const area = q.get("area");
      return ok(page(s.alerts.filter((a) => (!state || a.state === state) && (!area || a.area === area))));
    }
    if (path === "/top") {
      const r = parsedRange();
      if (!r.ok) return r.answer;
      const records = inRange(s, q, r.range);
      const kind = q.get("kind");
      if (kind === "clients") return ok({ items: top(records, (rec) => rec.device).map((t) => ({ ...t, id: deviceIdOf(s, t.key) })) });
      return ok({ items: top(records.filter((rec) => (kind === "blocked" ? rec.decision === "block" : rec.decision === "allow")), (rec) => rec.qname) });
    }
    if (path === "/query-summary") {
      const r = parsedRange();
      if (!r.ok) return r.answer;
      const device = deviceMacOf(s, q.get("device"));
      const profile = q.get("profile");
      const records = inRange(s, q, r.range).filter((rec) => (device ? rec.device === device : !profile || rec.profile === profile));
      const d = decisionLines(records, r.range.spanS, r.range.to);
      const devices = new Map<string, { key: string; queries: number; blocked: number }>();
      for (const rec of records) {
        const k = rec.device ?? rec.source_addr;
        const c = devices.get(k) ?? { key: k, queries: 0, blocked: 0 };
        c.queries += 1;
        if (rec.decision === "block") c.blocked += 1;
        devices.set(k, c);
      }
      return ok({
        queries: records.length,
        blocked: records.filter((rec) => rec.decision === "block").length,
        decisions: d.lines,
        step_s: d.step,
        devices: [...devices.values()].sort((a, b) => b.queries - a.queries).map((dev) => ({ ...dev, id: deviceIdOf(s, dev.key) })),
        top: top(records, (rec) => rec.qname),
        top_blocked: top(records.filter((rec) => rec.decision === "block"), (rec) => rec.qname),
        temporary_allows: [],
      });
    }
    if (path === "/metrics") {
      const r = parsedRange();
      return r.ok ? ok(metrics(s, q, r.range)) : r.answer;
    }
    if (path === "/temp-allows") return ok(page([]));
    return fixture(s, path, q) ?? notFound("UI API endpoint");
  }

  // The changes the validated journeys make. Anything else is refused, so the demo never pretends.
  // A `dns` draft's view (#12): its overrides applied over what it inherits. Saving a provider is
  // not part of the demo; a preset the demo cannot build is not supported (the answer at the end).
  if (method === "POST" && path === "/profile-drafts/resolve") return ok(profileIntentView((body ?? {}) as Record<string, unknown>));
  // A draft's view has the installation's log retention, as core gives it (#71).
  if (method === "POST" && path === "/edge-drafts/resolve") return ok(edgeIntentView((body ?? {}) as Record<string, unknown>, demoRetentionH(s)));
  if (method === "POST" && (path === "/lookup-modules/dns/resolve" || path === "/lookup-modules/http_json/resolve")) {
    const view = lookupDraft(s.fixtures, seg[1] ?? "dns", body);
    if (view) return ok(view);
  }
  if (method === "PUT" && seg[0] === "bundles" && seg.length === 2) {
    const b = s.bundles.find((x) => x.def.id === seg[1]);
    if (!b) return notFound("bundle");
    const generated = b.def.suricata_rules;
    b.def = { ...(body as BundleDef), id: b.def.id };
    startBuild(s, b, now);
    if (b.def.suricata_rules !== generated) b.suricataPending = !!b.def.suricata_rules;
    return ok({ id: b.def.id, entity: b.def, warnings: [] });
  }
  return { status: 405, body: { error: { code: "demo", message: "The demo data does not support this change. Run against a core to make it." } } };
}
