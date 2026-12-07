// The demo's stand-in for core's UI API (DESIGN §10): answers `/api/ui/v1/*` from the seeded
// state, applies the changes the validated journeys make (clients, the default profile, profiles, a
// bundle's feeds) and lets them travel to the edges over a few seconds, the way a real save is
// built, published and applied. Everything else is answered from core's captured fixtures.
import type { BundleDef, ClientDef, LogRecord, NetworkDef, SeenDevice } from "../src/api/types";
import { withInvestigate } from "./investigate";
import { withNetwork } from "./network";
import { withNetworks } from "./networks";
import { lists, safetyChecks } from "./lists";
import { protect, wouldBlocks } from "./protect";
import { withSession } from "./session";
import { demoRetentionH, withRevisions, withSettingsVersion, withSystem } from "./system";
import { LISTED, hex, iso, logCursorKey, pageByKey, type DemoBundle, type DemoState } from "./seed";
import { rolloutFromNamed, rolloutItem } from "../src/test/rollout";
import { resolveLayers } from "../src/test/layers";
import { normalizeMac, normalizeMacKey, parseIpExact, parseIpRaw, parseRangeRaw, rangeContains, type ParsedIp, type ParsedRange } from "../src/lib/net";
import { CompiledAdmissions, compileClients, configuredForCompiled } from "../src/features/devices/selection";
import { intents } from "./intents";
import { edgeIntentView, edgeView as edgeResolvedView, profileIntentView, profileView } from "../src/test/local-core";

const MAX_DEVICE_MACS = 16;

function resolveDemoDeviceMacs(
  d: Pick<SeenDevice, "key" | "macs">,
  clientByName: ReadonlyMap<string, ClientDef>,
): { mac: string | null; macs: string[] } {
  const keyMac = normalizeMacKey(d.key);
  if (keyMac) return { mac: keyMac, macs: [keyMac] };
  if (parseIpRaw(d.key) !== null) return { mac: null, macs: d.macs };
  const named = clientByName.get(d.key);
  const seen = new Set<string>();
  const macs: string[] = [];
  for (const raw of named?.macs ?? []) {
    const norm = normalizeMac(raw);
    if (norm && !seen.has(norm) && macs.length < MAX_DEVICE_MACS) {
      seen.add(norm);
      macs.push(norm);
    }
  }
  return { mac: macs[0] ?? null, macs };
}

/**
 * Compiles the demo's client list and profile admissions once per request and derives each seen
 * device's current MAC identity, owning client, and `configured` selection the way core does
 * (`logs/query.rs` + `logs/protection.rs`).
 */
function buildDemoDeviceSnapshot(s: DemoState) {
  const builtInNets = (s.fixtures["/networks"] as { items?: NetworkDef[] } | undefined)?.items ?? [];
  // Snapshot each client's `macs` and `source_ips` once per request, preserving raw (unfolded)
  // IPv4-vs-IPv6 ranges for `logs::query::devices` display matching alongside normalized/folded
  // ranges for `logs::protection` (`configured`) selection.
  const clientSnapshots = s.clients.map((c) => {
    const macs = c.macs ?? [];
    const source_ips = c.source_ips ?? [];
    const client: ClientDef = {
      name: c.name,
      position: c.position,
      macs,
      source_ips,
      profile: c.profile,
      tags: c.tags ?? [],
    };
    const rawMacs = new Set(macs.map((m) => m.toLowerCase()));
    const rawRanges = source_ips.map(parseRangeRaw).filter((r): r is ParsedRange => r !== null);
    return { client, rawMacs, rawRanges };
  });
  const compiled = compileClients(clientSnapshots.map((x) => x.client));
  const admissions = new CompiledAdmissions(compiled, {
    profiles: s.profiles,
    networks: [...builtInNets, ...s.networks],
    treatMissingAddressAsDenied: true,
  });
  const clientByName = new Map<string, ClientDef>();
  for (const { client } of clientSnapshots) {
    const n = client.name ?? "";
    if (n && !clientByName.has(n)) clientByName.set(n, client);
  }
  const items: SeenDevice[] = s.devices.map((d) => {
    const keyLower = d.key.toLowerCase();
    const { mac, macs } = resolveDemoDeviceMacs(d, clientByName);
    const rawAddrs = d.addresses.map(parseIpRaw).filter((x): x is ParsedIp => x !== null);
    // Mirror core `logs::query::devices` (apps/picket-core/src/logs/query.rs:1750-1763): exact
    // client-name match on `key`, else the first entry in list order matching `key` (ASCII-case-
    // insensitively as a MAC) or any observed address via raw `IpAddr` / `ipnet::IpNet` (without
    // folding IPv4-mapped IPv6 to IPv4) — separate from normalized `configured` selection.
    const displayEntry =
      clientByName.get(d.key) ??
      clientSnapshots.find(({ rawMacs, rawRanges }) => {
        if (rawMacs.has(keyLower)) return true;
        return rawAddrs.some((ip) => rawRanges.some((r) => rangeContains(r, ip)));
      })?.client;
    const identity = { key: d.key, mac, addresses: d.addresses };
    const configured = configuredForCompiled(identity, compiled, admissions, s.defaultProfile);
    return {
      ...d,
      mac,
      macs,
      client: displayEntry?.name ?? null,
      name: displayEntry?.name ?? null,
      configured,
    };
  });
  return { compiled, admissions, clientByName, items };
}

function demoScope(q: URLSearchParams, now: number) {
  const spanS = WINDOW_S[q.get("window") ?? "24h"] ?? 86_400;
  const rawFrom = q.get("from");
  const rawTo = q.get("to");
  const toMs = rawTo ? Date.parse(rawTo) : now;
  const fromMs = rawFrom ? Date.parse(rawFrom) : toMs - spanS * 1000;
  const edgeFilter = q.get("edge");
  const inScope = (r: LogRecord): boolean => {
    const t = Date.parse(r.ts);
    if (t < fromMs || (rawTo ? t >= toMs : t > toMs)) return false;
    if (edgeFilter && edgeFilter !== "all" && r.edge !== edgeFilter) return false;
    return true;
  };
  return {
    inScope,
    range: {
      from: new Date(fromMs).toISOString(),
      to: new Date(toMs).toISOString(),
      step_s: spanS,
      retained_from: null,
      clipped: false,
      complete: true,
      incomplete_reason: null,
    },
  };
}

interface LogOrderTuple {
  ts: string;
  edge: string;
  boot: string;
  seq: number;
}

function isNewerLogTuple(next: LogOrderTuple, prev: LogOrderTuple | null): boolean {
  if (prev === null) return true;
  if (next.ts !== prev.ts) return next.ts > prev.ts;
  if (next.edge !== prev.edge) return next.edge > prev.edge;
  if (next.boot !== prev.boot) return next.boot > prev.boot;
  return next.seq > prev.seq;
}

function compareObservedRows(
  a: { last_seen: string; queries: number },
  b: { last_seen: string; queries: number },
): number {
  if (a.last_seen !== b.last_seen) return a.last_seen < b.last_seen ? 1 : -1;
  return b.queries - a.queries;
}

function resolveDemoAddresses(key: string, lastIp: string | null): string[] {
  if (parseIpExact(key) !== null) return [key];
  return lastIp ? [lastIp] : [];
}

interface ObservedGroupRow {
  profile: string | null;
  selected: string | null;
  edge: string;
  listener: string;
  queries: number;
  last_seen: string;
}

function recordObservedRow(groups: Map<string, ObservedGroupRow>, r: LogRecord): void {
  const profile = r.profile ?? null;
  const selected = (r as LogRecord & { selected?: string | null }).selected ?? null;
  const edge = r.edge ?? "";
  const listener = r.listener ?? "";
  const gk = `${profile ?? "\0"}\t${selected ?? "\0"}\t${edge}\t${listener}`;
  const g = groups.get(gk);
  if (g) {
    g.queries += 1;
    if (r.ts > g.last_seen) g.last_seen = r.ts;
  } else {
    groups.set(gk, { profile, selected, edge, listener, queries: 1, last_seen: r.ts });
  }
}

function collectDemoObserved(
  logs: readonly LogRecord[],
  key: string,
  inScope: (r: LogRecord) => boolean,
): { observed: ObservedGroupRow[]; lastIp: string | null } {
  const groups = new Map<string, ObservedGroupRow>();
  let lastIp: string | null = null;
  let newestIpTuple: LogOrderTuple | null = null;
  for (const r of logs) {
    const matchesKey = r.device === key || (!r.device && r.source_addr === key);
    if (!matchesKey || !inScope(r)) continue;
    if (r.source_addr) {
      const candidate: LogOrderTuple = { ts: r.ts, edge: r.edge, boot: r.boot ?? "", seq: r.seq ?? 0 };
      if (isNewerLogTuple(candidate, newestIpTuple)) {
        newestIpTuple = candidate;
        lastIp = r.source_addr;
      }
    }
    recordObservedRow(groups, r);
  }
  return { observed: [...groups.values()].sort(compareObservedRows), lastIp };
}

function demoProtectionAnswer(s: DemoState, path: string, q: URLSearchParams, now: number): Answer | null {
  const m = /^\/devices\/([^/]+)\/protection$/.exec(path);
  if (!m) return null;
  const key = decodeURIComponent(m[1]);
  const { compiled, admissions, clientByName } = buildDemoDeviceSnapshot(s);
  const scope = demoScope(q, now);

  // Compute historical observed rows and newest logged IP from `s.logs`, matching core
  // `logs::protection::observed`, independent of live `configured` changes.
  const { observed, lastIp } = collectDemoObserved(s.logs, key, scope.inScope);

  // Mirror core `logs::protection::identity`: top-level `client` matches by client name or MAC
  // ownership only (never by source range for an address-only key like `10.0.20.5`).
  const entry = clientByName.get(key);
  const keyMac = normalizeMacKey(key);
  const mac = keyMac ?? (entry?.macs?.[0] ? normalizeMac(entry.macs[0]) : null);
  const addresses = resolveDemoAddresses(key, lastIp);
  const macClientIdx = mac !== null ? compiled.macOwner.get(mac) : undefined;
  const client = entry?.name ?? (macClientIdx !== undefined ? (compiled.clients[macClientIdx]?.name ?? null) : null);
  const configured = configuredForCompiled({ key, mac, addresses }, compiled, admissions, s.defaultProfile);

  return ok({
    device: key,
    client,
    ...(mac ? { last_mac: mac } : {}),
    ...(addresses[0] ? { last_ip: addresses[0] } : {}),
    configured,
    observed,
    complete: true,
    range: scope.range,
  });
}

function compareReachDevices(a: { queries: number; device: string }, b: { queries: number; device: string }): number {
  if (b.queries !== a.queries) return b.queries - a.queries;
  if (a.device < b.device) return -1;
  return a.device > b.device ? 1 : 0;
}

function collectDemoReachGroups(
  logs: readonly LogRecord[],
  id: string,
  inScope: (r: LogRecord) => boolean,
): { device: string; selected: string | null; queries: number; last_seen: string }[] {
  const groups = new Map<string, { device: string; selected: string | null; queries: number; last_seen: string }>();
  for (const r of logs) {
    if (r.profile !== id || !inScope(r)) continue;
    const dev = r.device ?? r.source_addr;
    if (!dev) continue;
    const selected = (r as LogRecord & { selected?: string | null }).selected ?? null;
    const gk = `${dev}\t${selected ?? "\0"}`;
    const g = groups.get(gk);
    if (g) {
      g.queries += 1;
      if (r.ts > g.last_seen) g.last_seen = r.ts;
    } else {
      groups.set(gk, { device: dev, selected, queries: 1, last_seen: r.ts });
    }
  }
  return [...groups.values()].sort(compareReachDevices);
}

function demoReachAnswer(s: DemoState, path: string, q: URLSearchParams, now: number): Answer | null {
  const m = /^\/profiles\/([^/]+)\/reach$/.exec(path);
  if (!m) return null;
  const id = decodeURIComponent(m[1]);
  if (!s.profiles.some((p) => p.id === id)) return notFound("profile");
  const scope = demoScope(q, now);

  // Compute historical reach from `s.logs` (mirroring core `logs::protection::{reach, by_reason}`),
  // independent of live client/default config edits.
  const devices = collectDemoReachGroups(s.logs, id, scope.inScope);
  const perReason = new Map<string, Set<string>>();
  const allDevices = new Set<string>();
  for (const row of devices) {
    const reasonKey = row.selected ?? "not_recorded";
    let set = perReason.get(reasonKey);
    if (!set) {
      set = new Set<string>();
      perReason.set(reasonKey, set);
    }
    set.add(row.device);
    allDevices.add(row.device);
  }
  const by_reason: Record<string, number> = {};
  for (const [k, set] of perReason) by_reason[k] = set.size;

  return ok({
    profile: id,
    devices,
    by_reason,
    devices_total: allDevices.size,
    complete: true,
    clients: s.clients.filter((c) => c.profile === id).map((c) => c.name ?? ""),
    is_default: s.defaultProfile === id,
    range: scope.range,
  });
}

export interface Answer {
  status: number;
  body: unknown;
}

const ok = (body: unknown): Answer => ({ status: 200, body });

type Rec = Record<string, unknown>;

/** A lookup provider's managed fields (features/lists/inherit.ts `LOOKUP_LAYERS`): never a layer. */
const LOOKUP_MANAGED = ["id", "name", "module", "preset", "cache_generation", "last_self_test"];

/**
 * The preset layer a `dns` draft's reference gives, as core's presets build it (the captured
 * `quad9`; `nextdns` from the module's code, crates/picket-lookup/src/modules/dns/presets.rs), null
 * for none, or undefined for a reference the demo cannot build.
 */
function dnsPresetLayer(fixtures: Record<string, unknown>, preset: unknown): { id: string; layer: Rec } | null | undefined {
  if (preset === undefined || preset === null) return null;
  const ref = preset as { id?: unknown; params?: unknown };
  const params = (ref.params ?? {}) as Rec;
  if (typeof params !== "object" || Array.isArray(params)) return undefined;
  if (ref.id === "quad9" && Object.keys(params).length === 0) {
    const built = (fixtures["POST /lookup-modules/dns/presets/quad9"] as { body: { config: Rec; category: string | null } }).body;
    return { id: "quad9", layer: { config: built.config, ...(built.category ? { category: built.category } : {}) } };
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
function dnsDraft(fixtures: Record<string, unknown>, body: unknown) {
  const draft: Rec = { ...((body ?? {}) as Rec), module: "dns" };
  const preset = dnsPresetLayer(fixtures, draft.preset);
  if (preset === undefined) return null;
  const defaults = (fixtures["POST /lookup-providers/resolve (dns)"] as { body: { inherited: Rec } }).body.inherited;
  const managed = Object.fromEntries(Object.entries(draft).filter(([k]) => LOOKUP_MANAGED.includes(k)));
  const overrides = Object.fromEntries(Object.entries(draft).filter(([k]) => !LOOKUP_MANAGED.includes(k)));
  const { inherited, effective, provenance } = resolveLayers(defaults, preset, overrides);
  const title = preset?.id === "quad9" ? "Quad9" : "NextDNS";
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

/** How long each stage of a change takes in the demo. */
const BUILD_MS = 3_000;
const PUBLISH_MS = 5_000;
const APPLY_MS = 9_000;

/** The ids the captured fixtures know, to answer a detail read of a seeded object with a real shape. */
const FIXTURE_ID: Record<string, string> = { edges: "e-cacc845b", bundles: "block-common", feeds: "manual-block", "feed-providers": "hagezi", profiles: "default" };

/** Moves builds and rollouts forward to `now`. */
function settle(s: DemoState, now: number) {
  for (const b of s.bundles) {
    const n = b.next;
    if (!n) continue;
    if (now >= n.builtAt) {
      b.head = n.head;
      b.builtAt = n.builtAt;
    }
    if (now >= n.publishedAt) for (const e of s.edges) b.named[e.def.id ?? ""] = n.head;
    if (now >= n.appliedAt) {
      for (const e of s.edges) if (e.online) b.active[e.def.id ?? ""] = n.head;
      b.next = undefined;
    }
  }
  for (const e of s.edges) {
    const c = s.config[e.def.id ?? ""];
    if (c && c.activeAt === null && e.online && now >= c.namedAt + APPLY_MS - PUBLISH_MS) c.activeAt = c.namedAt + APPLY_MS - PUBLISH_MS;
  }
}

/** A configuration change: core names a new configuration for every edge; online edges apply it shortly. */
function publishConfig(s: DemoState, now: number) {
  s.configSeq += 1;
  for (const e of s.edges) s.config[e.def.id ?? ""] = { id: hex(`config:${s.configSeq}`), namedAt: now, activeAt: null };
}

function bundleStatus(b: DemoBundle, now: number, detail: boolean, online: Record<string, boolean> = {}, checks: unknown[] = []) {
  return {
    purpose: b.def.purpose,
    browser_list: null,
    building: !!b.next && now < b.next.builtAt,
    built_at: iso(b.builtAt),
    bundle: b.def.id,
    error: null,
    feed_runs: Object.fromEntries((b.def.feeds ?? []).map((f) => [f.feed ?? "", 3])),
    head: b.head,
    open_alerts: 0,
    stats: null,
    status: "ok",
    ...(detail ? { edges: bundleEdges(b, online), ip_shards: [], shards: [], dry_run: null, safety_checks: checks } : {}),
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
  const named = [
    ...s.bundles.map((b) => ({
      kind: "bundle",
      target: b.def.id ?? "",
      id: b.named[id],
      named_at: iso(b.builtAt),
      active_at: b.active[id] === b.named[id] ? iso(b.builtAt + APPLY_MS) : null,
      lag_s: 9,
    })),
    { kind: "config", target: "", id: c.id, named_at: iso(c.namedAt), active_at: c.activeAt === null ? null : iso(c.activeAt), lag_s: 4 },
  ];
  return { ...template, edge: id, name: e.def.name, online: e.online, last_seen: iso(e.online ? Date.now() - 15_000 : e.lastSeen), config: c.id, config_published_at: iso(c.namedAt), named, rollout: rolloutFromNamed(named, e.online) };
}

function edgeView(e: DemoState["edges"][number], s: DemoState) {
  // The log retention is core's, as the renderer sends it from the settings (#71).
  return { ...e.def, logging: { ...e.def.logging, retention_h: demoRetentionH(s) }, status: { conditions: [], edge: e.def.id, last_seen: iso(e.online ? Date.now() - 15_000 : e.lastSeen), online: e.online } };
}

function detailOf(s: DemoState, r: LogRecord) {
  const listed = LISTED[r.qname];
  const blocked = r.decision === "block" && listed;
  // The same trials the trial pages count the record under (demo/protect.ts).
  const trials = wouldBlocks(s, r);
  return {
    ...r,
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
    lookups: [],
    response: {
      source: r.decision === "allow" ? "answer" : "response",
      incomplete: false,
      wire: null,
      records: r.decision === "allow" ? [`;${r.qname} IN ${r.qtype}`, `${r.qname} 120 IN A 203.0.113.10`] : r.decision === "block" ? [`;${r.qname} IN ${r.qtype}`, `${r.qname} 10 IN A 0.0.0.0`] : [`;${r.qname} IN ${r.qtype}`],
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

const WINDOW_S: Record<string, number> = { "1h": 3600, "6h": 21_600, "24h": 86_400, "72h": 259_200 };

function inWindow(s: DemoState, q: URLSearchParams, now: number): LogRecord[] {
  const from = now - (WINDOW_S[q.get("window") ?? "24h"] ?? 86_400) * 1000;
  const edge = q.get("edge");
  return s.logs.filter((r) => Date.parse(r.ts) >= from && (!edge || edge === "all" || r.edge === edge));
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

function decisionLines(records: LogRecord[], q: URLSearchParams, now: number) {
  const span = WINDOW_S[q.get("window") ?? "24h"] ?? 86_400;
  const step = span <= 3600 ? 60 : span <= 21_600 ? 300 : span <= 86_400 ? 900 : 3600;
  const start = Math.floor((now / 1000 - span) / step) * step;
  const buckets = Math.ceil(span / step);
  return {
    step,
    lines: ["allow", "block", "rewrite", "refused", "servfail"].map((d) => {
      const points: [number, number][] = Array.from({ length: buckets }, (_, i) => [start + i * step, 0]);
      for (const r of records) {
        if (r.decision !== d) continue;
        const i = Math.floor((Date.parse(r.ts) / 1000 - start) / step);
        if (i >= 0 && i < buckets) points[i][1] += 1;
      }
      return { name: "decisions", labels: { decision: d }, edge: null, points };
    }),
  };
}

function searchLogs(s: DemoState, q: URLSearchParams) {
  const from = q.get("from");
  const to = q.get("to");
  const qname = q.get("qname")?.toLowerCase().replace(/\.$/, "");
  const match = q.get("match") ?? "suffix";
  const device = q.get("device");
  const filtered = s.logs.filter((r) => {
    if (from && r.ts < from) return false;
    if (to && r.ts >= to) return false;
    if (q.get("edge") && r.edge !== q.get("edge")) return false;
    if (q.get("source_addr") && r.source_addr !== q.get("source_addr")) return false;
    // The key `/devices` lists: the record's device, or its source address when the edges named none (A-60).
    if (device && (r.device ?? r.source_addr) !== device) return false;
    if (q.get("decision") && r.decision !== q.get("decision")) return false;
    if (q.get("profile") && r.profile !== q.get("profile")) return false;
    if (q.get("bundle") && (r.reason as { bundle?: string } | null)?.bundle !== q.get("bundle")) return false;
    if (qname) {
      const n = r.qname.toLowerCase();
      if (match === "exact" ? n !== qname : match === "suffix" ? n !== qname && !n.endsWith(`.${qname}`) : !n.includes(qname)) return false;
    }
    return true;
  });
  return pageByKey(filtered, q, logCursorKey);
}

function metrics(q: URLSearchParams, now: number) {
  const span = WINDOW_S[q.get("window") ?? "24h"] ?? 86_400;
  const step = span <= 3600 ? 60 : span <= 21_600 ? 300 : span <= 86_400 ? 900 : 3600;
  const start = Math.floor((now / 1000 - span) / step) * step;
  const n = Math.ceil(span / step);
  const names = (q.get("series") ?? "").split(",").filter(Boolean);
  const series = names.map((name, k) => {
    const scale = name.includes("block") ? 12 : name.includes("allow") ? 60 : name.includes("ms") || name.includes("p9") || name.includes("p5") ? 20 : 6;
    const points: [number, number][] = Array.from({ length: n }, (_, i) => {
      const day = Math.sin(((start + i * step) % 86_400) / 86_400 * Math.PI * 2 - 1.2);
      const wobble = Math.sin(i * 1.7 + k * 2.1) * 0.25 + Math.sin(i * 0.31 + k) * 0.2;
      return [start + i * step, Math.max(0, Math.round(scale * (0.75 + 0.5 * day + wobble) * 10) / 10)];
    });
    return { name, labels: {}, edge: null, points };
  });
  return { step_s: step, series };
}

function fixture(s: DemoState, path: string, q: URLSearchParams): Answer | null {
  const fx = s.fixtures;
  const withQuery = q.toString() ? `${path}?${q.toString()}` : path;
  if (withQuery in fx) return ok(fx[withQuery]);
  if (path in fx) return ok(fx[path]);
  // A detail read of a seeded object: the captured object of the same kind, for its shape.
  const m = /^\/([a-z-]+)\/([^/]+)(\/.*)?$/.exec(path);
  if (m && FIXTURE_ID[m[1]]) {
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
  return withSession(withInvestigate(withRevisions(withSettingsVersion(withNetworks(withNetwork(withSystem(rest), publishConfig), publishConfig)))))(s, method, rawPath, q, body, now);
}

function rest(s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number): Answer {
  settle(s, now);
  const path = rawPath.replace(/\/$/, "") || "/";
  const seg = path.split("/").filter(Boolean).map(decodeURIComponent);
  const items = <T>(p: string) => (s.fixtures[p] as { items: T[] }).items;

  // Profiles, trials and the change journal (demo/protect.ts).
  const protection = protect(s, method, path, seg, q, body, now, () => publishConfig(s, now));
  if (protection) return protection;
  // Feed providers, their review and the feeds they add (demo/lists.ts).
  const listed = lists(s, method, path, seg, q, body, now, () => publishConfig(s, now));
  if (listed) return listed;

  if (method === "GET") {
    if (path === "/identity") return ok({ ...(s.fixtures["/identity"] as object), version: "0.1.0-demo" });
    if (path === "/settings") {
      const v = s.fixtures["/settings"] as { settings: Record<string, unknown> };
      return ok({ ...v, settings: { ...v.settings, default_profile: s.defaultProfile } });
    }
    if (path === "/edges") return ok(page(s.edges.map((e) => edgeView(e, s))));
    if (path === "/edges/pending") return ok(page([]));
    if (seg[0] === "edges" && seg.length === 2) {
      const e = s.edges.find((x) => x.def.id === seg[1]);
      return e ? ok(edgeView(e, s)) : notFound("edge");
    }
    if (seg[0] === "edges" && seg[2] === "status") {
      const st = edgeStatus(s, seg[1], s.fixtures["/edges/e-cacc845b/status"] as Record<string, unknown>);
      return st ? ok(st) : notFound("edge");
    }
    // Profiles and edges with live defaults (#71): what each sets here, what it inherits.
    if (seg[0] === "profiles" && seg[2] === "resolved") {
      const p = s.profiles.find((x) => x.id === seg[1]);
      const intent = intents(s, "profiles").get(seg[1]);
      if (!p) return notFound("profile");
      // What it runs with is what a read of it answers (its `system` included).
      if (intent) return ok({ ...profileIntentView({ ...intent, system: p.system }), effective: p });
      return ok(profileView(p as Record<string, unknown>));
    }
    if (seg[0] === "edges" && seg[2] === "resolved") {
      const e = s.edges.find((x) => x.def.id === seg[1]);
      if (!e) return notFound("edge");
      const intent = intents(s, "edges").get(seg[1]);
      const runs = edgeView(e, s) as Record<string, unknown>;
      const { status: _status, listeners: _listeners, ...def } = runs;
      return ok(intent ? { ...edgeIntentView(intent, demoRetentionH(s)), effective: def } : edgeResolvedView(runs));
    }
    if (path === "/profiles") return ok(page(s.profiles));
    if (seg[0] === "profiles" && seg.length === 2) {
      const p = s.profiles.find((x) => x.id === seg[1]);
      return p ? ok(p) : notFound("profile");
    }
    if (path === "/clients") return ok(page(s.clients));
    if (seg[0] === "clients" && seg.length === 2) {
      const c = s.clients.find((x) => x.name === seg[1]);
      return c ? ok(c) : notFound("client");
    }
    // What each device gets is core's (`configured`, a device's protection, a profile's reach: A-4),
    // compiled once per response from current client and admission data.
    if (path === "/devices") {
      const { items } = buildDemoDeviceSnapshot(s);
      return ok({ items, total: items.length, complete: true, next_cursor: null });
    }
    const protection = demoProtectionAnswer(s, path, q, now) ?? demoReachAnswer(s, path, q, now);
    if (protection !== null) return protection;
    if (path === "/feeds") return ok(page(s.feeds));
    if (seg[0] === "feeds" && seg.length === 2) {
      const f = s.feeds.find((x) => x.id === seg[1]);
      return f ? ok(f) : notFound("feed");
    }
    if (path === "/feed-status") {
      const known = items<Record<string, unknown>>("/feed-status");
      const template = known[0];
      const extra = s.feeds
        .filter((f) => !known.some((k) => k.feed === f.id))
        .map((f) => ({ ...template, feed: f.id, name: f.name, provider: f.provider, manual: !f.provider, pending_update: null, totals: { browser: 0, dns: f.id?.startsWith("hagezi") ? 184_000 : 240, ip: 0 } }));
      return ok(page([...known, ...extra]));
    }
    if (path === "/bundles") return ok(page(s.bundles.map((b) => b.def)));
    if (path === "/bundle-status") return ok(s.bundles.map((b) => bundleStatus(b, now, false)));
    if (seg[0] === "bundles" && seg.length >= 2) {
      const b = s.bundles.find((x) => x.def.id === seg[1]);
      if (!b) return notFound("bundle");
      if (seg.length === 2) return ok(b.def);
      if (seg[2] === "status") return ok(bundleStatus(b, now, true, Object.fromEntries(s.edges.map((e) => [e.def.id ?? "", e.online])), safetyChecks(s, b.def.id ?? "")));
      if (seg[2] === "explain") {
        const name = (q.get("name") ?? "").toLowerCase().replace(/\.$/, "");
        const l = LISTED[name];
        const hit = l && l.bundle === b.def.id && (b.def.feeds ?? []).some((f) => f.feed === l.feed);
        return ok({
          bundle: b.def.id,
          name,
          outcome: hit ? "block" : "none",
          step: hit ? "block" : null,
          feed_runs: Object.fromEntries((b.def.feeds ?? []).map((f) => [f.feed ?? "", 3])),
          matches: hit ? [{ feed: l.feed, rule: l.rule, line: l.line, role: "decisive", format: "adblock", rule_type: "dns", value: name }] : [],
        });
      }
      if (seg[2] === "safety-findings") return ok({ alerts: [], counts: { warn: 0, allow: 0, complete: true }, findings: page([]) });
    }
    if (path === "/logs") return ok(searchLogs(s, q));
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
      const records = inWindow(s, q, now);
      const kind = q.get("kind");
      if (kind === "clients") return ok({ items: top(records, (r) => r.device) });
      return ok({ items: top(records.filter((r) => (kind === "blocked" ? r.decision === "block" : r.decision === "allow")), (r) => r.qname) });
    }
    if (path === "/query-summary") {
      const device = q.get("device");
      const profile = q.get("profile");
      const records = inWindow(s, q, now).filter((r) => (device ? r.device === device : profile ? r.profile === profile : true));
      const d = decisionLines(records, q, now);
      const devices = new Map<string, { key: string; queries: number; blocked: number }>();
      for (const r of records) {
        const k = r.device ?? r.source_addr;
        const c = devices.get(k) ?? { key: k, queries: 0, blocked: 0 };
        c.queries += 1;
        if (r.decision === "block") c.blocked += 1;
        devices.set(k, c);
      }
      return ok({
        queries: records.length,
        blocked: records.filter((r) => r.decision === "block").length,
        decisions: d.lines,
        step_s: d.step,
        devices: [...devices.values()].sort((a, b) => b.queries - a.queries),
        top: top(records, (r) => r.qname),
        top_blocked: top(records.filter((r) => r.decision === "block"), (r) => r.qname),
        temporary_allows: [],
      });
    }
    if (path === "/metrics") return ok(metrics(q, now));
    if (path === "/temp-allows") return ok(page([]));
    return fixture(s, path, q) ?? notFound("UI API endpoint");
  }

  // The changes the validated journeys make. Anything else is refused, so the demo never pretends.
  if (seg[0] === "clients") {
    if (method === "PUT" && path === "/clients/order") {
      const names = (body as { names: string[] }).names;
      s.clients = names.map((n, i) => ({ ...s.clients.find((c) => c.name === n)!, position: i }));
      publishConfig(s, now);
      return ok({ id: "", entity: null, warnings: [] });
    }
    const def = body as ClientDef;
    if (method === "POST" && seg.length === 1) {
      if (!def.name) return { status: 422, body: { error: { code: "invalid", message: "a client needs a name", issues: [{ path: "name", message: "is required" }] } } };
      if (s.clients.some((c) => c.name === def.name)) return { status: 409, body: { error: { code: "conflict", message: `a client named ${def.name} exists` } } };
      const created = { ...def, position: s.clients.length };
      s.clients.push(created);
      publishConfig(s, now);
      return ok({ id: created.name, entity: created, warnings: [] });
    }
    const i = s.clients.findIndex((c) => c.name === seg[1]);
    if (i < 0) return notFound("client");
    const referencingProfiles = (name: string) =>
      s.profiles.filter((p) => (p.admitted_sources ?? []).some((r) => "client" in r && r.client === name));
    if (method === "PUT") {
      // Mirrors core `config::store::take_id`: a client's name/id never changes on PUT, whether referenced or not.
      if (def.name && def.name !== seg[1]) {
        return {
          status: 422,
          body: {
            error: {
              code: "invalid",
              message: `a client id never changes ("${seg[1]}" can't become "${def.name}"); create a new one instead`,
            },
          },
        };
      }
      s.clients[i] = { ...def, name: seg[1], position: s.clients[i].position };
      publishConfig(s, now);
      return ok({ id: seg[1], entity: s.clients[i], warnings: [] });
    }
    if (method === "DELETE") {
      const refs = referencingProfiles(seg[1]);
      if (refs.length > 0) {
        return {
          status: 422,
          body: {
            error: {
              code: "validation",
              message: "validation failed",
              issues: refs.map((p) => ({
                severity: "error",
                entity: "profile",
                id: p.id,
                field: "admitted_sources",
                code: "unknown_client",
                message: `no client entry "${seg[1]}"`,
              })),
            },
          },
        };
      }
      s.clients.splice(i, 1);
      publishConfig(s, now);
      return ok({ id: seg[1], entity: null, warnings: [] });
    }
  }
  if (method === "PUT" && path === "/settings") {
    const patch = body as { default_profile?: string | null };
    if ("default_profile" in patch) {
      s.defaultProfile = patch.default_profile ?? null;
      publishConfig(s, now);
      return ok({});
    }
  }
  // A `dns` draft's view (#12): its overrides applied over what it inherits. Saving a provider is
  // not part of the demo; a preset the demo cannot build is not supported (the answer at the end).
  if (method === "POST" && path === "/profile-drafts/resolve") return ok(profileIntentView((body ?? {}) as Record<string, unknown>));
  // A draft's view has the installation's log retention, as core gives it (#71).
  if (method === "POST" && path === "/edge-drafts/resolve") return ok(edgeIntentView((body ?? {}) as Record<string, unknown>, demoRetentionH(s)));
  if (method === "POST" && path === "/lookup-modules/dns/resolve") {
    const view = dnsDraft(s.fixtures, body);
    if (view) return ok(view);
  }
  if (method === "PUT" && seg[0] === "bundles" && seg.length === 2) {
    const b = s.bundles.find((x) => x.def.id === seg[1]);
    if (!b) return notFound("bundle");
    b.def = { ...(body as BundleDef), id: b.def.id };
    const version = Number(/:(\d+)$/.exec(b.next?.head ?? "")?.[1] ?? 1) + Math.floor(now / 1000);
    b.next = { head: hex(`bundle:${b.def.id}:${version}`), builtAt: now + BUILD_MS, publishedAt: now + PUBLISH_MS, appliedAt: now + APPLY_MS };
    return ok({ id: b.def.id, entity: b.def, warnings: [] });
  }
  return { status: 405, body: { error: { code: "demo", message: "The demo data does not support this change. Run against a core to make it." } } };
}
