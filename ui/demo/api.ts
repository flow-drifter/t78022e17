// The demo's stand-in for core's UI API (DESIGN §10): answers `/api/ui/v1/*` from the seeded
// state, applies the changes the validated journeys make (clients, the default profile, profiles, a
// bundle's feeds) and lets them travel to the edges over a few seconds, the way a real save is
// built, published and applied. Everything else is answered from core's captured fixtures.
import type { BundleDef, ClientDef, LogRecord, SeenDevice } from "../src/api/types";
import type { components, Protection } from "../src/api/schema";
import { diagnostics } from "./diagnostics";
import { withInvestigate } from "./investigate";
import { withNetwork } from "./network";
import { lists, safetyChecks } from "./lists";
import { protect, wouldBlocks } from "./protect";
import { withSession } from "./session";
import { demoRetentionH, withClientRevisions, withRevisions, withSettingsVersion, withSystem } from "./system";
import { LISTED, feedEntries, hex, iso, lastSeenOf, logCursorKey, pageByKey, type DemoBundle, type DemoState } from "./seed";
import { rolloutFromNamed, rolloutItem } from "../src/test/rollout";
import { uniFi } from "./unifi";
import { deviceAnswers, type EntryFor } from "../src/test/device-answers";
import { resolveLayers } from "../src/test/layers";
import { intents } from "./intents";
import { edgeIntentView, edgeView as edgeResolvedView, profileIntentView, profileView } from "../src/test/local-core";

/** The demo's client matcher: a MAC, else an IPv4 address in an entry's range (the app's own matcher has IPv6 too). */
const demoEntryFor: EntryFor = (d, clients) => {
  const mac = (d.mac ?? "").toLowerCase();
  const byMac = mac ? clients.find((c) => (c.macs ?? []).some((m) => m.toLowerCase() === mac)) : undefined;
  if (byMac) return { entry: byMac, matchedBy: "mac" };
  const v4 = (a: string) => a.split(".").reduce((n, x) => n * 256 + Number(x), 0);
  const inRange = (a: string, r: string) => {
    const [net, bits = "32"] = r.split("/");
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(a) || !/^\d+\.\d+\.\d+\.\d+$/.test(net)) return a === net;
    const size = 2 ** (32 - Number(bits));
    return Math.floor(v4(a) / size) === Math.floor(v4(net) / size);
  };
  const byRange = clients.find((c) => (c.source_ips ?? []).some((r) => d.addresses.some((a) => inRange(a, r))));
  return byRange ? { entry: byRange, matchedBy: "source_range" } : null;
};
const { configuredFor, deviceAnswer, protectionAnswer, reachAnswer } = deviceAnswers(demoEntryFor);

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

/** A bundle's entries as its build stored them: shards in memory, none on disk. */
function bundleShards(s: DemoState, b: DemoBundle) {
  const keys = (b.def.feeds ?? []).reduce((n, m) => n + feedEntries(s, s.feeds.find((f) => f.id === m.feed) ?? {}), 0);
  const count = Math.ceil(keys / 200_000);
  return Array.from({ length: count }, (_, shard) => {
    const mine = Math.floor(keys / count) + (shard < keys % count ? 1 : 0);
    return { part: "hot", shard, keys: mine, base: hex(`shard:${b.def.id}:${shard}`), created_at: iso(b.builtAt - 3 * 86_400_000), deltas: 2, overlay_entries: Math.min(mine, 310), mem_bytes: mine * 11, disk_bytes: 0 };
  });
}

function bundleStatus(s: DemoState, b: DemoBundle, now: number, detail: boolean) {
  const shards = bundleShards(s, b);
  const keys = shards.reduce((n, x) => n + x.keys, 0);
  const bytes = shards.reduce((n, x) => n + x.mem_bytes, 0);
  const captured = (s.fixtures["/bundle-status"] as { bundle: string; stats: object }[]).find((x) => x.bundle === "block-common");
  const online = Object.fromEntries(s.edges.map((e) => [e.def.id ?? "", e.online]));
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
  const mode = e.def.unifi?.gateway?.mode;
  const state = { enforce: "enforcing", monitor: "monitoring", off: "off" }[mode ?? "off"];
  const gateway = mode && { mode, state, uplinks: ["WAN"], reasons: [],
    families: ["ipv4", "ipv6"].map(family => ({ family, state: mode === "off" ? "off" : "verified", misses: 0 })) };
  return { ...template, gateway, edge: id, name: e.def.name, online: e.online, last_seen: lastSeenOf(e), config: c.id, config_revision: s.configSeq, config_published_at: iso(c.namedAt), named, rollout: rolloutFromNamed(named, e.online) };
}

function edgeView(e: DemoState["edges"][number], s: DemoState) {
  // The log retention is core's, as the renderer sends it from the settings (#71).
  return { ...e.def, logging: { ...e.def.logging, retention_h: demoRetentionH(s) }, status: { conditions: [], edge: e.def.id, last_seen: lastSeenOf(e), online: e.online } };
}

function detailOf(s: DemoState, r: LogRecord) {
  const listed = LISTED[r.qname];
  const blocked = r.decision === "block" && listed;
  // The same trials the trial pages count the record under (demo/protect.ts).
  const trials = wouldBlocks(s, r);
  return {
    ...r,
    device_context: s.unifi.contexts.get(r.id),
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
  const before = { ...s.config };
  const a = withSession(withInvestigate(withClientRevisions(withRevisions(withSettingsVersion(withNetwork(withSystem(rest), publishConfig))))))(s, method, rawPath, q, body, now);
  return method === "GET" ? a : withEffects(s, rawPath, before, a);
}

/**
 * A configuration write's answer with what the change sets in motion (`Effects`): the edges it named
 * a new configuration for, and the revision their statuses report from then on. A bundle's save has
 * none: it reaches the edges with its build, not with a configuration.
 */
function withEffects(s: DemoState, path: string, before: DemoState["config"], a: Answer): Answer {
  const changed = Object.entries(s.config).filter(([edge, c]) => c.id !== before[edge]?.id);
  const outcome = Array.isArray((a.body as { warnings?: unknown } | undefined)?.warnings) && !path.startsWith("/bundles");
  if (a.status >= 300 || !(outcome || (path === "/settings" && changed.length > 0))) return a;
  const effects: components["schemas"]["Effects"] = {
    builds: [],
    edges: changed.map(([edge]) => edge),
    edge_configs: Object.fromEntries(changed.map(([edge, c]) => [edge, c.id])),
    blocked: {},
    none: changed.length === 0,
    revision: s.configSeq,
  };
  return { ...a, body: { ...(a.body as object), effects } };
}

/** What `deviceAnswers` reads: the client entries, the default profile and, where an answer lists them, the seen devices. */
function configLookup(clients: ClientDef[], defaultProfile: string | null, devices: SeenDevice[] = []) {
  const answers = new Map<string, unknown>([
    ["/clients", { items: clients }],
    ["/settings", { settings: { default_profile: defaultProfile } }],
    ["/devices", { items: devices }],
  ]);
  return (path: string) => answers.get(path);
}

/** The seen devices with the profile the clients and the default profile give each (`configured`, A-4). */
function seenDevices(s: DemoState, clients = s.clients, defaultProfile = s.defaultProfile): SeenDevice[] {
  const lookup = configLookup(clients, defaultProfile);
  // An edge with its own controller is integrated.
  return s.devices.map((d) =>
    d.edge && s.unifi.controllers[d.edge] ? { ...d, client: null, configured: { reason: "unifi_assignment" } } : { ...d, configured: configuredFor(d, lookup) },
  );
}

const nameTaken = (def: ClientDef): Answer => ({ status: 409, body: { error: { code: "conflict", message: `a client named ${def.name} exists` } } });

/** The client entries after a write, or core's refusal of it: a save and its preview work it out alike. */
function changedClients(clients: ClientDef[], op: "create" | "put" | "delete", id: string | null | undefined, def: ClientDef): ClientDef[] | Answer {
  // A name is an entry's id: a new entry or a rename can't take another's.
  const taken = op !== "delete" && def.name !== id && clients.some((c) => c.name === def.name);
  if (op === "create") {
    if (!def.name) return { status: 422, body: { error: { code: "invalid", message: "a client needs a name", issues: [{ path: "name", message: "is required" }] } } };
    if (taken) return nameTaken(def);
    return [...clients, { ...def, position: clients.length }];
  }
  if (!clients.some((c) => c.name === id)) return notFound("client");
  if (taken) return nameTaken(def);
  return op === "delete" ? clients.filter((c) => c.name !== id) : clients.map((c) => (c.name === id ? { ...def, position: c.position } : c));
}

const IMPACT_WINDOW_S = 3 * 86_400;

/**
 * `POST config/impact` for the writes the device, client and default profile forms preview: which
 * seen devices get another profile. Null for any other write, which the demo doesn't work out.
 */
function impact(s: DemoState, change: components["schemas"]["ImpactBody"], now: number): Answer | null {
  const none = { feeds_added: [], feeds_deleted: [], notes: [] };
  const patch = (change.body ?? {}) as ClientDef & { default_profile?: string | null };
  let clients = s.clients;
  let defaultProfile = s.defaultProfile;
  if (change.kind === "client") {
    const after = changedClients(clients, change.op, change.id, patch);
    if (!Array.isArray(after)) {
      const { issues = [], ...error } = (after.body as { error: { code: string; message: string; issues?: unknown[] } }).error;
      return ok({ accepted: false, refusal: { status: after.status, ...error }, issues, affected: { profiles: [], clients: [], edges: [], builds: [] }, ...none });
    }
    clients = after;
  } else if (change.kind === "settings" && change.op === "put" && patch.default_profile !== undefined) defaultProfile = patch.default_profile;
  else return null;
  const profiles = defaultProfile === s.defaultProfile ? [] : [s.defaultProfile, defaultProfile].filter((p) => p !== null).sort((a, b) => a.localeCompare(b));
  const edited = change.kind === "client" ? [change.id, patch.name] : [];
  const seen = new Set(s.logs.filter((r) => profiles.includes(r.profile ?? "") && Date.parse(r.ts) >= now - IMPACT_WINDOW_S * 1000).map((r) => r.device ?? r.source_addr));
  const after = new Map(seenDevices(s, clients, defaultProfile).map((d) => [d.key, d.configured]));
  const items = seenDevices(s)
    .map((d) => ({ key: d.key, last_seen: d.last_seen ?? "", before: d.configured, after: after.get(d.key) }))
    .filter((d) => JSON.stringify(d.before) !== JSON.stringify(d.after))
    .sort((a, b) => b.last_seen.localeCompare(a.last_seen))
    .map(({ last_seen: _last_seen, ...d }) => d);
  return ok({
    accepted: true,
    refusal: null,
    issues: [],
    affected: {
      profiles,
      clients: [...new Set([...s.clients, ...clients].filter((c) => edited.includes(c.name) || profiles.includes(c.profile ?? "")).map((c) => c.name ?? ""))].sort((a, b) => a.localeCompare(b)),
      devices_seen: profiles.length > 0 ? { count: seen.size, window_s: IMPACT_WINDOW_S, complete: true } : null,
      devices_changed: { items, window_s: IMPACT_WINDOW_S, complete: true },
      edges: s.edges.map((e) => e.def.id),
      builds: [],
    },
    ...none,
    notes: profiles.map((p) => `Profile ${p} is the default for devices without a matching client entry on standalone edges`),
  });
}

function rest(s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number): Answer {
  settle(s, now);
  const path = rawPath.replace(/\/$/, "") || "/";
  const seg = path.split("/").filter(Boolean).map(decodeURIComponent);

  if (seg[0] === "unifi") return uniFi(s, method, seg, q, body, now);

  // Profiles, trials and the change journal (demo/protect.ts).
  const protection = protect(s, method, path, seg, q, body, now, () => publishConfig(s, now));
  if (protection) return protection;
  // Feed providers, their review and the feeds they add (demo/lists.ts).
  const listed = lists(s, method, path, seg, q, body, now, () => publishConfig(s, now));
  if (listed) return listed;

  if (method === "GET") {
    if (path === "/identity") return ok({ ...(s.fixtures["/identity"] as object), services: { downloads: "", downloads_http: null, metrics: null }, version: "0.1.0-demo" });
    if (path === "/browser-extension") return ok({ items: s.extension().map((b) => b.view) });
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
    // What each device gets is core's (`configured`, a device's protection, a profile's reach: A-4).
    const lookup = configLookup(s.clients, s.defaultProfile, seenDevices(s));
    if (path === "/devices") {
      const items = seenDevices(s);
      return ok({ items, total: items.length, complete: true, next_cursor: null });
    }
    const device = deviceAnswer(path, lookup);
    if (device !== undefined) return device ? ok(device) : notFound("device");
    const protection = protectionAnswer(path, lookup) as Protection | undefined;
    if (protection?.configured.reason === "unifi_assignment") {
      // Use the policy on the retained queries even after the operator edits a group.
      protection.observed = [];
      for (const r of s.logs) {
        if (r.device !== protection.device || r.ts < protection.range.from) continue;
        const row = protection.observed.find(o => o.edge === r.edge && o.listener === r.listener &&
          o.profile === r.profile && o.selected === r.selected);
        if (row) row.queries++;
        else protection.observed.push({ edge: r.edge, listener: r.listener, profile: r.profile, selected: r.selected, queries: 1, last_seen: r.ts });
      }
    }
    if (protection) return ok(protection);
    const reach = reachAnswer(path, lookup);
    if (reach !== undefined) return ok(reach);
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
      const after = changedClients(s.clients, "create", null, def);
      if (!Array.isArray(after)) return after;
      s.clients = after;
      publishConfig(s, now);
      return ok({ id: def.name, entity: after.at(-1), warnings: [] });
    }
    if (method === "PUT") {
      const after = changedClients(s.clients, "put", seg[1], def);
      if (!Array.isArray(after)) return after;
      s.clients = after;
      for (const d of s.devices) if (d.client === seg[1]) d.client = def.name ?? d.client;
      publishConfig(s, now);
      return ok({ id: def.name, entity: after.find((c) => c.name === def.name), warnings: [] });
    }
    if (method === "DELETE") {
      const after = changedClients(s.clients, "delete", seg[1], {});
      if (!Array.isArray(after)) return after;
      s.clients = after;
      for (const d of s.devices) if (d.client === seg[1]) d.client = null;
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
  if (method === "POST" && path === "/config/impact") {
    const preview = impact(s, body as components["schemas"]["ImpactBody"], now);
    if (preview) return preview;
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
