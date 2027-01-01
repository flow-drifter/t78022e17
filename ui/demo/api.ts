// The demo's stand-in for core's UI API (DESIGN §10): answers `/api/ui/v1/*` from the seeded
// state, applies the changes the validated journeys make (profiles, a bundle's
// feeds) and lets them travel to the edges over a few seconds, the way a real save is
// built, published and applied. Everything else is answered from core's captured fixtures.
import type { BundleDef } from "../src/api/types";
import type { components } from "../src/api/schema";
import { diagnostics } from "./diagnostics";
import { withInvestigate } from "./investigate";
import { edgeMetrics } from "./edge-metrics";
import { lists } from "./lists";
import { protect } from "./protect";
import { demoRetentionH, withRevisions, withSettingsVersion, withSystem } from "./system";
import { feedRuns, iso, lastSeenOf, publishConfig, RELEASE, settleBuild, startBuild, type DemoBundle, type DemoState } from "./seed";
import { uniFi } from "./unifi";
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

/** A lookup provider's managed fields: never a layer. */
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
      rules: [{ id: "cf5ec000000040008000000000000001", reason: "Blocked (EDE 15, 16, or 17)", when: { ede: [15, 16, 17] }, verdict: "block" }],
      self_test: { name: "malware.testcategory.com", expect: "block", cron: "0 * * * *" },
    };
    return { id: "cloudflare-security", layer: { config, category: "security" } };
  }
  if (ref.id === "nextdns" && Object.keys(params).every((k) => k === "self_test")) {
    const name = typeof params.self_test === "string" ? params.self_test.trim() : "";
    const config: Rec = {
      qtype: "A",
      rules: [
        { id: "aecd0000000040008000000000000001", reason: "Blocked (EDE 15, 16, or 17)", when: { ede: [15, 16, 17] }, verdict: "block" },
        { id: "aecd0000000040008000000000000002", reason: "Sinkholed (0.0.0.0 or ::)", when: { answers_in: ["0.0.0.0", "::"] }, verdict: "block" },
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
/** Moves builds forward to `now`. */
function settle(s: DemoState, now: number) {
  for (const b of s.bundles) settleBuild(s, b, now);
}

function bundleStatus(s: DemoState, b: DemoBundle, now: number) {
  const keys = Object.values(b.built).reduce((n, x) => n + x, 0);
  const bytes = keys * 11;
  const captured = (s.fixtures["/bundle-status"] as { bundle: string; stats: object }[]).find((x) => x.bundle === "block-common");
  const currentRuns = feedRuns(s, b);
  const behind_feeds = Object.entries(currentRuns)
    .filter(([feed, run]) => !Object.hasOwn(b.runs, feed) || b.runs[feed]! < run)
    .map(([feed]) => feed)
    .sort((a, b) => a.localeCompare(b));
  return {
    purpose: b.def.purpose,
    browser_list: null,
    attempt: 1,
    building: !!b.next && now < b.next.builtAt,
    built_at: iso(b.builtAt),
    bundle: b.def.id,
    error: null,
    feed_runs: b.runs,
    behind_feeds,
    head: b.head,
    open_alerts: s.alerts.filter((a) => a.state === "open" && a.bundle === b.def.id).length,
    previous: "version",
    compiled_totals: { dns_keys: keys, hot_keys: keys, cold_keys: 0, wildcard_patterns: 0, regex_patterns: 0, rich_rules: 0, ip_runs: 0, browser_rules: 0, suricata_signatures: 0 },
    stats: { ...captured?.stats, entries_read: keys, hot_keys: keys, hot_bytes: bytes, edge_mem_bytes: bytes, shards: Math.ceil(keys / 200_000) },
    status: "ok",
  };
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

/**
 * The demo's answer to a UI API request: the Investigate area's (demo/investigate.ts) and the
 * System area's (demo/system.ts) around everything else. Each answers what is its own and passes on the rest.
 */
export function handle(s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now = Date.now()): Answer {
  // What earlier changes set off by now comes first, so the effects below are this request's own.
  settle(s, now);
  const before = { config: { ...s.config }, builds: new Map(s.bundles.map((b) => [b, b.next])) };
  const a = withInvestigate(withRevisions(withSettingsVersion(withSystem(rest))))(s, method, rawPath, q, body, now);
  return method === "GET" ? a : withEffects(s, rawPath, before, a);
}

/**
 * A configuration write's answer with what the change sets in motion (`Effects`): the bundles it
 * builds again, the edges it names a new configuration for (now, or once those builds are
 * published) and the revision their statuses report from then on. A bundle's save has none: it
 * reaches the edges with its build, not with a configuration.
 */
function withEffects(s: DemoState, path: string, before: { config: DemoState["config"]; builds: Map<DemoBundle, DemoBundle["next"]> }, a: Answer): Answer {
  const changed = Object.entries(s.config).filter(([edge, id]) => id !== before.config[edge]);
  const outcome = Array.isArray((a.body as { warnings?: unknown } | undefined)?.warnings) && !path.startsWith("/bundles") && !path.endsWith("/file/lines");
  if (a.status >= 300 || !(outcome || (path === "/settings" && changed.length > 0))) return a;
  const builds = s.bundles.filter((b) => b.next && b.next !== before.builds.get(b));
  const edges = s.edges.map((e) => e.def.id ?? "").filter((edge) => builds.length > 0 || changed.some(([x]) => x === edge));
  const effects: components["schemas"]["Effects"] = {
    builds: builds.map((b) => b.def.id ?? ""),
    edges,
    edge_configs: Object.fromEntries(changed),
    blocked: {},
    none: builds.length === 0 && edges.length === 0,
    // A change that waits for its builds is in the configuration named once they are published.
    revision: changed.length === 0 && builds.length > 0 ? s.configSeq + 1 : s.configSeq,
  };
  return { ...a, body: { ...(a.body as object), effects } };
}

function rest(s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number): Answer {
  settle(s, now);
  const path = rawPath.replace(/\/$/, "") || "/";
  const seg = path.split("/").filter(Boolean).map(decodeURIComponent);

  if (seg[0] === "unifi") return uniFi(s, method, seg, q, body, now);

  const req = { method, path, seg, q, body, now, publish: () => publishConfig(s) };
  // Profiles and trials (demo/protect.ts).
  const protection = protect(s, req);
  if (protection) return protection;
  // Feed providers and feeds (demo/lists.ts).
  const listed = lists(s, req);
  if (listed) return listed;

  if (method === "GET") {
    if (path === "/identity") return ok({ ...(s.fixtures["/identity"] as object), services: { downloads: "", root: "", downloads_http: null, metrics: null }, version: RELEASE, started_at: iso(s.startedAt - 9 * 86_400_000) });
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
      const { status: _status, gateway_id, ...runs } = e.def;
      // The log retention is core's, as the renderer sends it from the settings.
      const def = { ...runs, logging: { ...runs.logging, retention_h: demoRetentionH(s) } };
      return ok(intent ? { ...edgeIntentView(intent, demoRetentionH(s)), effective: def } : edgeResolvedView({ ...def, gateway_id }));
    }
    if (seg[0] === "diagnostics") return diagnostics(s, seg, q, now) ?? notFound("UI API endpoint");
    if (path === "/bundle-status") return ok(s.bundles.map((b) => bundleStatus(s, b, now)));
    if (path === "/metrics") {
      const r = rangeOf(q, now);
      return r.ok ? ok(metrics(s, q, r.range)) : r.answer;
    }
    return notFound("UI API endpoint");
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
    const next = body as BundleDef;
    const downloaded = (id?: string) => s.feeds.some((f) => f.id === id && (f.provider || f.picket));
    if (b.def.purpose === "ignore" && next.feeds?.some((m) => downloaded(m.feed))) {
      return { status: 422, body: { error: { code: "ignore_not_manual", message: "an ignore bundle takes manual feeds only" } } };
    }
    // Picket's entries stay Picket's, on or off.
    const picket = [...(b.def.picket ?? []), ...(b.def.picket_off ?? [])].filter((id) => next.feeds?.some((f) => f.feed === id));
    b.def = { ...next, id: b.def.id, picket };
    startBuild(s, b, now);
    return ok({ id: b.def.id, entity: b.def, warnings: [] });
  }
  return { status: 405, body: { error: { code: "demo", message: "The demo data does not support this change. Run against a core to make it." } } };
}
