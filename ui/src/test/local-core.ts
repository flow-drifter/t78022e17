// Core's profiles and edges with live defaults (#71, decision record 0220; core's
// `config::profile_live` and `config::edge_live`), for the tests: core's view of a saved one
// (`/resolved`) and of a draft (`POST profile-drafts/resolve`, `POST edge-drafts/resolve`),
// resolved by core's rules (test/layers.ts) from core's code defaults (as its OpenAPI document
// states them) and, for an edge, its platform's layer.
//
// A test serves profiles and edges whole, as core reads them back. Their intent is taken to be
// what differs from what they inherit: what a form of this UI saved, which sends the settings set
// here only.
import fixtures from "./fixtures/core.json";
import { difference, view } from "./feed-core";
import { isPlain } from "./layers";

type Rec = Record<string, unknown>;

const PROFILE_MANAGED = ["id", "name", "system", "admitted_sources", "allow", "block", "upstream_group", "forward_zones", "lookup_providers", "trial_bundles"];
const PROFILE_LEAVES = ["block_response", "ttl"];
const EDGE_MANAGED = ["id", "name", "key", "platform", "created_at", "unifi"];
const EDGE_MANAGED_PATHS = [["firewall", "interfaces"], ["firewall", "always_reachable"], ["firewall", "exempt_sources"], ["logging", "retention_h"]];

function without(v: unknown, keys: string[]): Rec {
  const out: Rec = {};
  if (isPlain(v)) for (const [k, x] of Object.entries(v)) if (!keys.includes(k)) out[k] = x;
  return out;
}

/** Only the keys `known` has, at any depth. */
function known(v: Rec, shape: Rec, leaves: readonly string[] = [], prefix = ""): Rec {
  const out: Rec = {};
  for (const [k, x] of Object.entries(v)) {
    if (!Object.hasOwn(shape, k)) continue;
    const path = prefix ? `${prefix}.${k}` : k;
    // A declared leaf is kept whole: a blocked reply's addresses are its own.
    out[k] = isPlain(x) && isPlain(shape[k]) && !leaves.includes(path) ? known(x, shape[k], leaves, path) : x;
  }
  return out;
}

/** `ProfileDef`'s defaults (config/model.rs), less its own fields. */
function profileDefaults(): Rec {
  return {
    before_answer_budget_ms: 150,
    block_response: { ttl: 10, type: "null_ip" },
    browser_list: { enabled: false },
    firewall: { add_entries: true, confirm_before_answer: false, grace_s: 120, granularity: "per_device", on_full: "reply_anyway" },
    private_reverse: "nxdomain",
    query_log: "all",
    response_checks: "skip_after_allow",
    temporary_allows: { ips: false, max_active: 50, max_duration: "1d", rate_per_hour: 20, self_service: false },
    traffic_alerts: { feed_categories: ["security"], lookup_providers: null },
    ttl: { max: 300, min: 0 },
  };
}

/** Core's view of a profile's intent (a draft's, or a saved profile's). */
export function profileIntentView(stored: Rec) {
  return view(normalized(stored, PROFILE_LEAVES, profileDefaults()), PROFILE_MANAGED, PROFILE_LEAVES, profileDefaults(), null, "profile");
}

/** `v` without empty objects, at any depth: an empty object sets nothing (#71). */
function pruned(v: unknown): unknown {
  if (!isPlain(v)) return v;
  const out: Rec = {};
  for (const [k, x] of Object.entries(v)) {
    const y = pruned(x);
    if (!(isPlain(y) && Object.keys(y).length === 0)) out[k] = y;
  }
  return out;
}

/** An intent as core keeps it (#71): no empty object, and each leaf it sets whole, its other fields the defaults'. */
function normalized(stored: Rec, leaves: readonly string[], defaults: Rec): Rec {
  const out = pruned(stored) as Rec;
  for (const leaf of leaves) if (isPlain(out[leaf])) out[leaf] = { ...(defaults[leaf] as Rec), ...(out[leaf]) };
  return out;
}

/** Core's log retention for every edge, as the renderer sends it (edges/render.rs `log_retention_h`): the query-log retention in whole hours, rounded up, at least 1. */
export function edgeRetentionH(queryLogs: string = (fixtures["/settings"] as { settings: { retention: { query_logs: string } } }).settings.retention.query_logs): number {
  const secs = durationSecs(queryLogs);
  return secs === null ? 72 : Math.max(1, Math.ceil(secs / 3600));
}

/** A duration as core reads one (picket-api `DurationStr::parse`): a bare number of seconds, or `<n><unit>` sums of `s`, `m`, `h`, `d` and `w` (`1w`, `1d12h`). */
export function durationSecs(text: string): number | null {
  const t = text.trim();
  if (/^\d+$/.test(t)) return Number(t);
  const units: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86_400, w: 604_800 };
  let total = 0;
  let rest = t;
  while (rest !== "") {
    const m = /^(\d+)([smhdw])/.exec(rest);
    if (!m) return null;
    total += Number(m[1]) * (units[m[2] ?? ""] ?? 0);
    rest = rest.slice(m[0].length);
  }
  return t === "" ? null : total;
}

/** Core's view of a profile a test serves whole: its intent is what differs from the defaults. */
export function profileView(entity: Rec) {
  const own = Object.fromEntries(Object.entries(entity).filter(([k]) => PROFILE_MANAGED.includes(k)));
  const rest = known(without(entity, PROFILE_MANAGED), profileDefaults(), PROFILE_LEAVES);
  const overrides = (difference(profileDefaults(), rest, PROFILE_LEAVES) as Rec | undefined) ?? {};
  // What it runs with is what a read of it answers: the two never disagree (#71).
  return { ...profileIntentView({ ...own, ...overrides }), effective: entity };
}

/** `EdgeSettings`' defaults (config/model.rs), less the edge's own fields. */
function edgeDefaults(): Rec {
  return {
    auto_update: true,
    bundle_budget_mib: 384,
    cache: { prefetch_min_hits: 3, size_mib: 8, stale_max_s: 86_400, stale_ttl_s: 30 },
    firewall: { ack_wait_ms: 20 },
    limits: { client_inflight: 64, client_qps: 100, max_rrset_records: 256 },
    logging: { batch_max: 1000, spool_after_s: 5, spool_max_mib: 256, ssd_spool_max_mib: null, query_waterfall: false },
    overlay_budget_mib: null,
    verdict_budget_mib: 16,
  };
}

const platformLayer = (platform: unknown) => ({ id: platform === "debian" ? "debian" : "unifi", title: platform === "debian" ? "Debian host" : "UniFi gateway", layer: { overlay_budget_mib: platform === "debian" ? 4 : 16 } });

/** The edge's own fields: identity, platform and its host's interfaces and networks. */
function edgeOwn(entity: Rec): [Rec, Rec] {
  const own: Rec = Object.fromEntries(Object.entries(entity).filter(([k]) => EDGE_MANAGED.includes(k)));
  const rest = without(entity, EDGE_MANAGED);
  for (const [top, sub] of EDGE_MANAGED_PATHS) {
    const t = rest[top!];
    if (isPlain(t) && Object.hasOwn(t, sub!)) {
      own[top!] = { ...(own[top!] as Rec | undefined), [sub!]: t[sub!] };
      rest[top!] = without(t, [sub!]);
    }
  }
  return [own, rest];
}

/** Core's view of an edge's intent (a draft's, or a saved edge's). */
export function edgeIntentView(stored: Rec, retentionH: number = edgeRetentionH()) {
  const [own, rest] = edgeOwn(pruned(stored) as Rec);
  // The log retention is core's, whatever the intent says.
  own.logging = { ...(own.logging as Rec | undefined), retention_h: retentionH };
  const v = view({ ...rest, id: own.id }, ["id"], [], edgeDefaults(), platformLayer(own.platform), "edge");
  const merge = (x: Rec) => {
    const out: Rec = { ...x };
    for (const [k, o] of Object.entries(own)) out[k] = isPlain(o) && isPlain(out[k]) ? { ...(out[k]), ...o } : o;
    return out;
  };
  // What it runs with has every field the definition reads: the edge's own fields it leaves out
  // are their defaults (no interface covered, no redirect check).
  const ownDefaults: Rec = { platform: "unifi", unifi: { redirect: null }, firewall: { interfaces: [], always_reachable: [], exempt_sources: [] } };
  const effective = merge(v.effective);
  for (const [k, d] of Object.entries(ownDefaults)) effective[k] = isPlain(d) && isPlain(effective[k]) ? { ...d, ...effective[k] } : (effective[k] ?? d);
  // An overlay budget set to null is the platform's: core runs it with the platform's number.
  if (effective.overlay_budget_mib === null) effective.overlay_budget_mib = platformLayer(own.platform).layer.overlay_budget_mib;
  return { ...v, stored: merge(v.stored), effective };
}

/** Core's view of an edge a test serves whole: its intent is what differs from what it inherits. */
export function edgeView(entity: Rec) {
  const [own, rest] = edgeOwn(entity);
  const inherited = { ...edgeDefaults(), overlay_budget_mib: platformLayer(own.platform).layer.overlay_budget_mib };
  const served = known(rest, inherited);
  // An older capture's null overlay budget meant the platform's.
  if (served.overlay_budget_mib === null) delete served.overlay_budget_mib;
  const overrides = (difference(inherited, served, []) as Rec | undefined) ?? {};
  const v = edgeIntentView({ ...own, ...overrides, ...(isPlain(own.firewall) || isPlain(overrides.firewall) ? { firewall: { ...(overrides.firewall as Rec | undefined), ...(own.firewall as Rec | undefined) } } : {}) });
  // What it runs with is what a read of it answers, less what the list adds for display.
  const { status: _status, listeners: _listeners, ...def } = entity;
  return { ...v, effective: def };
}
