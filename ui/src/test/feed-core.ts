// Core's feed providers and feeds with live defaults (#70, decision record 0220; core's
// `config::feed_live`), for the tests: core's view of an entity (`/resolved`) and of a draft
// (`POST download-modules/{module}/resolve`, `POST feed-drafts/resolve`), resolved by core's rules
// (test/layers.ts) from the same layers core uses: a feed's code defaults (its format's and its
// kind's), and a provider's module defaults (from the captured `download-modules`), its trigger's
// default and the feed preset it names (from the captured `feed-presets`).
//
// A test serves feeds and providers whole, as core reads them back. Their intent is taken to be
// what differs from what they inherit: what a form of this UI saved, which sends the settings set
// here only.
import fixtures from "./fixtures/core.json";
import { isPlain, resolveLayers } from "./layers";

type Rec = Record<string, unknown>;

const FEED_MANAGED = ["id", "name", "category", "enabled", "provider", "file", "format", "system"];
const FEED_LEAVES = ["modes.dns", "modes.ip", "modes.browser", "modes.suricata"];
const PROVIDER_MANAGED = ["id", "name", "enabled", "system", "module", "preset", "proxy", "trust_store", "files", "exclude"];
const PROVIDER_LEAVES = ["trigger"];

/** A feed's code defaults: its format's (`domains_as` for plain only) and its kind's (a manual list keeps every rule kind and stores browser rules). */
export function feedDefaults(format: unknown, manual: boolean): Rec {
  const keep = manual ? "keep" : "drop";
  return {
    update_gates: { min_entries: 1, max_entries: null, max_change_ratio: 0.5, min_change_allowance: 100, confirm_after: "1h", max_parse_error_ratio: 0.01, reject_drop_ratio: 0.99, reject_drop_min_entries: 100 },
    format_options: format === "plain" ? { strict_hostnames: false, domains_as: "exact" } : { strict_hostnames: false },
    rule_policy: { redirects: keep, client_rules: keep, browser_changes: "keep" },
    modes: { dns: { mode: "replace" }, ip: { mode: "replace" }, browser: { mode: manual ? "replace" : "drop" }, suricata: { mode: "replace" } },
  };
}

function split(v: Rec, managed: string[]): [Rec, Rec] {
  const own: Rec = {};
  const rest: Rec = {};
  for (const [k, x] of Object.entries(v)) (managed.includes(k) ? own : rest)[k] = x;
  return [own, rest];
}

/** The same JSON value, key order aside. */
function same(a: unknown, b: unknown): boolean {
  if (isPlain(a) && isPlain(b)) {
    const ka = Object.keys(a);
    return ka.length === Object.keys(b).length && ka.every((k) => Object.hasOwn(b, k) && same(a[k], b[k]));
  }
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => same(x, b[i]));
  return a === b;
}

/** What `full` sets beyond `inherited`: objects key by key, a declared leaf or anything else whole. */
export function difference(inherited: unknown, full: unknown, leaves: readonly string[], prefix = ""): unknown {
  if (isPlain(inherited) && isPlain(full) && !(prefix && leaves.includes(prefix))) {
    const out: Rec = {};
    for (const [k, x] of Object.entries(full)) {
      const d = difference(inherited[k], x, leaves, prefix ? `${prefix}.${k}` : k);
      if (d !== undefined) out[k] = d;
    }
    return Object.keys(out).length ? out : undefined;
  }
  return same(inherited, full) ? undefined : full;
}

export function view(stored: Rec, managed: string[], leaves: readonly string[], defaults: Rec, preset: { id: string; title: string; layer: Rec } | null, own: string, problem?: string) {
  const [mine, overrides] = split(stored, managed);
  const r = resolveLayers(defaults, preset, overrides, leaves);
  return {
    stored,
    inherited: r.inherited,
    effective: { ...r.effective, ...mine },
    provenance: r.provenance,
    chain: [{ layer: "defaults" }, ...(preset ? [{ layer: "preset", id: preset.id, title: preset.title }] : []), { layer: own, ...(typeof stored.id === "string" ? { id: stored.id } : {}) }],
    ...(problem ? { preset_problem: problem } : {}),
  };
}

/** Core's view of a feed's intent (a draft's, or a saved feed's). */
export function feedIntentView(stored: Rec) {
  return view(stored, FEED_MANAGED, FEED_LEAVES, feedDefaults(stored.format ?? "adblock", !stored.provider), null, "feed");
}

/** Core's view of a feed a test serves whole: its intent is what differs from its defaults. */
export function feedView(entity: Rec) {
  const [own, rest] = split(entity, FEED_MANAGED);
  const overrides = (difference(feedDefaults(entity.format ?? "adblock", !entity.provider), rest, FEED_LEAVES) as Rec | undefined) ?? {};
  return feedIntentView({ ...own, ...overrides });
}

const modules = fixtures["/download-modules"] as unknown as { id: string; config_schema: { properties?: Record<string, { default?: unknown }> } }[];
const presets = fixtures["/feed-presets"] as unknown as { id: string; title: string; provider?: { module?: string; config?: Rec; trigger?: Rec } }[];

function providerDefaults(module: unknown): Rec {
  const props = modules.find((m) => m.id === module)?.config_schema.properties ?? {};
  const config = Object.fromEntries(Object.entries(props).flatMap(([k, p]) => (p.default !== undefined && p.default !== null ? [[k, p.default]] : [])));
  return { config, trigger: { kind: "dynamic", min_interval: "2m" } };
}

function providerPreset(module: unknown, ref: unknown): { layer: { id: string; title: string; layer: Rec } | null; problem?: string } {
  if (!isPlain(ref) || typeof ref.id !== "string") return { layer: null };
  if (ref.params !== undefined && ref.params !== null && !(isPlain(ref.params) && Object.keys(ref.params).length === 0)) return { layer: null, problem: `feed preset "${ref.id}" takes no parameters` };
  const p = presets.find((x) => x.id === ref.id);
  if (!p?.provider) return { layer: null, problem: `there is no feed preset "${ref.id}"` };
  if (p.provider.module !== module) return { layer: null, problem: `feed preset "${ref.id}" is for the ${p.provider.module ?? ""} module, not ${String(module)}` };
  return { layer: { id: p.id, title: p.title, layer: { config: p.provider.config ?? {}, ...(p.provider.trigger ? { trigger: p.provider.trigger } : {}) } } };
}

/** Core's view of a feed provider's intent (a draft's, or a saved provider's). */
export function providerIntentView(stored: Rec) {
  const preset = providerPreset(stored.module, stored.preset);
  return view(stored, PROVIDER_MANAGED, PROVIDER_LEAVES, providerDefaults(stored.module), preset.layer, "provider", preset.problem);
}

/** Core's view of a provider a test serves whole: its intent is what differs from what it inherits. */
export function providerView(entity: Rec) {
  const [own, rest] = split(entity, PROVIDER_MANAGED);
  const preset = providerPreset(entity.module, entity.preset);
  const inherited = resolveLayers(providerDefaults(entity.module), preset.layer, {}, PROVIDER_LEAVES).inherited;
  const overrides = (difference(inherited, rest, PROVIDER_LEAVES) as Rec | undefined) ?? {};
  return providerIntentView({ ...own, ...overrides });
}
