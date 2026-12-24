// Core's lookup providers with live defaults (#12, decision record 0220), for the tests: each
// provider stores its intent (managed fields and overrides); reads give the effective definition
// (`GET lookup-providers/{id}`) or core's view (`/resolved`, `POST lookup-modules/{module}/resolve`),
// resolved from the code defaults, the preset and the overrides by core's rules (objects merge
// key by key; lists, scalars and null are leaves), provenance as core reports it (`inherited_from`,
// `inherited_path`). The layers are captured from a real core (fixtures/w5.json): the defaults are
// what core answered for a `dns` draft without a preset (the module's `qtype` and `rules`; no
// `transport`, which a `dns` provider's group decides),
// the `quad9` preset what it built with no parameters. Another preset or parameters are a
// `preset_problem`, as core reports one it cannot build.
import { W5 } from "./core-w5";
import { reply, type Call, type Route } from "./mock-api";
import { isPlain } from "@/features/lists/inherit";
import { presetLayerOf, resolveLayers } from "./layers";
import { deepEqual } from "@/lib/merge";

type Rec = Record<string, unknown>;

/** The code defaults core resolved for a draft without a preset. */
const DEFAULTS = (W5["POST /lookup-providers/resolve (dns)"] as { body: { inherited: Rec } }).body.inherited;
/** What the quad9 preset gives with no parameters. */
const QUAD9 = presetLayerOf((W5["POST /lookup-providers/resolve (quad9)"] as { body: Parameters<typeof presetLayerOf>[0] }).body);

/** Fields core manages: never inherited, never an override. `trust_store` names a shared trust store: a relationship. */
const MANAGED = new Set(["id", "name", "module", "preset", "cache_generation", "last_self_test", "trust_store"]);
const isManaged = (k: string) => MANAGED.has(k);

/** The preset layer a reference gives, or why it gives none. */
function presetOf(ref: unknown): { layer: Rec | null; problem: string | null; id: string | null } {
  if (!isPlain(ref)) return { layer: null, problem: null, id: null };
  const id = typeof ref.id === "string" ? ref.id : "";
  if (id === "quad9" && deepEqual(ref.params ?? {}, {})) return { layer: QUAD9, problem: null, id };
  return { layer: null, problem: id === "quad9" ? "parameters this mock core has no capture for" : `the module has no preset ${id}`, id };
}

/** Core's view of an intent (`View`), resolved by core's rules (test/layers.ts). */
export function resolveIntent(stored: Rec) {
  const preset = presetOf(stored.preset);
  const overrides = Object.fromEntries(Object.entries(stored).filter(([k]) => !isManaged(k)));
  const managed = Object.fromEntries(Object.entries(stored).filter(([k]) => isManaged(k)));
  const { inherited, effective: resolved, provenance } = resolveLayers(DEFAULTS, preset.layer ? { id: preset.id ?? "", layer: preset.layer } : null, overrides);
  return {
    stored,
    inherited,
    effective: { ...resolved, ...managed },
    provenance,
    chain: [
      { layer: "defaults" },
      // A preset that does not build is no layer (its problem says why).
      ...(preset.layer ? [{ layer: "preset", id: preset.id, title: "Quad9" }] : []),
      { layer: "provider", ...(typeof stored.id === "string" ? { id: stored.id } : {}) },
    ],
    ...(preset.problem ? { preset_problem: preset.problem } : {}),
  };
}

const page = (items: unknown[]) => ({ items, next_cursor: null });

/**
 * Lookup providers kept as intents. `initial` are stored intents (the captured q9 by default);
 * `get` is a provider's stored intent, `effective` what it runs with, `elsewhere` another admin's
 * save of its intent.
 */
export function lookupCore(initial: Rec[] = [(W5["/lookup-providers/q9/resolved"] as { stored: Rec }).stored]) {
  let items = initial.map((x) => structuredClone(x));
  let gen = 0;
  const one = /^\/lookup-providers\/([^/]+)$/;
  const idOf = (c: Call, re = one) => decodeURIComponent(re.exec(c.path)?.[1] ?? "");
  const find = (id: string) => items.find((e) => e.id === id);
  const effective = (id: string) => {
    const s = find(id);
    return s ? resolveIntent(s).effective : undefined;
  };
  const missing = () => reply(404, { error: { code: "not_found", message: "no such lookup provider" } });
  const routes: Route[] = [
    { method: "GET", path: "/lookup-providers", pure: true, body: () => page(items.map((s) => resolveIntent(s).effective)) },
    { method: "GET", path: one, pure: true, body: (c: Call) => effective(idOf(c)) ?? missing() },
    { method: "GET", path: /^\/lookup-providers\/([^/]+)\/resolved$/, pure: true, body: (c: Call) => (find(idOf(c, /^\/lookup-providers\/([^/]+)\/resolved$/)) ? resolveIntent(find(idOf(c, /^\/lookup-providers\/([^/]+)\/resolved$/))!) : missing()) },
    { method: "POST", path: "/lookup-modules/dns/resolve", body: (c: Call) => resolveIntent({ ...(c.body as Rec | undefined), module: "dns" }) },
    {
      method: "PUT",
      path: one,
      body: (c: Call) => {
        const id = idOf(c);
        const before = find(id);
        if (!before) return missing();
        const body = c.body as Rec;
        const next: Rec = { ...body, cache_generation: c.query.get("clear_cached_verdicts") === "true" ? `${++gen}`.padStart(16, "0") : before.cache_generation, last_self_test: before.last_self_test ?? null };
        items = items.map((e) => (e.id === id ? next : e));
        return { id, entity: resolveIntent(next).effective, warnings: [] };
      },
    },
    {
      method: "POST",
      path: "/lookup-providers",
      status: 201,
      body: (c: Call) => {
        const next: Rec = { ...(c.body as Rec), cache_generation: "00000000000000aa", last_self_test: null };
        items = [...items, next];
        return { id: next.id, entity: resolveIntent(next).effective, warnings: [] };
      },
    },
    {
      method: "DELETE",
      path: one,
      body: (c: Call) => {
        const id = idOf(c);
        if (!find(id)) return missing();
        items = items.filter((e) => e.id !== id);
        return { id, entity: null, warnings: [] };
      },
    },
  ];
  return {
    routes,
    get: (id: string) => find(id),
    effective,
    view: (id: string) => {
      const s = find(id);
      return s ? resolveIntent(s) : undefined;
    },
    elsewhere: (id: string, change: (stored: Rec) => Rec) => {
      items = items.map((e) => (e.id === id ? change(e) : e));
    },
  };
}
