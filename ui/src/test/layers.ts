// Core's layering (`config::layers::resolve`, decision record 0220 "Live defaults"), for the mock
// cores of the tests and the demo: code defaults ← the preset ← the entity's overrides, with each
// leaf's provenance as core reports it, `inherited_from` and `inherited_path` included, so the UI
// takes the same branch against the mocks as against core.
// Self-contained (no `@/` paths): the demo's server loads it with vite's config. Its JSON helpers
// are features/lists/inherit.ts's, by the same rules.

type Rec = Record<string, unknown>;

export const isPlain = (v: unknown): v is Rec => v !== null && typeof v === "object" && !Array.isArray(v);
const FORBIDDEN = new Set(["__proto__", "constructor", "prototype"]);
const segment = (key: string) => key.replaceAll("~", "~0").replaceAll(".", "~1");
export const keysOf = (path: string) => path.split(".").map((k) => k.replaceAll("~1", ".").replaceAll("~0", "~"));

export function at(v: unknown, path: string): unknown {
  let cur = v;
  for (const k of keysOf(path)) {
    if (!isPlain(cur) || !Object.hasOwn(cur, k)) return undefined;
    cur = cur[k];
  }
  return cur;
}

/** `over` on `base` by core's rules; an object at a path of `leaves` (a declared leaf) is replaced whole. */
export function overlay(base: unknown, over: unknown, leaves: readonly string[] = [], prefix = ""): unknown {
  if (over === undefined) return base === undefined ? base : structuredClone(base);
  if (!isPlain(base) || !isPlain(over) || (prefix && leaves.includes(prefix))) return structuredClone(over);
  const out: Rec = structuredClone(base);
  for (const [k, x] of Object.entries(over)) if (!FORBIDDEN.has(k)) out[k] = overlay(out[k], x, leaves, prefix ? `${prefix}.${segment(k)}` : segment(k));
  return out;
}

export function leafPaths(v: unknown, prefix = "", leaves: readonly string[] = []): string[] {
  if (!(isPlain(v) && Object.keys(v).length > 0) || (prefix && leaves.includes(prefix))) return prefix ? [prefix] : [];
  return Object.entries(v).flatMap(([k, x]) => leafPaths(x, prefix ? `${prefix}.${segment(k)}` : segment(k), leaves));
}

export interface Prov {
  source: "default" | "preset" | "override";
  preset?: string;
  inherited?: unknown;
  inherited_from?: "default" | "preset";
  inherited_path?: string;
}

/** Whether a layer sets `path`: the path itself, or a leaf above it that replaced the whole subtree. */
export function covers(layer: unknown, path: string): boolean {
  let cur = layer;
  for (const k of keysOf(path)) {
    if (!isPlain(cur)) return true;
    if (!Object.hasOwn(cur, k)) return false;
    cur = cur[k];
  }
  return true;
}

/**
 * What an override of `path` replaced: the inherited leaf, or, when the override replaced an
 * inherited leaf higher up (another JSON type), that leaf and its path.
 */
function inheritedBehind(inherited: Rec, path: string): { back: unknown; backPath?: string } {
  const back = at(inherited, path);
  if (back !== undefined) return { back };
  const segments = path.split(".");
  for (let n = segments.length - 1; n >= 1; n -= 1) {
    const q = segments.slice(0, n).join(".");
    const v = at(inherited, q);
    if (v !== undefined && !isPlain(v)) return { back: v, backPath: q };
  }
  return { back: undefined };
}

/** An override's provenance: the preset under it, and what it replaced, from where. */
function overrideProv(inherited: Rec, path: string, presetId: string | null): Prov {
  const { back, backPath } = inheritedBehind(inherited, path);
  const prov: Prov = { source: "override" };
  if (presetId !== null) prov.preset = presetId;
  if (back !== undefined) {
    prov.inherited = back;
    prov.inherited_from = presetId === null ? "default" : "preset";
  }
  if (backPath) prov.inherited_path = backPath;
  return prov;
}

/** The preset layer of a view core resolved: the leaves it says come from the preset, at their paths. */
export function presetLayerOf(view: { inherited: Rec; provenance: Record<string, { source: string }> }): Rec {
  const layer: Rec = {};
  for (const [path, p] of Object.entries(view.provenance)) {
    if (p.source !== "preset") continue;
    const keys = keysOf(path);
    const last = keys.pop() ?? "";
    let in_ = layer;
    for (const k of keys) {
      in_[k] ??= {};
      in_ = in_[k] as Rec;
    }
    in_[last] = at(view.inherited, path);
  }
  return layer;
}

/** The layers resolved: what is inherited (defaults, then the preset), what is in effect, and each leaf's provenance. */
export function resolveLayers(defaults: unknown, preset: { id: string; layer: unknown } | null, stored: unknown, leaves: readonly string[] = []): { inherited: Rec; effective: Rec; provenance: Record<string, Prov> } {
  const presetLayer = preset?.layer ?? {};
  const inherited = overlay(defaults, presetLayer, leaves) as Rec;
  const effective = overlay(inherited, stored, leaves) as Rec;
  const provenance: Record<string, Prov> = {};
  for (const p of leafPaths(effective, "", leaves)) {
    // The preset that gives this leaf, if one does.
    const presetId = preset && covers(presetLayer, p) ? preset.id : null;
    if (covers(stored, p)) provenance[p] = overrideProv(inherited, p, presetId);
    else if (presetId !== null) provenance[p] = { source: "preset", preset: presetId };
    else provenance[p] = { source: "default" };
  }
  return { inherited, effective, provenance };
}
