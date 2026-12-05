// Core's layering (`config::layers::resolve`, decision record 0220 "Live defaults"), for the mock
// cores of the tests and the demo: code defaults ← the preset ← the entity's overrides, with each
// leaf's provenance as core reports it, `inherited_from` and `inherited_path` included, so the UI
// takes the same branch against the mocks as against core.
// Self-contained (no `@/` paths): the demo's server loads it with vite's config. Its JSON helpers
// are features/lists/inherit.ts's, by the same rules.

type Rec = Record<string, unknown>;

export const isPlain = (v: unknown): v is Rec => v !== null && typeof v === "object" && !Array.isArray(v);
const FORBIDDEN = new Set(["__proto__", "constructor", "prototype"]);
const segment = (key: string) => key.replace(/~/g, "~0").replace(/\./g, "~1");
export const keysOf = (path: string) => path.split(".").map((k) => k.replace(/~1/g, ".").replace(/~0/g, "~"));

export function at(v: unknown, path: string): unknown {
  let cur = v;
  for (const k of keysOf(path)) {
    if (!isPlain(cur) || !Object.hasOwn(cur, k)) return undefined;
    cur = cur[k];
  }
  return cur;
}

export function overlay(base: unknown, over: unknown): unknown {
  if (over === undefined) return base === undefined ? base : structuredClone(base);
  if (!isPlain(base) || !isPlain(over)) return structuredClone(over);
  const out: Rec = structuredClone(base);
  for (const [k, x] of Object.entries(over)) if (!FORBIDDEN.has(k)) out[k] = overlay(out[k], x);
  return out;
}

export function leafPaths(v: unknown, prefix = ""): string[] {
  if (!(isPlain(v) && Object.keys(v).length > 0)) return prefix ? [prefix] : [];
  return Object.entries(v).flatMap(([k, x]) => leafPaths(x, prefix ? `${prefix}.${segment(k)}` : segment(k)));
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

/** The layers resolved: what is inherited (defaults, then the preset), what is in effect, and each leaf's provenance. */
export function resolveLayers(defaults: unknown, preset: { id: string; layer: unknown } | null, stored: unknown): { inherited: Rec; effective: Rec; provenance: Record<string, Prov> } {
  const presetLayer = preset?.layer ?? {};
  const inherited = overlay(defaults, presetLayer) as Rec;
  const effective = overlay(inherited, stored) as Rec;
  const provenance: Record<string, Prov> = {};
  for (const p of leafPaths(effective)) {
    // An override that replaced an inherited leaf higher up (another JSON type) inherits that leaf.
    let back = at(inherited, p);
    let backPath: string | undefined;
    if (back === undefined) {
      const segments = p.split(".");
      for (let n = segments.length - 1; n >= 1; n -= 1) {
        const q = segments.slice(0, n).join(".");
        const v = at(inherited, q);
        if (v !== undefined && !isPlain(v)) {
          back = v;
          backPath = q;
          break;
        }
      }
    }
    if (covers(stored, p)) {
      const fromPreset = !!preset && covers(presetLayer, p);
      provenance[p] = {
        source: "override",
        ...(fromPreset ? { preset: preset.id } : {}),
        ...(back !== undefined ? { inherited: back, inherited_from: fromPreset ? "preset" : "default" } : {}),
        ...(backPath ? { inherited_path: backPath } : {}),
      };
    } else if (preset && covers(presetLayer, p)) provenance[p] = { source: "preset", preset: preset.id };
    else provenance[p] = { source: "default" };
  }
  return { inherited, effective, provenance };
}
