// Live defaults (#12, decision record 0220; DESIGN §6.3, API-NEEDS A-11): an entity that stores
// its intent. Core resolves what it runs with from the code defaults, its preset and its own
// overrides, and says where each leaf comes from. The form shows the effective value, keeps the
// leaf paths set here, and a save sends the managed fields and those paths only, so saving an
// unrelated edit never turns an inherited value into an override.
//
// The merge rules are core's (`config::layers`): objects merge key by key, at any depth; arrays,
// scalars and `null` are leaves, replaced whole, as is a value of another JSON type. A missing
// key inherits; a present key is an override even when it equals the inherited value, and
// `null` is a value. An object an entity declares a leaf (`Layers.leaves`: a feed provider's
// `trigger`, a feed's `modes.dns`) is replaced whole and set here or inherited as one. Lookup
// providers, upstreams, upstream groups, feed providers and feeds adopt this so far.
import { deepEqual } from "@/lib/merge";
import { schemaDefault } from "@/lib/provenance";
import type { ResolvedView } from "@/api/types";

/** The key under which a form's values carry the paths set here (sorted), beside the entity's fields. */
export const OVERRIDES = "$overrides";

export function isPlain(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

const isBranch = (v: unknown) => isPlain(v) && Object.keys(v).length > 0;

/** A key as one segment of a dotted path: `~` as `~0` and `.` as `~1`, as core writes provenance paths (`config::layers::segment`), so a key holding a dot (a header such as `X.Api.Key`) stays one segment. */
export const segment = (key: string) => key.replaceAll("~", "~0").replaceAll(".", "~1");

/** The keys of a dotted path (see `segment`). */
export const keysOf = (path: string) => path.split(".").map((k) => k.replaceAll("~1", ".").replaceAll("~0", "~"));

/** Paths in one order wherever a list of them is kept or compared (a form's paths set here). */
export const byPath = (a: string, b: string) => a.localeCompare(b);

/** `path` itself, or a path inside it. */
export const under = (path: string, root: string) => path === root || path.startsWith(`${root}.`);

/** The value at a dotted path; undefined where a step is not an object. */
export function at(v: unknown, path: string): unknown {
  let cur = v;
  for (const k of keysOf(path)) {
    if (!isPlain(cur) || !Object.hasOwn(cur, k)) return undefined;
    cur = cur[k];
  }
  return cur;
}

function copy<T>(v: T): T {
  return v === undefined ? v : structuredClone(v);
}

/** An own property's value; never an inherited one (`constructor`, `__proto__`). */
const own = (o: Record<string, unknown>, k: string) => (Object.hasOwn(o, k) ? o[k] : undefined);

/** Sets an own property under any key, `__proto__` included, without touching the prototype. */
function define(o: Record<string, unknown>, k: string, value: unknown) {
  Object.defineProperty(o, k, { value, enumerable: true, writable: true, configurable: true });
}

/** A copy of `v` with the value at a dotted path replaced (`undefined` removes the key). A step that is not an object becomes one. */
export function put<T>(v: T, path: string, x: unknown): T {
  const [head, ...rest] = keysOf(path);
  if (head === undefined) return v;
  const obj: Record<string, unknown> = isPlain(v) ? { ...v } : {};
  if (rest.length === 0) {
    if (x === undefined) Reflect.deleteProperty(obj, head);
    else define(obj, head, x);
    return obj as T;
  }
  define(obj, head, put(own(obj, head), rest.map(segment).join("."), x));
  return obj as T;
}

/** `over`'s values on top of `under`'s by core's rules: objects key by key, anything else whole. */
export function overlay(base: unknown, over: unknown): unknown {
  if (over === undefined) return copy(base);
  if (!isPlain(base) || !isPlain(over)) return copy(over);
  const out: Record<string, unknown> = copy(base);
  for (const [k, x] of Object.entries(over)) define(out, k, overlay(own(out, k), x));
  return out;
}

/** The leaf paths of a value: objects are walked key by key; anything else (a list, a scalar, `null`, an empty object), and an object at a path of `leaves`, is one leaf. */
export function leafPaths(v: unknown, prefix = "", leaves: readonly string[] = []): string[] {
  if (!isBranch(v) || (prefix && leaves.includes(prefix))) return prefix ? [prefix] : [];
  return Object.entries(v as Record<string, unknown>).flatMap(([k, x]) => leafPaths(x, prefix ? `${prefix}.${segment(k)}` : segment(k), leaves));
}

/** The declared leaf (`Layers.leaves`) a path is, or is inside; otherwise the path itself. */
export function leafRoot(leaves: readonly string[] | undefined, path: string): string {
  return leaves?.find((l) => under(path, l)) ?? path;
}

/**
 * Whether two JSON values are the same intent: key order aside, and with `null` (a value) never
 * the same as a missing key or `undefined` (inherit), at any depth. `deepEqual` (lib/merge.ts)
 * reads those alike, as a settings patch does; an intent must not (`recheck.max_per_day: null`
 * is no daily cap, set here; left out, it inherits). An own property holding `undefined` is a
 * missing key, as in JSON.
 */
export function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || a === undefined || b === undefined || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    const bb = b as unknown[];
    return a.length === bb.length && a.every((x, i) => sameJson(x, bb[i]));
  }
  const ao = a as Record<string, unknown>;
  const bo = b as Record<string, unknown>;
  const keys = (o: Record<string, unknown>) => Object.keys(o).filter((k) => o[k] !== undefined);
  const ak = keys(ao);
  return ak.length === keys(bo).length && ak.every((k) => Object.hasOwn(bo, k) && sameJson(ao[k], bo[k]));
}

const same = sameJson;

/**
 * The paths an edit at `prefix` changed, from `before` to `after`: each leaf that differs, on
 * either side. Leaves the edit left as they were are not in it, so editing one field of the
 * module's settings (the form hands over the whole object) sets that field alone.
 */
export function changedLeaves(before: unknown, after: unknown, prefix: string): string[] {
  if (same(before, after)) return [];
  if (isBranch(before) && isBranch(after)) {
    const b = before as Record<string, unknown>;
    const a = after as Record<string, unknown>;
    return [...new Set([...Object.keys(b), ...Object.keys(a)])].flatMap((k) => changedLeaves(b[k], a[k], `${prefix}.${segment(k)}`));
  }
  return [...new Set([prefix, ...leafPaths(after, prefix)])];
}

/** The paths set here that are still leaves of the values (a path whose value became an object gives way to the object's leaves, one whose key was removed inherits; a declared leaf stays one), sorted. */
export function normalize(overrides: Iterable<string>, values: unknown, leaves: readonly string[] = []): string[] {
  return [...new Set(overrides)].filter((p) => {
    const x = at(values, p);
    return x !== undefined && (!isBranch(x) || leaves.includes(p));
  }).sort(byPath);
}

/** What a kind keeps out of the layers: fields core manages, and of those the ones a save sends. */
export interface Layers {
  /** Identity, relationships, runtime state: never inherited, never an override. */
  managed: readonly string[];
  /** The managed fields a save sends (the preset reference among them). */
  sent: readonly string[];
  /** Fields that only make sense together: "Save mine over it" merges them as one. */
  together?: readonly string[];
  /** Whether the preset gives the inherited value at a path (see `originOf`). */
  presetGives: (path: string, inherited: unknown) => boolean;
  /**
   * Objects replaced whole, as core declares them (`config::layers::resolve_with`): a tagged
   * union (a feed provider's `trigger`) or fields that only make sense together (a feed's
   * `modes.dns`). An edit inside one sets it all here; Inherit brings it all back.
   */
  leaves?: readonly string[];
}

/**
 * A lookup provider's (decision record 0220, "Lookup providers"). The preset gives the module's
 * settings and the category it suggests; the defaults give the module no settings (the module
 * applies its own), so a module setting the preset leaves out is the module's default, and a
 * category the preset suggests is told from the default one only where it differs.
 */
export const LOOKUP_LAYERS: Layers = {
  // `trust_store` names a shared trust store: a relationship, never inherited from a preset.
  managed: ["id", "name", "module", "preset", "cache_generation", "last_self_test", "trust_store"],
  sent: ["id", "name", "module", "preset", "trust_store"],
  presetGives: (path, inherited) => (under(path, "config") ? inherited !== undefined : path === "category" && inherited !== undefined && !deepEqual(inherited, schemaDefault("LookupProviderDef", "category"))),
};

/** An upstream's preset sets its endpoint (decision record 0220, "Upstreams and groups"). */
export const UPSTREAM_PRESET_FIELDS = ["protocol", "ip", "port", "tls_host", "path", "operator", "block_page_ips"] as const;

/**
 * An upstream's (decision record 0220, "Upstreams and groups"; core's `config::net_live`). The
 * preset sets the endpoint; `owner` (a group's member) is read-only. The defaults are
 * `UpstreamDef`'s.
 */
export const UPSTREAM_LAYERS: Layers = {
  managed: ["id", "name", "preset", "owner", "proxy"],
  sent: ["id", "name", "preset"],
  presetGives: (path, inherited) => (UPSTREAM_PRESET_FIELDS as readonly string[]).includes(path) && inherited !== undefined,
};

/**
 * An upstream group's. The preset sets `strategy` and `optimistic` and gives the group its
 * members (read-only `members`); `upstreams` in what a group stores are its own, and `exclude`
 * leaves preset members out by slot.
 */
export const GROUP_LAYERS: Layers = {
  managed: ["id", "name", "preset", "members"],
  sent: ["id", "name", "preset"],
  // `exclude` names the preset's slots: another preset's slots of the same name are other members.
  together: ["preset", "exclude"],
  presetGives: (path) => path === "strategy" || path === "optimistic",
};

/**
 * A feed provider's (decision record 0220, "Feed providers"; core's `config::feed_live`). The
 * preset reference names a bundled feed preset of the provider's module: its `config` and
 * `trigger` are inherited. `files` and `exclude` are the provider's own (a preset's are copied
 * once, at its install), as are its references to a proxy and a trust store. `trigger` is a
 * tagged union: one leaf.
 */
export const FEED_PROVIDER_LAYERS: Layers = {
  managed: ["id", "name", "enabled", "system", "module", "preset", "proxy", "trust_store", "files", "exclude"],
  sent: ["id", "name", "enabled", "module", "preset", "proxy", "trust_store", "files", "exclude"],
  // Core's provenance tells for every leaf it reports. Unlike a lookup provider's, a feed provider's
  // module settings and trigger have code defaults too, so an unreported path is not taken for the
  // preset's.
  presetGives: () => false,
  leaves: ["trigger"],
};

/**
 * A feed's (core's `config::feed_live`). Its parsing settings and update gates inherit the
 * release's defaults (no preset); everything else is its own, `format` included. A rule type's
 * mode and its expiry move together: `modes.dns` is one leaf.
 */
export const FEED_LAYERS: Layers = {
  managed: ["id", "name", "category", "safety_check_against", "enabled", "provider", "file", "format", "system"],
  sent: ["id", "name", "category", "safety_check_against", "enabled", "format"],
  presetGives: () => false,
  leaves: ["modes.dns", "modes.ip", "modes.browser"],
};

const isManaged = (layers: Layers, path: string) => layers.managed.some((m) => under(path, m));

/** The paths an entity's stored intent sets, by core's view: its leaves outside the managed fields. An empty object over an inherited object sets nothing (a declared leaf is one value). */
export function overridesOf(view: Pick<ResolvedView, "stored" | "inherited">, layers: Layers): string[] {
  const leaves = layers.leaves ?? [];
  return leafPaths(view.stored, "", leaves).filter((p) => !isManaged(layers, p) && (leaves.includes(p) || !(isPlain(at(view.stored, p)) && isPlain(at(view.inherited, p)))));
}

/** What a save sends: the managed fields it sends, and the value of each path set here, nested. */
export function intentOf(values: unknown, overrides: readonly string[], layers: Layers): Record<string, unknown> {
  let body: Record<string, unknown> = {};
  for (const k of layers.sent) {
    const x = at(values, k);
    // `preset: null` detaches; any other managed field left empty (no trust store) is left out.
    if (k !== "preset" && (x === undefined || x === null)) continue;
    body[k] = x === undefined && k === "preset" ? null : copy(x);
  }
  for (const p of overrides) {
    const x = at(values, p);
    if (x !== undefined) body = put(body, p, copy(x));
  }
  return body;
}

/** A stored intent without what core sets on its own (a self-test's result, the cache generation): what a save's check compares. */
export function storedIntent(stored: unknown, layers: Layers): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(isPlain(stored) ? stored : {})) {
    if (layers.managed.includes(k) && !layers.sent.includes(k)) continue;
    // As `intentOf` sends them: a managed field left empty is no key, and no preset is `null`.
    if (layers.managed.includes(k) && k !== "preset" && (x === null || x === undefined)) continue;
    out[k] = copy(x);
  }
  if (layers.sent.includes("preset") && out.preset === undefined) out.preset = null;
  return out;
}

/** An intent as one leaf per path, each wrapped so `null` (a value) and a missing key (inherit) stay apart in a merge. */
function flat(intent: unknown, layers: Layers): Record<string, [unknown]> {
  const out: Record<string, [unknown]> = {};
  const obj = isPlain(intent) ? intent : {};
  for (const k of layers.sent) if (Object.hasOwn(obj, k)) out[k] = [obj[k]];
  const rest = Object.fromEntries(Object.entries(obj).filter(([k]) => !layers.managed.includes(k)));
  for (const p of leafPaths(rest, "", layers.leaves)) out[p] = [at(rest, p)];
  return out;
}

/**
 * The slot each path is in: the shortest path, among all three sides', that is the path itself or
 * one above it. A slot holds what one side keeps as one leaf and another side as an object (servers
 * as a list or as `{"group"}`, a self-test as `null` or as its fields), so it is merged as one.
 */
function slotsOf(paths: string[]): Map<string, string[]> {
  const sorted = [...paths].sort((a, c) => a.length - c.length || byPath(a, c));
  const slots = new Map<string, string[]>();
  for (const p of sorted) {
    const root = [...slots.keys()].find((r) => under(p, r)) ?? p;
    slots.set(root, [...(slots.get(root) ?? []), p]);
  }
  return slots;
}

/** Takes the slots at or under each `together` field out of `slots`, as one slot's paths. */
function joinSlots(slots: Map<string, string[]>, together: readonly string[]): string[] {
  return [...slots.keys()]
    .filter((root) => together.some((k) => under(root, k)))
    .flatMap((root) => {
      const paths = slots.get(root) ?? [];
      slots.delete(root);
      return paths;
    });
}

/** The part of a flat intent in a slot. */
const inSlot = (f: Record<string, [unknown]>, paths: string[]) => Object.fromEntries(paths.filter((p) => Object.hasOwn(f, p)).map((p) => [p, f[p]]));

/**
 * "Save mine over it" for an intent: the changes from `base` to `mine` on top of `theirs`, slot by
 * slot (`slotsOf`; a plain leaf is a slot of its own). A slot only one side changed takes that
 * side's; where both changed it, mine wins, whole: a reset here stays a reset whatever the other
 * side set there (servers turned from a list into a group, or back), and an object kept here keeps
 * all its fields against a leaf set there (a self-test's name edited here against `null` there).
 * Every value is compared strictly (`sameJson`): an explicit `null` is a change from a key left out.
 */
export function mergeIntents(base: unknown, mine: unknown, theirs: unknown, layers: Layers): Record<string, unknown> {
  const b = flat(base, layers);
  const m = flat(mine, layers);
  const t = flat(theirs, layers);
  let out: Record<string, unknown> = {};
  const slots = slotsOf([...new Set([...Object.keys(b), ...Object.keys(m), ...Object.keys(t)])]);
  const joined = joinSlots(slots, layers.together ?? []);
  for (const paths of [...slots.values(), joined]) {
    const [sb, sm, st] = [inSlot(b, paths), inSlot(m, paths), inSlot(t, paths)];
    const take = sameJson(sm, sb) ? st : sm;
    for (const [p, v] of Object.entries(take)) if (v) out = put(out, p, copy(v[0]));
  }
  return out;
}

/**
 * The slots both sides changed from `base`, each to something else: where "Save mine over it"
 * (`mergeIntents`) replaces a change made elsewhere, for the page to say before it saves (#71).
 * `together` counts as one slot, named by each of its fields either side changed.
 */
export function overlapsOf(base: unknown, mine: unknown, theirs: unknown, layers: Layers): string[] {
  const b = flat(base, layers);
  const m = flat(mine, layers);
  const t = flat(theirs, layers);
  const slots = slotsOf([...new Set([...Object.keys(b), ...Object.keys(m), ...Object.keys(t)])]);
  const joined = joinSlots(slots, layers.together ?? []);
  const out: string[] = [];
  for (const paths of [...slots.values(), joined]) {
    const [sb, sm, st] = [inSlot(b, paths), inSlot(m, paths), inSlot(t, paths)];
    if (sameJson(sm, sb) || sameJson(st, sb) || sameJson(sm, st)) continue;
    out.push(...paths.filter((p) => !sameJson(inSlot(m, [p]), inSlot(b, [p])) || !sameJson(inSlot(t, [p]), inSlot(b, [p]))));
  }
  return [...new Set(out)].sort(byPath);
}

/**
 * The values a form shows on top of what is inherited now: `inherited` (over `display`, what a
 * control shows where nothing is inherited, such as a module's own defaults), the managed fields
 * as the form has them, and each path set here with the form's value.
 */
export function rebase(values: unknown, overrides: readonly string[], inherited: unknown, layers: Layers, display?: unknown): Record<string, unknown> {
  let next = overlay(display ?? {}, inherited) as Record<string, unknown>;
  for (const k of layers.managed) {
    const x = at(values, k);
    if (x !== undefined) next = put(next, k, copy(x));
  }
  for (const p of overrides) next = put(next, p, copy(at(values, p)));
  return next;
}

/** Where an inherited value comes from: the release's default or the preset the entity names (by title, with its id). */
export type Origin = { source: "default" } | { source: "preset"; preset: string; id?: string };

/** The preset layer of a view's chain, if it names one. */
export function presetLayer(view: Pick<ResolvedView, "chain"> | undefined) {
  return view?.chain.find((l) => l.layer === "preset");
}

/** The preset's title as the chain gives it (its id without one). */
export const presetTitle = (view: Pick<ResolvedView, "chain"> | undefined) => {
  const l = presetLayer(view);
  return l ? l.title || l.id || "" : null;
};

/**
 * Where the value at `path` comes from while nothing is set there: core's provenance where it
 * reported the path inherited, or, for a path set here, the layer core names in `inherited_from`.
 * Where neither tells (a path set here since the view was read), `presetGives` does.
 */
export function originOf(view: ResolvedView | undefined, path: string, presetGives: (path: string, inherited: unknown) => boolean): Origin {
  const title = presetTitle(view);
  if (!view) return { source: "default" };
  const id = presetLayer(view)?.id ?? undefined;
  const preset = (t: string): Origin => (id ? { source: "preset", preset: t, id } : { source: "preset", preset: t });
  const reported = Object.entries(view.provenance).find(([p]) => under(p, path) || under(path, p))?.[1];
  if (reported?.source === "preset") return preset(title || reported.preset || "");
  if (reported?.source === "default") return { source: "default" };
  // An override: core says which layer its inherited value comes from.
  if (reported?.source === "override" && reported.inherited_from === "preset" && title !== null) return preset(title);
  if (reported?.source === "override" && reported.inherited_from === "default") return { source: "default" };
  if (title === null || view.preset_problem) return { source: "default" };
  return presetGives(path, at(view.inherited, path)) ? preset(title) : { source: "default" };
}

/** A preset reference: its id and the parameters it is built from. */
export type PresetRef = { id: string; params: unknown };

/** The preset an intent or a definition names, or null. */
export function presetRefOf(v: unknown): PresetRef | null {
  const p = isPlain(v) ? v.preset : undefined;
  return isPlain(p) && typeof p.id === "string" ? { id: p.id, params: p.params ?? {} } : null;
}

/** How many of a section's settings are set here, come from the preset, or are Picket's defaults. */
export interface Tally {
  set: number;
  preset: number;
  default: number;
}

/** Counts a section's settings by where their values come from. */
export function tallyOf(paths: readonly string[], isSet: (path: string) => boolean, origin: (path: string) => Origin): Tally {
  const t: Tally = { set: 0, preset: 0, default: 0 };
  for (const p of paths) {
    if (isSet(p)) t.set += 1;
    else if (origin(p).source === "preset") t.preset += 1;
    else t.default += 1;
  }
  return t;
}

/** A tally in words, for a section's head: "2 overridden · 4 from preset · 1 default"; empty for no settings. */
export function tallyWords(t: Tally): string {
  return [t.set > 0 && `${t.set} overridden`, t.preset > 0 && `${t.preset} from preset`, t.default > 0 && `${t.default} ${t.default === 1 ? "default" : "defaults"}`].filter(Boolean).join(" · ");
}
