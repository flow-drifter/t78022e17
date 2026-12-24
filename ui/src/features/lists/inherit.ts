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
// `trigger`, a feed's `modes.dns`) is replaced whole and set here or inherited as one. Feed
// providers, feeds and profiles (features/profiles/model.ts) use this.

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

/** The leaf paths of a value: objects are walked key by key; anything else (a list, a scalar, `null`, an empty object), and an object at a path of `leaves`, is one leaf. */
export function leafPaths(v: unknown, prefix = "", leaves: readonly string[] = []): string[] {
  if (!isBranch(v) || (prefix && leaves.includes(prefix))) return prefix ? [prefix] : [];
  return Object.entries(v as Record<string, unknown>).flatMap(([k, x]) => leafPaths(x, prefix ? `${prefix}.${segment(k)}` : segment(k), leaves));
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

/** What a kind keeps out of the layers: fields core manages, and of those the ones a save sends. */
export interface Layers {
  /** Identity, relationships, runtime state: never inherited, never an override. */
  managed: readonly string[];
  /** The managed fields a save sends (the preset reference among them). */
  sent: readonly string[];
  /** Fields that only make sense together: "Save mine over it" merges them as one. */
  together?: readonly string[];
  /**
   * Objects replaced whole, as core declares them (`config::layers::resolve_with`): a tagged
   * union (a feed provider's `trigger`) or fields that only make sense together (a feed's
   * `modes.dns`). An edit inside one sets it all here; Inherit brings it all back.
   */
  leaves?: readonly string[];
  /** Choices, by path, with the fields that depend on each: `overIntent` keeps them on one side once the choice changed. */
  switches?: Readonly<Record<string, readonly string[]>>;
}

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
  leaves: ["trigger"],
};

/**
 * A feed's (core's `config::feed_live`). Its parsing settings and update gates inherit the
 * release's defaults (no preset); everything else is its own, `format` included. A rule type's
 * mode and its expiry move together: `modes.dns` is one leaf.
 */
export const FEED_LAYERS: Layers = {
  managed: ["id", "name", "category", "enabled", "provider", "file", "format", "system"],
  sent: ["id", "name", "category", "enabled", "format"],
  leaves: ["modes.dns", "modes.ip", "modes.browser", "modes.suricata"],
};

/** An upstream's. Its address, protocol and certificate name are those of its preset's resolver. */
export const UPSTREAM_LAYERS: Layers = {
  managed: ["id", "name", "preset", "owner"],
  sent: ["id", "name", "preset"],
  switches: {
    "preset.id": ["preset", "operator", "protocol", "ip", "port", "tls_host", "path", "trust_store", "block_page_ips"],
    protocol: ["protocol", "preset.params.transport", "port", "tls_host", "path", "trust_store"],
    "preset.params.transport": ["protocol", "preset.params.transport", "port", "tls_host", "path", "trust_store"],
  },
};

/** An upstream group's. `exclude` names members of its preset. */
export const UPSTREAM_GROUP_LAYERS: Layers = {
  managed: ["id", "name", "preset", "members", "system"],
  sent: ["id", "name", "preset"],
  switches: { "preset.id": ["preset", "exclude"] },
};

/** A lookup provider's. Its rules read the answers of its preset's service. */
export const LOOKUP_PROVIDER_LAYERS: Layers = {
  managed: ["id", "name", "module", "preset", "cache_generation", "last_self_test"],
  sent: ["id", "name", "module", "preset"],
  switches: { "preset.id": ["preset", "config.rules"] },
};

/** A stored intent without what core sets on its own (a self-test's result, the cache generation): what a save's check compares. */
export function storedIntent(stored: unknown, layers: Layers): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(isPlain(stored) ? stored : {})) {
    if (layers.managed.includes(k) && !layers.sent.includes(k)) continue;
    // As a save sends them: a managed field left empty is no key, and no preset is `null`.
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

/** `v` without its empty objects: they set nothing, but would be a leaf that hides what the other side adds inside. */
function withoutEmpty(v: unknown): unknown {
  if (!isPlain(v)) return v;
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, withoutEmpty(x)] as const).filter(([, x]) => !isPlain(x) || Object.keys(x).length > 0));
}

/**
 * `mergeIntents` for a form with choices other fields depend on (`Layers.switches`). Once either
 * side changed such a choice, it and those fields come from one side, so one service's address
 * never ends up on another's preset. While the preset stays, its parameters merge one by one.
 */
export function overIntent(base: unknown, mine: unknown, theirs: unknown, layers: Layers): Record<string, unknown> {
  const together = Object.entries(layers.switches ?? {})
    .filter(([choice]) => [mine, theirs].some((side) => !sameJson(at(side, choice), at(base, choice))))
    .flatMap(([, fields]) => fields);
  const notPreset = (k: string) => k !== "preset";
  const merged = mergeIntents(withoutEmpty(base), withoutEmpty(mine), withoutEmpty(theirs), { ...layers, managed: layers.managed.filter(notPreset), sent: layers.sent.filter(notPreset), together });
  return isPlain(merged.preset) ? { ...merged, preset: { params: {}, ...merged.preset } } : merged;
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
