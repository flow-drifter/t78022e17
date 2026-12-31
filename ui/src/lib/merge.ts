// Edit forms against live data. For entities without a server-side version check (and alongside
// server revisions where core keeps one), a form keeps the value it was edited from (its base)
// and compares new data with it: a clean form follows the new data, a dirty one keeps its draft
// and offers to reload or to keep its changes on top of the new data.

/** Structural equality of JSON values (object key order ignored). */
export function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") {
    // A missing key, undefined and null all mean "not set" to core.
    return (a ?? null) === (b ?? null);
  }
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    const bb = b as unknown[];
    return a.length === bb.length && a.every((x, i) => deepEqual(x, bb[i]));
  }
  const ao = a as Record<string, unknown>;
  const bo = b as Record<string, unknown>;
  const keys = new Set([...Object.keys(ao), ...Object.keys(bo)]);
  for (const k of keys) {
    if (!deepEqual(own(ao, k), own(bo, k))) return false;
  }
  return true;
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function own(o: Record<string, unknown>, k: string): unknown {
  return Object.hasOwn(o, k) ? Object.getOwnPropertyDescriptor(o, k)?.value : undefined;
}

function setOwn(o: Record<string, unknown>, k: string, value: unknown): void {
  Object.defineProperty(o, k, { value, enumerable: true, configurable: true, writable: true });
}

/**
 * A three-way merge: the changes from `base` to `mine`, applied to `theirs`. Objects merge
 * key by key; anything else (arrays included, so an ordered list stays one choice) is a leaf.
 * Where both sides changed the same leaf, `mine` wins.
 */
export function merge3<T>(base: T, mine: T, theirs: T): T {
  if (deepEqual(mine, base)) return theirs;
  if (deepEqual(theirs, base)) return mine;
  if (isPlainObject(base) && isPlainObject(mine) && isPlainObject(theirs)) {
    const out: Record<string, unknown> = {};
    const keys = new Set([...Object.keys(base), ...Object.keys(mine), ...Object.keys(theirs)]);
    for (const k of keys) {
      const v = merge3(own(base, k), own(mine, k), own(theirs, k));
      if (v !== undefined) setOwn(out, k, v);
    }
    return out as T;
  }
  return mine;
}

/** `merge3` with `together` (a login's fields, say) taken as one from `mine` once any of them changed there, else from `theirs`. */
export function merge3Together<T extends object>(base: T, mine: T, theirs: T, together: readonly (keyof T)[]): T {
  const side = together.some((k) => !deepEqual(mine[k], base[k])) ? mine : theirs;
  return { ...merge3(base, mine, theirs), ...Object.fromEntries(together.map((k) => [k, side[k]])) };
}

export function omitKey<T>(obj: Readonly<Record<string, T>>, key: string): Record<string, T> {
  return Object.fromEntries(Object.entries(obj).filter(([k]) => k !== key));
}

/** The entries of `obj` with one of `keys`. */
export function pickKeys<T>(obj: Readonly<Record<string, T>>, keys: readonly string[]): Record<string, T> {
  return Object.fromEntries(Object.entries(obj).filter(([key]) => keys.includes(key)));
}
