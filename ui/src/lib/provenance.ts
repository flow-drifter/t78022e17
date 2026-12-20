// Where a setting's value comes from, as far as core's document tells it (DESIGN §6.3,
// terminology §4 "Setting provenance"). Core does not yet report which fields were set by the
// admin (API-NEEDS A-11), and stores a default the same way as a value typed in. So "Default"
// here means "the same as the default the OpenAPI document states", and "Changed" means "differs
// from it": honest about the value in effect, and all the document can tell. The managed and
// preset sources are an object's own rules and stay with its feature, as does leaving out a field
// whose default is a reference to another object rather than a setting.
import defaultsRoot from "virtual:schema-defaults";
import { deepEqual } from "./merge";
import { classify, clone, resolveRef, type JSONSchema, type SchemaRoot } from "./schema";

/** A field inside a schema: `"log"`, `"block_response.ttl"`, or its keys as a list. */
export type FieldPath = string | readonly string[];

/** "Default" or "Changed", in the shape `SettingField` takes as `provenance`. */
export type SchemaProvenance = { source: "default" } | { source: "override"; /** The default, in words. */ inherited?: string };

const MAX_DEPTH = 32;

function isPlain(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function keys(path: FieldPath): readonly string[] {
  return typeof path === "string" ? path.split(".").filter(Boolean) : path;
}

/** `over`'s values on top of `under`'s, objects key by key; anything else (a list too) as a whole. */
function overlay(under: unknown, over: unknown): unknown {
  if (over === undefined) return under;
  if (!isPlain(under) || !isPlain(over)) return over;
  const out: Record<string, unknown> = { ...under };
  for (const [k, v] of Object.entries(over)) out[k] = overlay(out[k], v);
  return out;
}

/**
 * The whole default a schema states: its own `default` over the defaults of its properties, so a
 * field its parent's default leaves out (`block_response.ipv4`) still has the one its own schema
 * gives. A nullable field without a default is null (left out); any other field without one has
 * none the document tells, and is undefined here rather than guessed.
 */
function stated(schema: JSONSchema | undefined, root: SchemaRoot, depth: number): unknown {
  if (depth > MAX_DEPTH) return undefined;
  const c = classify(schema, root);
  const own = c.schema.default;
  if (c.kind !== "object" || own === null) {
    if (own !== undefined) return clone(own);
    return c.nullable ? null : undefined;
  }
  if (own === undefined && c.nullable) return null;
  const out: Record<string, unknown> = {};
  for (const [k, p] of Object.entries(c.schema.properties ?? {})) {
    const v = stated(p, root, depth + 1);
    if (v !== undefined) out[k] = v;
  }
  return overlay(out, clone(own));
}

/**
 * The default the document states for the field at `path` inside `schema` (no path: the schema
 * itself), or undefined when it states none. Throws when the path names no field of the schema,
 * so a renamed field fails the build's tests instead of silently reading as "no default".
 */
export function defaultAt(schema: JSONSchema, root: SchemaRoot, path: FieldPath = []): unknown {
  let at: JSONSchema | undefined = schema;
  let value = stated(schema, root, 0);
  const walked: string[] = [];
  for (const key of keys(path)) {
    const c = classify(at, root);
    const next: JSONSchema | undefined = c.schema.properties?.[key];
    if (next === undefined) throw new Error(`the schema has no field ${[...walked, key].join(".")}`);
    walked.push(key);
    // The parent's default says what this field is; where it says nothing, the field's own does.
    const fromParent: unknown = isPlain(value) ? value[key] : undefined;
    value = fromParent !== undefined ? fromParent : stated(next, root, walked.length);
    at = next;
  }
  return value;
}

const cache = new Map<string, unknown>();

/**
 * The default core's OpenAPI document states for a field of a component: `schemaDefault(
 * "ProfileDef", "block_response.ttl")` is 10. Undefined when the document states none. The value
 * is a copy: it can be written into a form as the default.
 */
export function schemaDefault(component: string, path: FieldPath = []): unknown {
  const id = `${component}\n${keys(path).join("\n")}`;
  if (!cache.has(id)) {
    const ref = `#/components/schemas/${component}`;
    // The build includes only the components named in ui/build/schema-defaults.ts.
    if (resolveRef(ref, defaultsRoot) === undefined) throw new Error(`the build includes no defaults for ${component}`);
    cache.set(id, defaultAt({ $ref: ref }, defaultsRoot, path));
  }
  return clone(cache.get(id));
}

/**
 * Whether a value is what core would use had nothing been set: equal to the stated default, a
 * key the value leaves out counting as its default (core fills those in). False when the document
 * states no default.
 */
export function isSchemaDefault(component: string, path: FieldPath, value: unknown): boolean {
  const def = schemaDefault(component, path);
  if (def === undefined) return false;
  return deepEqual(overlay(def, value), def);
}

/**
 * The provenance of a field's value for `SettingField`: Default when it equals the document's
 * default, else Changed, with the default in words (`say`). Null
 * when the document states no default: then nothing is claimed, and the field shows no tag.
 */
export function schemaProvenance(component: string, path: FieldPath, value: unknown, say?: (def: unknown) => string): SchemaProvenance | null {
  const def = schemaDefault(component, path);
  if (def === undefined) return null;
  if (deepEqual(overlay(def, value), def)) return { source: "default" };
  return say ? { source: "override", inherited: say(def) } : { source: "override" };
}
