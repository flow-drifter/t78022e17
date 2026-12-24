// JSON Schema helpers for the generic form (core.md §12): module `Config` schemas (schemars,
// draft 2020-12, `$defs`) and the OpenAPI document's components (`#/components/schemas/…`).

export type JSONSchema = boolean | SchemaObject;

export interface SchemaObject {
  $ref?: string;
  type?: string | string[];
  title?: string;
  description?: string;
  default?: unknown;
  examples?: unknown[];
  enum?: unknown[];
  const?: unknown;
  properties?: Record<string, JSONSchema>;
  required?: string[];
  additionalProperties?: JSONSchema;
  items?: JSONSchema;
  oneOf?: JSONSchema[];
  anyOf?: JSONSchema[];
  allOf?: JSONSchema[];
  format?: string;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  pattern?: string;
  readOnly?: boolean;
  writeOnly?: boolean;
  nullable?: boolean;
  $defs?: Record<string, JSONSchema>;
  definitions?: Record<string, JSONSchema>;
  "x-picket-warning"?: PicketWarning;
  [key: string]: unknown;
}

/** `"x-picket-warning": {"when": [<values>], "text": "…"}` (providers.md §1). */
export interface PicketWarning {
  when?: unknown[];
  text?: string;
}

/** The document `$ref`s resolve against. */
export type SchemaRoot = Record<string, unknown>;

export interface EnumOption {
  value: unknown;
  label: string;
  description?: string;
}

export type FieldKind = "string" | "number" | "integer" | "boolean" | "enum" | "object" | "map" | "array" | "union" | "any";

export interface Classified {
  kind: FieldKind;
  /** The schema without its null branch, `$ref`s resolved. */
  schema: SchemaObject;
  nullable: boolean;
  options?: EnumOption[];
  /** Union variants (resolved), and the tag property when every variant carries a `const` one. */
  variants?: SchemaObject[];
  tag?: string;
  /** The component or `$defs` name the field came from, when it was a `$ref`. */
  refName?: string;
}

const MAX_DEPTH = 32;

function isObj(s: unknown): s is SchemaObject {
  return !!s && typeof s === "object" && !Array.isArray(s);
}

/** Resolves a local JSON pointer `$ref` (`#/$defs/X`, `#/components/schemas/X`). */
export function resolveRef(ref: string, root: SchemaRoot): JSONSchema | undefined {
  if (!ref.startsWith("#")) return undefined;
  let parts: string[];
  try {
    parts = ref
      .slice(1)
      .split("/")
      .filter(Boolean)
      .map((p) => decodeURIComponent(p.replaceAll("~1", "/").replaceAll("~0", "~")));
  } catch {
    return undefined;
  }
  let cur: unknown = root;
  for (const p of parts) {
    if (!cur || typeof cur !== "object" || !Object.hasOwn(cur, p)) return undefined;
    cur = Object.getOwnPropertyDescriptor(cur, p)?.value;
  }
  return cur as JSONSchema | undefined;
}

export function refName(ref: string | undefined): string | undefined {
  return ref ? ref.split("/").pop() : undefined;
}

/**
 * Resolves `$ref` (keeping sibling keywords such as `description`, `default` and
 * `x-picket-warning`, which override the target's) and single-element `allOf`.
 */
export function deref(schema: JSONSchema | undefined, root: SchemaRoot, depth = 0): SchemaObject {
  if (schema === true || schema === undefined) return {};
  if (schema === false) return { not: {} };
  if (depth > MAX_DEPTH) return {};
  let s: SchemaObject = schema;
  if (s.$ref) {
    const target = resolveRef(s.$ref, root);
    const { $ref, ...siblings } = s;
    const resolved = deref(target, root, depth + 1);
    s = { ...resolved, ...siblings, __ref: $ref };
  }
  if (s.allOf?.length === 1) {
    const { allOf, ...rest } = s;
    s = { ...deref(allOf[0], root, depth + 1), ...rest };
  }
  return s;
}

function isNullSchema(s: JSONSchema, root: SchemaRoot): boolean {
  const d = deref(s, root);
  return d.type === "null" || (Array.isArray(d.type) && d.type.length === 1 && d.type[0] === "null") || d.const === null;
}

function scalarLabel(v: unknown): string {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return String(v);
  if (v === null || v === undefined) return String(v);
  return JSON.stringify(v);
}

function enumOptionsOf(variants: SchemaObject[], root: SchemaRoot): EnumOption[] | null {
  const out: EnumOption[] = [];
  for (const v0 of variants) {
    const v = deref(v0, root);
    if (v.const !== undefined) {
      out.push({ value: v.const, label: scalarLabel(v.const), description: v.description });
    } else if (Array.isArray(v.enum)) {
      for (const e of v.enum) out.push({ value: e, label: scalarLabel(e), description: undefined });
    } else if (v.oneOf || v.anyOf) {
      const nested = enumOptionsOf((v.oneOf ?? v.anyOf) as SchemaObject[], root);
      if (!nested) return null;
      out.push(...nested);
    } else {
      return null;
    }
  }
  return out;
}

function findTag(variants: SchemaObject[]): string | undefined {
  const firstVariant = variants[0];
  if (!firstVariant || !variants.every((v) => v.properties)) return undefined;
  const first = firstVariant.properties ?? {};
  for (const key of Object.keys(first)) {
    const all = variants.every((v) => {
      const p = v.properties?.[key];
      return isObj(p) && (p.const !== undefined || (Array.isArray(p.enum) && p.enum.length === 1));
    });
    if (all) return key;
  }
  return undefined;
}

/** Normalises a schema into the kind of control that edits it. */
export function classify(schema0: JSONSchema | undefined, root: SchemaRoot): Classified {
  let s = deref(schema0, root);
  const ref = refName(s.__ref as string | undefined);
  let nullable = s.nullable === true;

  // `type: [T, "null"]`
  if (Array.isArray(s.type)) {
    const types = s.type.filter((t) => t !== "null");
    if (types.length < s.type.length) nullable = true;
    s = { ...s, type: types.length === 1 ? types[0] : types };
  }
  // `anyOf/oneOf: [X, {type: null}]`
  for (const key of ["anyOf", "oneOf"] as const) {
    const list = s[key];
    if (Array.isArray(list) && list.some((x) => isNullSchema(x, root))) {
      nullable = true;
      const rest = list.filter((x) => !isNullSchema(x, root));
      const { [key]: _omit, ...others } = s;
      if (rest.length === 1) {
        const inner = classify(rest[0], root);
        // Keep the outer description/default/warning over the inner ones.
        const merged: SchemaObject = { ...inner.schema, ...others };
        return { ...inner, schema: merged, nullable: true, refName: inner.refName ?? ref };
      }
      s = { ...others, [key]: rest };
    }
  }
  if (s.enum && Array.isArray(s.enum)) {
    const values = s.enum.filter((v) => v !== null);
    if (values.length < s.enum.length) nullable = true;
    return {
      kind: "enum",
      schema: s,
      nullable,
      refName: ref,
      options: values.map((v) => ({ value: v, label: scalarLabel(v) })),
    };
  }
  if (s.const !== undefined) {
    return { kind: "enum", schema: s, nullable, refName: ref, options: [{ value: s.const, label: scalarLabel(s.const), description: s.description }] };
  }
  const combo = s.oneOf ?? s.anyOf;
  if (Array.isArray(combo) && combo.length > 0) {
    const variants = combo.map((v) => deref(v, root));
    const options = enumOptionsOf(variants, root);
    if (options) return { kind: "enum", schema: s, nullable, options, refName: ref };
    return { kind: "union", schema: s, nullable, variants, tag: findTag(variants), refName: ref };
  }
  const type = Array.isArray(s.type) ? s.type[0] : s.type;
  switch (type) {
    case "string":
      return { kind: "string", schema: s, nullable, refName: ref };
    case "integer":
      return { kind: "integer", schema: s, nullable, refName: ref };
    case "number":
      return { kind: "number", schema: s, nullable, refName: ref };
    case "boolean":
      return { kind: "boolean", schema: s, nullable, refName: ref };
    case "array":
      return { kind: "array", schema: s, nullable, refName: ref };
    case "object":
      if (s.properties && Object.keys(s.properties).length > 0) return { kind: "object", schema: s, nullable, refName: ref };
      if (isObj(s.additionalProperties) || s.additionalProperties === true) return { kind: "map", schema: s, nullable, refName: ref };
      return { kind: "any", schema: s, nullable, refName: ref };
    default:
      if (s.properties) return { kind: "object", schema: s, nullable, refName: ref };
      return { kind: "any", schema: s, nullable, refName: ref };
  }
}

function cloneJson(v: unknown): unknown {
  if (v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map((item) => (item === undefined ? null : cloneJson(item)));
  return Object.fromEntries(
    Object.entries(v)
      .filter(([, val]) => val !== undefined)
      .map(([k, val]) => [k, cloneJson(val)]),
  );
}

export function clone<T>(v: T): T {
  return v === undefined ? v : (cloneJson(v) as T);
}

/** Whether a value matches a schema's pattern. True for a pattern JavaScript can't compile (core's are Rust's): core checks that one on save. */
export function matchesPattern(pattern: string, value: string): boolean {
  let re: RegExp;
  try {
    re = new RegExp(pattern, "u");
  } catch {
    return true;
  }
  return re.test(value);
}
