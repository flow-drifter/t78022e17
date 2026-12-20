import type { Plugin } from "vite";
import api from "../src/api/openapi.json" with { type: "json" };

// The components whose defaults the console reads (`schemaDefault` in src/lib/provenance.ts).
const DEFAULT_COMPONENTS = ["ProfileDef", "LookupProviderDef"];
// The keywords a default is read from: `classify`, `deref` and `defaultAt` in src/lib/.
const DEFAULT_KEYWORDS = new Set(["$ref", "allOf", "anyOf", "oneOf", "type", "nullable", "enum", "const", "default", "properties"]);

function defaultsOnly(schema: unknown): unknown {
  if (Array.isArray(schema)) return schema.map(defaultsOnly);
  if (!schema || typeof schema !== "object") return schema;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(schema)) {
    if (!DEFAULT_KEYWORDS.has(key)) continue;
    if (key === "properties") out[key] = Object.fromEntries(Object.entries(value as object).map(([k, v]) => [k, defaultsOnly(v)]));
    else out[key] = ["default", "enum", "const"].includes(key) ? value : defaultsOnly(value);
  }
  return out;
}

/** The `$ref`s in a schema left by `defaultsOnly`, outside its values. */
function refsIn(schema: unknown): string[] {
  if (Array.isArray(schema)) return schema.flatMap(refsIn);
  if (!schema || typeof schema !== "object") return [];
  return Object.entries(schema).flatMap(([key, value]) => {
    if (key === "$ref") return typeof value === "string" ? [value] : [];
    if (key === "properties") return Object.values(value as object).flatMap(refsIn);
    return ["default", "enum", "const"].includes(key) ? [] : refsIn(value);
  });
}

/**
 * `virtual:schema-defaults`: the part of core's OpenAPI document the console's defaults come from,
 * so the bundle carries those instead of the whole document. Built from the same document as the
 * API types; `src/lib/provenance.test.ts` checks every field's default against the whole document.
 */
export const schemaDefaults: Plugin = {
  name: "schema-defaults",
  resolveId(id) {
    if (id === "virtual:schema-defaults") return "\0schema-defaults";
  },
  load(id) {
    if (id !== "\0schema-defaults") return;
    const all: Record<string, unknown> = api.components.schemas;
    const schemas: Record<string, unknown> = {};
    const pending = [...DEFAULT_COMPONENTS];
    for (let name = pending.pop(); name !== undefined; name = pending.pop()) {
      if (Object.hasOwn(schemas, name)) continue;
      if (!Object.hasOwn(all, name)) this.error("core's document has no component " + name);
      schemas[name] = defaultsOnly(all[name]);
      for (const ref of refsIn(schemas[name])) {
        const target = /^#\/components\/schemas\/([^/]+)$/.exec(ref)?.[1];
        if (target === undefined) this.error(`unsupported reference ${ref} in ${name}`);
        pending.push(target);
      }
    }
    return "export default " + JSON.stringify({ components: { schemas } });
  },
};
