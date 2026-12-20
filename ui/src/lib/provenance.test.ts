import { describe, expect, it } from "vitest";
import built from "virtual:schema-defaults";
import { openapiRoot } from "./openapi";
import type { FieldPath, SchemaProvenance as Provenance } from "./provenance";
import { defaultAt, isSchemaDefault, schemaDefault, schemaProvenance } from "./provenance";
import { classify, type JSONSchema } from "./schema";

/** The default the whole document states, for a component the build leaves out. */
const documentDefault = (component: string, path: FieldPath) => defaultAt({ $ref: `#/components/schemas/${component}` }, openapiRoot, path);

describe("a field's default, from core's document", () => {
  it("reads a field's stated default, by a dotted path or a list of keys", () => {
    expect(schemaDefault("ProfileDef", "query_log")).toBe("all");
    expect(schemaDefault("ProfileDef", "traffic_alerts.feed_categories")).toEqual(["security"]);
    expect(schemaDefault("ProfileDef", "block_response.ttl")).toBe(10);
    expect(schemaDefault("ProfileDef", ["block_response", "ttl"])).toBe(10);
    expect(documentDefault("Settings", ["firewall", "grace_s"])).toBe(120);
    expect(documentDefault("EdgeDef", "cache.size_mib")).toBe(8);
  });

  it("builds in the defaults of every field of the components the console reads, as the whole document states them", () => {
    const components = Object.keys((built as { components: { schemas: object } }).components.schemas);
    expect(components).toEqual(expect.arrayContaining(["ProfileDef", "LookupProviderDef", "BlockResponse", "Category"]));
    let fields = 0;
    function check(component: string, schema: JSONSchema, path: string[]) {
      fields++;
      expect(schemaDefault(component, path), [component, ...path].join(".")).toEqual(documentDefault(component, path));
      if (path.length < 8) for (const [k, p] of Object.entries(classify(schema, openapiRoot).schema.properties ?? {})) check(component, p, [...path, k]);
    }
    for (const c of components) check(c, { $ref: `#/components/schemas/${c}` }, []);
    expect(fields).toBeGreaterThan(100);
    // Only the keywords defaults are read from: no descriptions, item schemas or extensions.
    expect(JSON.stringify(built)).not.toMatch(/"(description|items|x-picket[\w-]*)":/);
  });

  it("refuses a component the build leaves out, so a new one fails a test", () => {
    expect(() => schemaDefault("Settings", "firewall.grace_s")).toThrow("the build includes no defaults for Settings");
  });

  it("fills what a parent's default leaves out from the field's own schema, and a nullable field is null", () => {
    expect(schemaDefault("ProfileDef", "block_response")).toEqual({ type: "null_ip", ttl: 10, ipv4: null, ipv6: null });
    expect(schemaDefault("ProfileDef", "block_response.ipv4")).toBeNull();
    expect(schemaDefault("ProfileDef", "traffic_alerts.lookup_providers")).toBeNull();
  });

  it("lets the parent's default win over the field's own", () => {
    const root = {
      $defs: { Inner: { type: "object", properties: { a: { type: "integer", default: 1 }, b: { type: "integer", default: 2 }, c: { type: "integer" } } } },
    };
    const schema = { type: "object", properties: { inner: { $ref: "#/$defs/Inner", default: { a: 5 } } } };
    expect(defaultAt(schema, root, "inner")).toEqual({ a: 5, b: 2 });
    expect(defaultAt(schema, root, "inner.a")).toBe(5);
    expect(defaultAt(schema, root, "inner.b")).toBe(2);
    // No default stated and not nullable: none is told, so none is made up.
    expect(defaultAt(schema, root, "inner.c")).toBeUndefined();
    expect(defaultAt(schema, root)).toEqual({ inner: { a: 5, b: 2 } });
  });

  it("gives a copy each time, so a Reset value can be edited", () => {
    const first = schemaDefault("ProfileDef", "traffic_alerts.feed_categories") as string[];
    first.push("ads");
    expect(schemaDefault("ProfileDef", "traffic_alerts.feed_categories")).toEqual(["security"]);
  });

  it("refuses a path that names no field, so a renamed field fails a test", () => {
    expect(() => schemaDefault("ProfileDef", "block_response.code")).toThrow("the schema has no field block_response.code");
    expect(() => schemaDefault("ProfileDef", "nope")).toThrow("the schema has no field nope");
  });
});

describe("Default or Set here", () => {
  it("is Default when the value equals the stated default, a key left out counting as its default", () => {
    expect(isSchemaDefault("ProfileDef", "query_log", "all")).toBe(true);
    expect(isSchemaDefault("ProfileDef", "query_log", "blocked_and_problems")).toBe(false);
    expect(isSchemaDefault("ProfileDef", "block_response", { type: "null_ip", ttl: 10 })).toBe(true);
    expect(isSchemaDefault("ProfileDef", "block_response", { ttl: 10, ipv6: null, type: "null_ip", ipv4: null })).toBe(true);
    expect(isSchemaDefault("ProfileDef", "block_response", { type: "null_ip", ttl: 60 })).toBe(false);
    // A list is one choice: its order counts.
    expect(isSchemaDefault("ProfileDef", "traffic_alerts.feed_categories", ["security", "ads"])).toBe(false);
    expect(isSchemaDefault("ProfileDef", "traffic_alerts.feed_categories", ["security"])).toBe(true);
    expect(isSchemaDefault("ProfileDef", "traffic_alerts.lookup_providers", null)).toBe(true);
    expect(isSchemaDefault("ProfileDef", "traffic_alerts.lookup_providers", [])).toBe(false);
  });

  it("gives SettingField its provenance, with the default in words for a value set here", () => {
    const def: Provenance | null = schemaProvenance("ProfileDef", "block_response.ttl", 10);
    expect(def).toEqual({ source: "default" });
    const set: Provenance | null = schemaProvenance("ProfileDef", "block_response.ttl", 30, (s) => `${String(s)} seconds`);
    expect(set).toEqual({ source: "override", inherited: "10 seconds" });
    expect(schemaProvenance("ProfileDef", "block_response.ttl", 30)).toEqual({ source: "override" });
  });

  it("claims nothing where the document states no default", () => {
    expect(documentDefault("BindingBody", "object")).toBeUndefined();
    expect(schemaDefault("Duration")).toBeUndefined();
    expect(schemaProvenance("Duration", [], "1h")).toBeNull();
    expect(isSchemaDefault("Duration", [], "1h")).toBe(false);
  });
});
