import { describe, expect, it } from "vitest";
import type { Provenance } from "@/components/patterns/setting-field";
import { defaultAt, isSchemaDefault, schemaDefault, schemaProvenance } from "./provenance";

describe("a field's default, from core's document", () => {
  it("reads a field's stated default, by a dotted path or a list of keys", () => {
    expect(schemaDefault("ProfileDef", "query_log")).toBe("all");
    expect(schemaDefault("ProfileDef", "admitted_sources")).toEqual([{ network: "everyone" }]);
    expect(schemaDefault("ProfileDef", "block_response.ttl")).toBe(10);
    expect(schemaDefault("ProfileDef", ["firewall", "grace_s"])).toBe(120);
    expect(schemaDefault("EdgeDef", "cache.size_mib")).toBe(8);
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
    const first = schemaDefault("ProfileDef", "admitted_sources") as { network: string }[];
    first.push({ network: "private" });
    expect(schemaDefault("ProfileDef", "admitted_sources")).toEqual([{ network: "everyone" }]);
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
    expect(isSchemaDefault("ProfileDef", "admitted_sources", [{ network: "everyone" }, { network: "private" }])).toBe(false);
    expect(isSchemaDefault("ProfileDef", "admitted_sources", [{ network: "everyone" }])).toBe(true);
    expect(isSchemaDefault("ProfileDef", "traffic_alerts.lookup_providers", null)).toBe(true);
    expect(isSchemaDefault("ProfileDef", "traffic_alerts.lookup_providers", [])).toBe(false);
  });

  it("gives SettingField its provenance, with the default in words for a value set here", () => {
    const def: Provenance | null = schemaProvenance("ProfileDef", "firewall.grace_s", 120);
    expect(def).toEqual({ source: "default" });
    const set: Provenance | null = schemaProvenance("ProfileDef", "firewall.grace_s", 30, (s) => `${String(s)} seconds`);
    expect(set).toEqual({ source: "override", inherited: "120 seconds" });
    expect(schemaProvenance("ProfileDef", "firewall.grace_s", 30)).toEqual({ source: "override" });
  });

  it("claims nothing where the document states no default", () => {
    expect(schemaDefault("FirmwareMin", "target")).toBeUndefined();
    expect(schemaProvenance("FirmwareMin", "target", "UCGF")).toBeNull();
    expect(isSchemaDefault("FirmwareMin", "target", "UCGF")).toBe(false);
  });
});
