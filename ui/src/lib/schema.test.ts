import { describe, expect, it } from "vitest";
import dns from "@/test/fixtures/dns-module-schema.json";
import { openapiRoot } from "./openapi";
import { classify, resolveRef, type SchemaRoot } from "./schema";

const dnsRoot = dns as unknown as SchemaRoot;
const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });

describe("classify", () => {
  it("reads `type: [T, null]` as a nullable T", () => {
    const c = classify((dnsRoot.$defs as Record<string, unknown>).RawServer as never, dnsRoot);
    expect(c.kind).toBe("object");
    const port = classify(c.schema.properties!.port, dnsRoot);
    expect(port).toMatchObject({ kind: "integer", nullable: true });
  });

  it("reads anyOf [X, null] as a nullable X, keeping the reference's fields", () => {
    const c = classify((dnsRoot.properties as Record<string, unknown>).self_test as never, dnsRoot);
    expect(c.kind).toBe("object");
    expect(c.nullable).toBe(true);
    expect(Object.keys(c.schema.properties ?? {})).toEqual(["name", "expect", "cron"]);
  });

  it("flattens oneOf of consts and enums into one enum (BlockResponseType)", () => {
    const c = classify(ref("BlockResponseType"), openapiRoot);
    expect(c.kind).toBe("enum");
    expect(c.options?.map((o) => o.value)).toEqual(["nxdomain", "nodata", "refused", "null_ip", "custom_ip"]);
    expect(c.options?.find((o) => o.value === "custom_ip")?.description).toMatch(/ipv4/);
  });

  it("finds the tag of a tagged union (a feed provider's trigger)", () => {
    const c = classify(ref("Trigger"), openapiRoot);
    expect(c.kind).toBe("union");
    expect(c.tag).toBe("kind");
  });

  it("handles a union of a const and an object (core's resolver: the host's, or a shared upstream group)", () => {
    const c = classify(ref("Resolver"), openapiRoot);
    expect(c.kind).toBe("union");
  });

  it("reads rule policy options as nullable enums (null = the default)", () => {
    const rp = classify(ref("RulePolicy"), openapiRoot);
    const redirects = classify(rp.schema.properties!.redirects, openapiRoot);
    expect(redirects).toMatchObject({ kind: "enum", nullable: true });
    expect(redirects.options?.map((o) => o.value)).toEqual(["drop", "keep"]);
  });
});

describe("resolveRef", () => {
  it("resolves only own properties and refuses inherited prototype properties", () => {
    expect(resolveRef("#/$defs/RawServer", dnsRoot)).toBeDefined();
    expect(resolveRef("#/__proto__", dnsRoot)).toBeUndefined();
    expect(resolveRef("#/constructor/prototype", dnsRoot)).toBeUndefined();
    expect(resolveRef("#/$defs/toString", dnsRoot)).toBeUndefined();
  });

  it("returns undefined instead of throwing on malformed percent-encoding", () => {
    expect(resolveRef("#/$defs/%E0%A4%A", dnsRoot)).toBeUndefined();
    expect(resolveRef("#/$defs/%ZZ", dnsRoot)).toBeUndefined();
  });
});
