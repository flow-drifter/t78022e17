// The tests' stand-in for core's profiles and edges with live defaults (test/local-core.ts) holds
// the defaults core's document states.
import { describe, expect, it } from "vitest";
import { schemaDefault } from "@/lib/provenance";
import { edgeIntentView, edgeRetentionH, edgeView, profileIntentView, profileView } from "./local-core";

const without = (v: unknown, keys: string[]) => Object.fromEntries(Object.entries(v as Record<string, unknown>).filter(([k]) => !keys.includes(k)));

describe("core's profiles and edges for the tests (#71)", () => {
  it("inherit the defaults core's document states", () => {
    const profile = without(schemaDefault("ProfileDef"), ["id", "name", "system", "admitted_sources", "allow", "block", "upstream_group", "forward_zones", "lookup_providers", "trial_bundles"]);
    // Core leaves out a blocked reply's addresses where there are none; the document states them null.
    profile.block_response = without(profile.block_response, ["ipv4", "ipv6"]);
    expect(profileIntentView({ id: "p" }).inherited).toEqual(profile);
    const edge = schemaDefault("EdgeDef") as Record<string, Record<string, unknown>>;
    const inherited = edgeIntentView({ id: "e", platform: "debian" }).inherited as Record<string, Record<string, unknown>>;
    for (const k of ["auto_update", "bundle_budget_mib", "verdict_budget_mib", "cache", "limits"]) expect(inherited[k], k).toEqual(edge[k]);
    expect(inherited.overlay_budget_mib).toBe(4);
    expect(inherited.firewall).toEqual({ ack_wait_ms: edge.firewall!.ack_wait_ms });
  });

  it("take a served profile's or edge's intent to be what differs from what it inherits", () => {
    const p = profileView({ id: "kids", name: "Kids", block: ["b"], query_log: "none", firewall: { grace_s: 120, add_entries: false } });
    expect(p.stored).toEqual({ id: "kids", name: "Kids", block: ["b"], query_log: "none", firewall: { add_entries: false } });
    expect(p.provenance.query_log?.source).toBe("override");
    expect(p.provenance["firewall.grace_s"]?.source).toBe("default");
    const e = edgeView({ id: "e1", name: "e1", platform: "unifi", key: "SHA256:x", cache: { size_mib: 32, stale_ttl_s: 30 }, firewall: { interfaces: [{ name: "br0" }], ack_wait_ms: 20 }, listeners: ["l1"] });
    expect(e.provenance["cache.size_mib"]?.source).toBe("override");
    expect(e.provenance.overlay_budget_mib?.source).toBe("preset");
    expect((e.stored as Record<string, unknown>).firewall).toEqual({ interfaces: [{ name: "br0" }] });
    expect((e.inherited as Record<string, unknown>).overlay_budget_mib).toBe(16);
  });

  it("keep an intent as core keeps it: a partial leaf whole, no empty object, and core's log retention (#71)", () => {
    const p = profileIntentView({ id: "p", ttl: { max: 60 }, block_response: { type: "nxdomain" }, firewall: {}, query_log: "all" });
    expect(p.stored).toEqual({ id: "p", ttl: { min: 0, max: 60 }, block_response: { type: "nxdomain", ttl: 10 }, query_log: "all" });
    expect(p.provenance.query_log?.source).toBe("override");
    expect(p.provenance["firewall.grace_s"]?.source).toBe("default");
    expect(edgeRetentionH("2d")).toBe(48);
    expect(edgeRetentionH("90m")).toBe(2);
    expect(edgeRetentionH("10s")).toBe(1);
    // As core reads durations: weeks, and sums.
    expect(edgeRetentionH("1w")).toBe(168);
    expect(edgeRetentionH("1d12h")).toBe(36);
    expect(edgeRetentionH("90")).toBe(1);
    const e = edgeIntentView({ id: "e", platform: "unifi", cache: { size_mib: 8 }, logging: { retention_h: 5 } }, 48);
    expect((e.effective.logging as Record<string, unknown>).retention_h).toBe(48);
    expect(e.provenance["cache.size_mib"]?.source).toBe("override");
    expect(e.effective.cache).toMatchObject({ size_mib: 8, stale_ttl_s: 30 });
    // An overlay budget set to null stays null in the view, as core's `EdgeDef` keeps it; only
    // the rendered configuration turns it into the platform's number.
    const debian = edgeIntentView({ id: "d", platform: "debian", overlay_budget_mib: null });
    expect(debian.stored.overlay_budget_mib).toBeNull();
    expect(debian.effective.overlay_budget_mib).toBeNull();
    expect(edgeIntentView({ id: "d", platform: "debian", overlay_budget_mib: 12 }).effective.overlay_budget_mib).toBe(12);
  });
});
