// The demo's live defaults (#12): a draft's view applies what the draft sets, as core does, for a
// `dns` lookup provider, an upstream and an upstream group; what the demo cannot build it refuses.
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { seed } from "./seed";

function demo() {
  const state = seed({ ...wave5, ...core });
  return (method: string, path: string, body?: unknown) => handle(state, method, path, new URLSearchParams(), body);
}

type View = { stored: Record<string, unknown>; effective: Record<string, unknown>; provenance: Record<string, unknown> };

describe("the demo's draft views", () => {
  it("apply a dns draft's overrides over its preset (CodeRabbit), and refuse a preset the demo cannot build", () => {
    const request = demo();
    const plain = request("POST", "/lookup-modules/dns/resolve", { preset: null, before_answer_timeout_ms: 999 });
    expect(plain.status).toBe(200);
    const v = plain.body as View;
    expect(v.stored.before_answer_timeout_ms).toBe(999);
    expect(v.effective.before_answer_timeout_ms).toBe(999);
    expect(v.provenance.before_answer_timeout_ms).toEqual({ source: "override", inherited: 150, inherited_from: "default" });
    const quad9 = request("POST", "/lookup-modules/dns/resolve", { preset: { id: "quad9", params: {} }, config: { qtype: "AAAA" } }).body as View;
    expect((quad9.effective.config as Record<string, unknown>).qtype).toBe("AAAA");
    expect(quad9.provenance["config.qtype"]).toEqual({ source: "override", preset: "quad9", inherited: "A", inherited_from: "preset" });
    expect(quad9.provenance["config.rules"]).toEqual({ source: "preset", preset: "quad9" });
    expect(request("POST", "/lookup-modules/dns/resolve", { preset: { id: "quad9", params: { transport: "doh" } } }).status).toBe(405);
    const cfs = request("POST", "/lookup-modules/dns/resolve", { preset: { id: "cloudflare-security", params: {} } });
    expect(cfs.status).toBe(200);
    const cv = cfs.body as View & { chain: { layer: string; title?: string }[] };
    expect(cv.effective.category).toBe("security");
    expect((cv.effective.config as { self_test: { name: string } }).self_test.name).toBe("malware.testcategory.com");
    expect(cv.chain[1]).toEqual({ layer: "preset", id: "cloudflare-security", title: "Cloudflare Security" });
  });

  it("apply an upstream's and a group's overrides over their presets", () => {
    const request = demo();
    const u = request("POST", "/upstream-drafts/resolve", { id: "x", name: "X", preset: { id: "quad9", params: { address: "v4b" } }, port: 8853 }).body as View;
    expect(u.effective).toMatchObject({ ip: "149.112.112.112", port: 8853, tls_host: "dns.quad9.net" });
    expect(u.provenance.port).toEqual({ source: "override", preset: "quad9", inherited: 853, inherited_from: "preset" });
    const g = request("POST", "/upstream-group-drafts/resolve", { id: "g", name: "G", preset: { id: "cloudflare", params: {} }, exclude: ["dot-v6a"], strategy: "failover" }).body as View;
    expect(g.effective.members).toEqual(["g--dot-v4a", "g--dot-v4b", "g--dot-v6b", "g--doh-v4a"]);
    expect(g.provenance.strategy).toEqual({ source: "override", preset: "cloudflare", inherited: "fastest", inherited_from: "preset" });
    // The system Cloudflare Security group, built from its own preset.
    const cfs = request("GET", "/upstream-groups/cloudflare-security").body as { members: string[] };
    expect(cfs.members).toEqual(["cloudflare-security--dot-v4a", "cloudflare-security--dot-v4b", "cloudflare-security--dot-v6a", "cloudflare-security--dot-v6b", "cloudflare-security--doh-v4a"]);
  });

  it("serves the system Cloudflare group with its members built from its preset, and the q9 provider's group", () => {
    const request = demo();
    const ups = (request("GET", "/upstreams").body as { items: Record<string, unknown>[] }).items;
    expect(ups.find((u) => u.id === "cloudflare--dot-v4a")).toMatchObject({ owner: "cloudflare", ip: "1.1.1.1", tls_host: "one.one.one.one" });
    expect(ups.some((u) => String(u.id).startsWith("cf-"))).toBe(false);
    const view = request("GET", "/upstreams/cloudflare--dot-v4a/resolved").body as View;
    expect(view.effective.owner).toBe("cloudflare");
    expect((request("GET", "/upstream-groups/quad9").body as Record<string, unknown>).upstreams).toEqual(["quad9--v4a", "quad9--v4b", "quad9-ecs"]);
  });
});

describe("the demo's refusals and seeds (CodeRabbit)", () => {
  it("renames the seeded trust store with its own certificates", () => {
    const request = demo();
    const store = request("GET", "/trust-stores/home-ca").body as { id: string; pem: string; certificates: unknown[] };
    expect(store.certificates).toHaveLength(2);
    expect(request("PUT", "/trust-stores/home-ca", { id: store.id, name: "Renamed", pem: store.pem }).status).toBe(200);
  });
});
