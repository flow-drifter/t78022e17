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
  });

  it("apply an upstream's and a group's overrides over their presets", () => {
    const request = demo();
    const u = request("POST", "/upstream-drafts/resolve", { id: "x", name: "X", preset: { id: "quad9", params: { address: "v4b" } }, port: 8853 }).body as View;
    expect(u.effective).toMatchObject({ ip: "149.112.112.112", port: 8853, tls_host: "dns.quad9.net" });
    expect(u.provenance.port).toEqual({ source: "override", preset: "quad9", inherited: 853, inherited_from: "preset" });
    const g = request("POST", "/upstream-group-drafts/resolve", { id: "g", name: "G", preset: { id: "cloudflare", params: {} }, exclude: ["dot-v6a"], strategy: "failover" }).body as View;
    expect(g.effective.members).toEqual(["g--dot-v4a", "g--dot-v4b", "g--dot-v6b", "g--doh-v4a"]);
    expect(g.provenance.strategy).toEqual({ source: "override", preset: "cloudflare", inherited: "fastest", inherited_from: "preset" });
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
  it("takes IPv6 ranges only as addresses with a prefix of 0 to 128", () => {
    const request = demo();
    const create = (id: string, entry: string) => request("POST", "/networks", { id, name: id, entries: [entry] }).status;
    expect(create("a", "2001:db8::/64")).toBe(201);
    expect(create("v4-pad", "10.0.0.0/08")).toBe(201);
    expect(create("v6-pad", "2001:db8::/064")).toBe(201);
    expect(create("v6-zeros", "2001:db8::/000")).toBe(201);
    expect(create("mapped", "::ffff:192.168.1.0/120")).toBe(201);
    expect(create("b", "2001:db8::/129")).toBe(422);
    expect(create("c", ":")).toBe(422);
    expect(create("wide-v4-a", "192.168.1.0/024")).toBe(422);
    expect(create("wide-v4-b", "192.168.1.0/000")).toBe(422);
    expect(create("wide-v6-a", "2001:db8::/0064")).toBe(422);
    expect(create("wide-v6-b", "2001:db8::/0000")).toBe(422);
    expect(create("empty-prefix", "192.168.1.0/")).toBe(422);
    expect(create("octal-v4", "192.168.01.0/24")).toBe(422);
  });

  it("matches demo device configured answers to core precedence, admission fallthrough and null client on default", () => {
    const state = seed({ ...wave5, ...core });
    // Put a broader subnet before a narrower one, a names-only MAC entry, and a profile with network admission (`guests` only admits `guest-wifi` = 192.168.50.0/24).
    state.clients = [
      { name: "broad", macs: [], source_ips: ["192.168.0.0/16"], profile: "guests", tags: [], position: 0 },
      { name: "narrow", macs: [], source_ips: ["192.168.50.0/24"], profile: "kids", tags: [], position: 1 },
      { name: "lan-kids", macs: [], source_ips: ["192.168.1.0/24"], profile: "kids", tags: [], position: 2 },
      { name: "named-only", macs: ["3c:22:fb:10:20:30"], source_ips: [], profile: null, tags: [], position: 3 },
      { name: "printers", macs: [], source_ips: ["10.0.20.0/28"], profile: null, tags: [], position: 4 },
    ];
    const request = (method: string, path: string, body?: unknown) => handle(state, method, path, new URLSearchParams(), body);
    const devices = (request("GET", "/devices").body as { items: { key: string; configured: { profile?: string | null; reason: string; client?: string | null } }[] }).items;
    // 192.168.50.23 gets narrow (/24) over earlier broad (/16).
    expect(devices.find((d) => d.key === "192.168.50.23")?.configured).toEqual({ profile: "kids", reason: "client_range", client: "narrow" });
    // emma-tablet (MAC in named-only, IP 192.168.1.140) falls through to more specific lan-kids (/24) over broad (/16).
    expect(devices.find((d) => d.key === "emma-tablet")?.configured).toEqual({ profile: "kids", reason: "client_range", client: "lan-kids" });
    // 192.168.7.12 matches broad (guests), but guests only admits guest-wifi (192.168.50.0/24), so it falls through to default with client: null.
    expect(devices.find((d) => d.key === "192.168.7.12")?.configured).toEqual({ profile: state.defaultProfile, reason: "default", client: null });
    // 10.0.20.5 is named by names-only printers with no broader range -> default with client: null (matching core).
    expect(devices.find((d) => d.key === "10.0.20.5")?.configured).toEqual({ profile: state.defaultProfile, reason: "default", client: null });
    // Device protection endpoint still reports the naming client beside configured.client: null.
    const prot = request("GET", "/devices/10.0.20.5/protection").body as { client: string | null; configured: { profile?: string | null; reason: string; client?: string | null } };
    expect(prot.client).toBe("printers");
    expect(prot.configured).toEqual({ profile: state.defaultProfile, reason: "default", client: null });
  });

  it("renames the seeded trust store with its own certificates", () => {
    const request = demo();
    const store = request("GET", "/trust-stores/home-ca").body as { id: string; pem: string; certificates: unknown[] };
    expect(store.certificates).toHaveLength(2);
    expect(request("PUT", "/trust-stores/home-ca", { id: store.id, name: "Renamed", pem: store.pem }).status).toBe(200);
  });
});
