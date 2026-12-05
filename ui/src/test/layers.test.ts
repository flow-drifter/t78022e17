// The mock cores' layering against core's (`config::layers::resolve`): provenance with
// `inherited_from` and `inherited_path`, and the `dns` module's defaults as core resolves them now.
import { describe, expect, it } from "vitest";
import { resolveIntent } from "./lookup-core";
import { resolveLayers } from "./layers";
import { viewOf } from "./net-model";

describe("the mock cores' layers", () => {
  it("report a dns module default (qtype, rules; no transport, which the group decides) as Default", () => {
    const v = resolveIntent({ module: "dns", preset: null });
    expect(v.provenance["config.qtype"]).toEqual({ source: "default" });
    expect(v.provenance["config.rules"]).toEqual({ source: "default" });
    expect((v.inherited as { config: Record<string, unknown> }).config).toEqual({ qtype: "A", rules: [] });
    expect(v.provenance["config.transport"]).toBeUndefined();
  });

  it("say where an override's inherited value comes from, and where it sits when it replaced another type above it", () => {
    const v = resolveIntent({ module: "dns", preset: { id: "quad9", params: {} }, before_answer_timeout_ms: 90, config: { qtype: "AAAA" } });
    expect(v.provenance.before_answer_timeout_ms).toEqual({ source: "override", inherited: 150, inherited_from: "default" });
    expect(v.provenance["config.qtype"]).toEqual({ source: "override", preset: "quad9", inherited: "A", inherited_from: "preset" });
    const r = resolveLayers({ servers: [{ ip: "1.1.1.1" }] }, null, { servers: { group: "g" } });
    expect(r.provenance["servers.group"]).toEqual({ source: "override", inherited: [{ ip: "1.1.1.1" }], inherited_from: "default", inherited_path: "servers" });
  });

  it("build an upstream group's members from its preset, and an upstream's endpoint with its overrides", () => {
    const g = viewOf("group", { id: "q9", name: "Q9", preset: { id: "quad9", params: { transport: "doh" } }, exclude: ["v6a", "v6b"], upstreams: ["mine"] });
    expect(g.effective.members).toEqual(["q9--v4a", "q9--v4b"]);
    expect(g.effective.upstreams).toEqual(["q9--v4a", "q9--v4b", "mine"]);
    // Every member the preset offers, the ones left out included, each with the upstream it is.
    const offered = g.effective.preset_members as { slot: string; id: string; left_out: boolean; upstream: Record<string, unknown> }[];
    expect(offered.map((m) => [m.slot, m.id, m.left_out])).toEqual([
      ["v4a", "q9--v4a", false],
      ["v4b", "q9--v4b", false],
      ["v6a", "q9--v6a", true],
      ["v6b", "q9--v6b", true],
    ]);
    expect(offered[2]?.upstream).toMatchObject({ id: "q9--v6a", owner: "q9", protocol: "doh", ip: "2620:fe::fe" });
    const u = viewOf("upstream", { id: "x", name: "X", preset: { id: "quad9", params: { address: "v4b" } }, port: 8853 });
    expect(u.effective).toMatchObject({ ip: "149.112.112.112", tls_host: "dns.quad9.net", port: 8853, block_page_ips: [] });
    expect(u.provenance.port).toEqual({ source: "override", preset: "quad9", inherited: 853, inherited_from: "preset" });
    expect(viewOf("upstream", { preset: { id: "nextdns", params: {} } }).preset_problem).toMatch(/profile/);
  });
});
