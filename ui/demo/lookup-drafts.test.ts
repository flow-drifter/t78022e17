// A draft's view applies what the draft sets, as core does, for a `dns` lookup provider; what the
// demo cannot build it refuses.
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
});
