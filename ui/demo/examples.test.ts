// The demo has something to show on each page: a device's activity, a query's timings and lookups,
// an edge's history, and charts whose lines say what they are.
import { describe, expect, it } from "vitest";
import type { components } from "../src/api/schema";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { TABLET, seed } from "./seed";
import { lookupsOf, traceOf } from "./trace";

type Schemas = components["schemas"];

function demo() {
  const state = seed({ ...wave5, ...core });
  const get = <T,>(path: string) => {
    const [route, query] = path.split("?");
    const answer = handle(state, "GET", route, new URLSearchParams(query), undefined, state.startedAt);
    expect(answer.status, path).toBe(200);
    return answer.body as T;
  };
  return { state, get };
}

describe("the demo's example data", () => {
  it("has queries for every client and device, each with the profile it got or why it got none", () => {
    const { state } = demo();
    for (const { name, edge, mac, ips } of state.unifi.stations) {
      const age = (r: { ts: string }) => state.startedAt - Date.parse(r.ts);
      const lastDay = state.logs.filter((r) => r.device === mac && r.edge === edge && age(r) > 0 && age(r) <= 86_400_000);
      expect(lastDay.some((r) => r.qname), name).toBe(true);
      expect(ips, name).toEqual([expect.any(String)]);
      for (const r of state.logs.filter((r) => r.device === mac)) {
        expect(!!r.selected, name).toBe(r.decision !== "refused");
        expect(!!r.refusal, name).toBe(r.decision === "refused");
      }
    }
    // The family tablet gets the Kids profile from its group.
    const tablet = state.logs.filter((r) => r.device === TABLET);
    expect([...new Set(tablet.map((r) => `${r.profile} by ${r.selected}`))]).toEqual(["kids by group_profile"]);
    const refused = (name: string) => state.logs.find((r) => r.device === state.unifi.stations.find((d) => d.name === name)!.mac)?.refusal;
    expect(["Lab sensor", "Family laptop", "New access point"].map(refused)).toEqual(["network_unassigned", "group_conflict", "pending_adoption"]);
  });

  it("groups traffic alerts by the registrable domain and keeps the name asked for", () => {
    const { state } = demo();
    const traffic = state.alerts.filter((a) => a.kind === "category_blocked" || a.kind === "category_answered");
    expect(traffic.length).toBeGreaterThan(3);
    for (const a of traffic) {
      const { device, domain, name, unrecorded_answers } = a.details as { device?: string; domain: string; name: string; unrecorded_answers?: number };
      expect(domain.split("."), a.title).toHaveLength(2);
      expect(name.endsWith("." + domain), a.title).toBe(true);
      // Core has no device to group unrecorded answers by, and names what was asked for.
      const shown = unrecorded_answers ? name : domain;
      expect(a.dedupe_key.endsWith(unrecorded_answers ? ":unrecorded:" + shown : `:e-home/mac:${device}:${shown}`), a.title).toBe(true);
      expect(a.title).toContain(" " + shown);
    }
  });

  it("says how long each version took to become active, or has been pending", () => {
    const { get } = demo();
    const config = (edge: string) => get<Schemas["EdgeStatusView"]>(`/edges/${edge}/status`).named.find((n) => n.kind === "config");
    expect(config("e-home")).toMatchObject({ state: "active", lag_s: 9, completed_lag_s: 9, pending_age_s: null });
    expect(config("e-cabin")).toMatchObject({ state: "pending", lag_s: 7200, completed_lag_s: null, pending_age_s: 7200 });
  });

  it("gives each record its own id, as Core forms it", () => {
    const { state } = demo();
    for (const r of state.logs) expect(Buffer.from(r.id, "base64url").toString()).toBe([r.ts.slice(0, 13), r.edge, r.boot, r.seq].join("\t"));
    expect(new Set(state.logs.map((r) => r.id)).size).toBe(state.logs.length);
  });

  it("gives a held update's alert the update that the feed's status shows", () => {
    const { state, get } = demo();
    const held = state.alerts.find((a) => a.kind === "feed_held")!;
    expect((held.details as { pending_update: unknown }).pending_update).toEqual(get<Schemas["FeedStatus"]>(`/feeds/${held.feed}/status`).pending_update);
  });

  it("times every query's steps within its own time, the Kids profile's lookups among them", () => {
    const { state } = demo();
    let lookups = 0;
    for (const r of state.logs) {
      const { spans } = traceOf(r);
      const asked = lookupsOf(r).length;
      const total = (r.us as { total: number }).total;
      expect(spans.length, r.id).toBeGreaterThan(1);
      for (const s of spans) expect(s.start_us + s.duration_us, `${r.id} ${s.operation}`).toBeLessThanOrEqual(total);
      expect(spans.filter((s) => s.operation === "provider")).toHaveLength(asked);
      lookups += asked;
    }
    expect(lookups).toBeGreaterThan(0);
  });

  it("says what each edge was asked to do and how its last update went", () => {
    const { get } = demo();
    const status = (edge: string) => get<Schemas["EdgeStatusView"]>(`/edges/${edge}/status`);
    const states = (edge: string) => status(edge).requests.map((r) => r.state);
    expect([states("e-home"), states("e-office"), states("e-cabin")]).toEqual([["applied", "applied"], ["retired"], ["pending"]]);
    expect([status("e-home").update?.version, status("e-office").update?.version]).toEqual(["0.1.0", "0.1.1"]);
  });

  it("labels the lines of charts that are split by a label", () => {
    const { get } = demo();
    const split = { "fw.entries": "set", "fw.max": "set", convergence_lag_s: "kind", activations_failed: "kind", fw_drift: "kind", fw_servfail: "cause", host_swap_used: "backing", host_swap_size: "backing", "disk.ssd_dir.parts": "part" };
    const ofCore = { core_host_swap_used: "backing", core_host_swap_size: "backing", store_bytes: "part", log_dropped: "reason", "logs.dropped": "reason", wire_mismatch: "kind", dnssec_results: "outcome", dnssec_coverage: "class", retro_hits: "feed" };
    for (const [series, scope] of [[split, "&edge=e-home"], [ofCore, ""]] as const)
      for (const [name, label] of Object.entries(series)) {
        const lines = get<{ series: { labels: Record<string, string> }[] }>(`/metrics?series=${name}&window=24h${scope}`).series;
        expect(lines, name).not.toEqual([]);
        for (const l of lines) expect(l.labels, name).toHaveProperty(label);
      }
  });
});
