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
