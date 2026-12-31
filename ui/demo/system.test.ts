import { EDGE_CABIN } from "./ids";
import { describe, expect, it } from "vitest";
import type { StatusView } from "../src/api/schema";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import alertKinds from "../src/test/fixtures/alert-kinds.json";
import { handle } from "./api";
import { seed } from "./seed";

function demo() {
  const state = seed({ ...wave5, ...core });
  return (method: string, path: string, body?: unknown) => handle(state, method, path, new URLSearchParams(), body);
}

describe("the demo Secrets endpoint", () => {
  it("refuses a bad name or value, and starts the controller that uses a stored secret over", () => {
    const request = demo();
    const generations = () => (request("GET", "/unifi/status").body as StatusView).edges.map((e) => e.controller.generation);
    const before = generations();
    expect(request("PUT", "/secrets/Bad.Name", { value: "x" }).status).toBe(422);
    expect(request("PUT", "/secrets/home-gateway-unifi-api-key", { value: "" }).status).toBe(422);
    expect(request("PUT", "/secrets/example_key", { value: "first" }).status).toBe(204);
    expect(generations()).toEqual(before);
    expect(request("PUT", "/secrets/home-gateway-unifi-api-key", { value: "replacement" }).status).toBe(204);
    const [home, cabin] = generations();
    expect(home).not.toBe(before[0]);
    expect(cabin).toBe(before[1]);
  });
});

describe("the demo Queues endpoints", () => {
  it("lists queues for a window or a historical range", () => {
    const state = seed({ ...wave5, ...core });
    const get = (path: string, window?: string) => handle(state, "GET", path, new URLSearchParams(window ? { window } : {}), undefined, state.startedAt);
    for (const [window, seconds] of [["1h", 3600], ["6h", 21600], ["24h", 86400], ["72h", 259200]] as const) {
      const list = get("/queues", window);
      expect(list.status).toBe(200);
      expect(list.body).toEqual(expect.arrayContaining([expect.objectContaining({ id: "lookup" }), expect.objectContaining({ id: "heavy" })]));
      for (const row of list.body as { dropped: { window_s: number } }[]) expect(row.dropped.window_s).toBe(seconds);
    }
    expect(get("/queues").body).toEqual(get("/queues", "24h").body);
    expect(get("/queues", "2h").status).toBe(400);

    // Explicit historical [from, to) ranges work on queues and metrics, and reject conflicting params.
    const to = new Date(state.startedAt - 3600_000).toISOString();
    const from = new Date(state.startedAt - 3 * 3600_000).toISOString();
    const ranged = handle(state, "GET", "/queues", new URLSearchParams({ from, to }), undefined, state.startedAt);
    expect(ranged.status).toBe(200);
    expect((ranged.body as { dropped: { window_s: number } }[])[0]?.dropped.window_s).toBe(7200);
    expect(handle(state, "GET", "/queues", new URLSearchParams({ window: "1h", from, to }), undefined, state.startedAt).status).toBe(400);
  });

  it("reflects alerts.delays overrides in GET /alert-kinds and emits boundaries on GET /metrics", () => {
    const state = seed({ ...wave5, ...core, "/alert-kinds": alertKinds });
    const now = state.startedAt;
    const before = handle(state, "GET", "/alert-kinds", new URLSearchParams(), undefined, now);
    expect(before.status).toBe(200);
    const diskBefore = (before.body as { kind: string; delay: { default_s: number; effective_s: number; overridden: boolean }; boundary: { value: number } | null }[])
      .find((k) => k.kind === "core_disk_low");
    expect(diskBefore?.delay).toMatchObject({ default_s: 0, effective_s: 0, overridden: false });
    expect(diskBefore?.boundary?.value).toBeGreaterThan(0);

    const save = handle(state, "PUT", "/settings", new URLSearchParams(), { alerts: { delays: { core_disk_low: "5m" } } }, now);
    expect(save.status).toBe(200);
    const after = handle(state, "GET", "/alert-kinds", new URLSearchParams(), undefined, now);
    const diskAfter = (after.body as { kind: string; delay: { default_s: number; effective_s: number; overridden: boolean } }[])
      .find((k) => k.kind === "core_disk_low");
    expect(diskAfter?.delay).toMatchObject({ default_s: 0, effective_s: 300, overridden: true });

    const chart = handle(
      state,
      "GET",
      "/metrics",
      new URLSearchParams({
        window: "24h",
        series: "core_disk_free,core_disk_used,core_rss,core_host_mem_available",
      }),
      undefined,
      now,
    );
    expect(chart.status).toBe(200);
    const boundaries = (chart.body as { boundaries: { alert_kind: string | null; kind: string; series: string; delay_s: number | null }[] }).boundaries;
    expect(boundaries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ series: "core_disk_free", alert_kind: "core_disk_low", delay_s: 300 }),
        expect.objectContaining({ series: "core_disk_used", kind: "limit" }),
        expect.objectContaining({ series: "core_rss", kind: "limit" }),
      ]),
    );
  });

  it("emits null for incomplete trailing offline edge buckets and admits exact end boundaries across cache, latency and resource metrics", () => {
    const now = Date.parse("2026-12-19T10:00:00Z");
    const state = seed({ ...wave5, ...core }, now);
    const cabin = state.edges.find((e) => e.def.id === EDGE_CABIN)!;
    const from = "2026-12-18T10:00:00.000Z";
    const to = "2026-12-19T10:00:00.000Z";
    const bucket0830 = Date.parse("2026-12-19T08:30:00Z") / 1000;
    const bucket0845 = Date.parse("2026-12-19T08:45:00Z") / 1000;
    const bucket0900 = Date.parse("2026-12-19T09:00:00Z") / 1000;
    const seriesNames = "cache_hits,cache_misses,latency_us.p50,host_cpu_busy_ratio,rss";

    const readAt = (lastSeenIso: string) => {
      cabin.lastSeen = Date.parse(lastSeenIso);
      const res = handle(
        state,
        "GET",
        "/metrics",
        new URLSearchParams({ edge: EDGE_CABIN, from, to, series: seriesNames }),
        undefined,
        now,
      );
      expect(res.status).toBe(200);
      return (res.body as { series: { name: string; points: [number, number | null][] }[] }).series;
    };

    // Last seen at 08:48: 08:30-08:45 is complete, 08:45-09:00 is partial (null).
    for (const line of readAt("2026-12-19T08:48:00Z")) {
      const byTs = new Map(line.points);
      expect(byTs.get(bucket0830), `${line.name} 08:30`).not.toBeNull();
      expect(byTs.get(bucket0845), `${line.name} 08:45`).toBeNull();
      expect(byTs.get(bucket0900), `${line.name} 09:00`).toBeNull();
    }

    // Last seen at exact end boundary 09:00: 08:45-09:00 is complete, 09:00-09:15 is null.
    for (const line of readAt("2026-12-19T09:00:00Z")) {
      const byTs = new Map(line.points);
      expect(byTs.get(bucket0845), `${line.name} 08:45 exact`).not.toBeNull();
      expect(byTs.get(bucket0900), `${line.name} 09:00 exact`).toBeNull();
    }
  });

  it("preserves disabled metrics.port 0 in PUT /settings and rejects 0 when metrics are enabled", () => {
    const request = demo();
    expect(request("PUT", "/settings", { metrics: { enabled: false, port: 0 } }).status).toBe(200);
    const saved = request("GET", "/settings").body as { settings: { metrics: { enabled: boolean; port: number }; retention: { short_term: string } } };
    expect(saved.settings.metrics).toMatchObject({ enabled: false, port: 0 });

    // Unrelated setting save succeeds and preserves disabled metrics.port = 0.
    expect(request("PUT", "/settings", { retention: { short_term: "5d" } }).status).toBe(200);
    const afterUnrelated = request("GET", "/settings").body as { settings: { metrics: { enabled: boolean; port: number }; retention: { short_term: string } } };
    expect(afterUnrelated.settings.metrics).toMatchObject({ enabled: false, port: 0 });
    expect(afterUnrelated.settings.retention.short_term).toBe("5d");

    // Enabling metrics while stored port is 0 is rejected, as is patching enabled+port 0 together.
    expect(request("PUT", "/settings", { metrics: { enabled: true } }).status).toBe(422);
    expect(request("PUT", "/settings", { metrics: { enabled: true, port: 0 } }).status).toBe(422);

    // Providing a valid port allows enabling metrics.
    expect(request("PUT", "/settings", { metrics: { enabled: true, port: 9464 } }).status).toBe(200);
  });
});
