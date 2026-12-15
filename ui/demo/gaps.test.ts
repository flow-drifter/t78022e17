// What the pages read that the demo works out from its own state: the delivery of a configuration
// save, what needs attention, a write's preview, the diagnostic lines and the SQS queues.
import { describe, expect, it } from "vitest";
import type { components } from "../src/api/schema";
import type { SeenDevice } from "../src/api/types";
import core from "../src/test/fixtures/core.json";
import kinds from "../src/test/fixtures/alert-kinds.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { seed } from "./seed";

type Schemas = components["schemas"];

function demo() {
  const state = seed({ ...wave5, ...core, "/alert-kinds": kinds });
  const request = <T>(method: string, path: string, body?: unknown, after = 0) => {
    const url = new URL(path, "http://demo");
    const a = handle(state, method, url.pathname, url.searchParams, body, state.startedAt + after);
    return { status: a.status, body: a.body as T };
  };
  return { state, request };
}

describe("a configuration save's delivery", () => {
  it("names in its effects the configuration the online edges then report, and leaves the offline edge pending", () => {
    const { state, request } = demo();
    const status = (edge: string, after: number) => request<Schemas["EdgeStatusView"]>("GET", `/edges/${edge}/status`, undefined, after).body;
    const before = status("e-home", 0);
    const saved = request<Schemas["Outcome"]>("PUT", "/clients/emma-tablet", { ...state.clients[0], tags: ["tablet"] });
    const effects = saved.body.effects!;
    expect(effects).toMatchObject({ edges: ["e-home", "e-office", "e-cabin"], blocked: {}, none: false });
    expect(effects.revision).toBeGreaterThan(before.config_revision!);
    for (const edge of ["e-home", "e-office"]) expect(status(edge, 0).rollout.config).toMatchObject({ published: effects.edge_configs[edge], state: "pending" });
    for (const edge of ["e-home", "e-office"]) {
      expect(status(edge, 10_000)).toMatchObject({ config_revision: effects.revision, rollout: { config: { applied: effects.edge_configs[edge], state: "applied" } } });
    }
    expect(status("e-cabin", 60_000).rollout.config).toMatchObject({ published: effects.edge_configs["e-cabin"], state: "pending", reason: "offline" });
  });

  it("gives a listener, profile, order and default profile save effects, and says when a save changes no edge", () => {
    const { state, request } = demo();
    const listener = request<{ items: object[] }>("GET", "/listeners").body.items[0];
    const writes: [string, unknown][] = [
      ["/listeners/lan-dns", listener],
      ["/profiles/kids", { ...state.profiles[1], query_log: "none" }],
      ["/clients/order", { names: state.clients.map((c) => c.name).reverse() }],
      ["/settings", { default_profile: "kids" }],
    ];
    for (const [path, body] of writes) {
      const { status, body: answer } = request<{ effects?: Schemas["Effects"] }>("PUT", path, body);
      expect(status, path).toBe(200);
      expect(answer.effects, path).toMatchObject({ none: false, revision: state.configSeq });
    }
    const store = request<object>("GET", "/trust-stores/home-ca").body;
    expect(request<Schemas["Outcome"]>("PUT", "/trust-stores/home-ca", store).body.effects).toMatchObject({ none: true, edges: [] });
  });
});

describe("what needs attention", () => {
  it("counts the open alerts the Alerts page lists, and what waits on the other pages", () => {
    const { request } = demo();
    const open = () => request<{ items: Schemas["Alert"][] }>("GET", "/alerts?state=open&limit=500").body.items;
    const read = () => request<Schemas["Attention"]>("GET", "/attention").body;
    const first = read();
    expect(first.counts.total).toBe(open().length);
    expect(Object.values(first.counts.by_area).reduce((a, b) => a + b)).toBe(open().length);
    expect(first.alerts.find((g) => g.key === "feed_added:provider:hagezi")).toMatchObject({ severity: "warning", count: 4 });
    expect(first.waiting).toMatchObject({ edges_pending: 1, secrets_empty: 1, config_errors: 0 });
    request("POST", `/alerts/${open()[0].id}/resolve`);
    expect(read().counts.total).toBe(first.counts.total - 1);
  });

  it("watches an approved edge that has not connected until its alert is due", () => {
    const { request } = demo();
    const pending = request<{ items: { key_path: string }[] }>("GET", "/edges/pending").body.items[0];
    const { id } = request<{ id: string }>("POST", `/edges/pending/${pending.key_path}/approve`, { name: "Garage", platform: "unifi" }).body;
    const watched = (after: number) => request<Schemas["Attention"]>("GET", "/attention", undefined, after).body.watched;
    expect(watched(60_000)).toMatchObject([{ alert_kind: "edge_offline", edge: id, alert_after_s: 300 }]);
    expect(watched(301_000)).toEqual([]);
  });
});

describe("a write's preview", () => {
  it("names the devices a save then moves, changes nothing, and gives the save's refusal", () => {
    const { state, request } = demo();
    const configured = () => Object.fromEntries(request<{ items: SeenDevice[] }>("GET", "/devices").body.items.map((d) => [d.key, d.configured]));
    const preview = (body: Schemas["ImpactBody"]) => request<Schemas["Impact"]>("POST", "/config/impact", body).body;
    const before = configured();
    const printers = { ...state.clients[2], profile: "kids" };
    const items = preview({ kind: "client", op: "put", id: "office-printers", body: printers }).affected.devices_changed!.items;
    expect(items.map((d) => d.key)).toEqual(["10.0.20.5"]);
    expect(configured()).toEqual(before);
    request("PUT", "/clients/office-printers", printers);
    expect(configured()["10.0.20.5"]).toEqual(items[0].after);

    const moved = preview({ kind: "settings", op: "put", body: { default_profile: "guests" } }).affected;
    expect(moved.profiles).toEqual(["default", "guests"]);
    expect(moved.devices_changed!.items.map((d) => d.key)).toEqual(["10.0.10.31"]);
    expect(preview({ kind: "client", op: "create", body: { name: "emma-tablet" } })).toMatchObject({ accepted: false, refusal: { status: 409, code: "conflict" } });
    // A rename can't take another entry's name either, and the refused save changes neither.
    const clients = structuredClone(state.clients);
    expect(request("PUT", "/clients/guest-wifi", { ...clients[3], name: "emma-tablet" }).status).toBe(409);
    expect(state.clients).toEqual(clients);
  });
});

describe("the diagnostic lines", () => {
  const lines = (items: { at: string }[]) => items.map((l) => l.at);

  it("come from core and each connected edge, newest first, by page and filter", () => {
    const { request } = demo();
    const sources = request<Schemas["DiagSource"][]>("GET", "/diagnostics/sources").body;
    expect(sources.map((x) => [x.id, x.available])).toEqual([["core", true], ["e-home", true], ["e-office", true], ["e-cabin", false]]);
    const first = request<Schemas["DiagPage"]>("GET", "/diagnostics/core?limit=50").body;
    expect(lines(first.items)).toEqual(lines(first.items).sort().reverse());
    const second = request<Schemas["DiagPage"]>("GET", `/diagnostics/core?limit=50&cursor=${encodeURIComponent(first.next_cursor!)}`).body;
    expect(second.items[0].at <= first.items[49].at).toBe(true);
    expect(second.items.some((l) => first.items.some((f) => f.id === l.id))).toBe(false);
    const worse = request<Schemas["DiagPage"]>("GET", "/diagnostics/core?severity=warn&q=HAGEZI").body.items;
    expect(worse.length).toBeGreaterThan(0);
    expect(worse.every((l) => ["warn", "error"].includes(l.severity) && l.text.includes("hagezi"))).toBe(true);
    for (const process of ["edge", "helper", "updater"]) expect(request<Schemas["EdgeDiagPage"]>("GET", `/diagnostics/edges/e-home?process=${process}`).body.items.length).toBeGreaterThan(0);
  });

  it("can't be read from an offline edge", () => {
    expect(demo().request("GET", "/diagnostics/edges/e-cabin")).toMatchObject({ status: 503, body: { error: { code: "offline" } } });
  });
});

describe("the SQS queues", () => {
  it("are read while a provider that is on subscribes, and hold their secrets in use", () => {
    const { request } = demo();
    const status = (id: string, after = 0) => request<Schemas["QueueStatus"]>("GET", `/sqs-queues/${id}/status`, undefined, after).body;
    expect(status("lists")).toMatchObject({ subscribers: ["partner-threats"], polled: true });
    expect(status("staging")).toMatchObject({ subscribers: [], polled: false, received: 0 });
    const provider = request<object>("GET", "/feed-providers/partner-threats").body;
    expect(request("PUT", "/feed-providers/partner-threats", { ...provider, enabled: false }).status).toBe(200);
    expect(status("lists")).toMatchObject({ subscribers: ["partner-threats"], polled: false, received: 214 });
    expect(status("lists", 3_600_000).last_receive_at).toBe(status("lists").last_receive_at);
    expect(request("DELETE", "/secrets/sqs_lists_secret_key").status).toBe(409);
  });
});

describe("a feed's updates", () => {
  it("are held in the list of feeds as on the feed's page", () => {
    const { request } = demo();
    const held = request<{ items: Schemas["FeedStatus"][] }>("GET", "/feed-status").body.items.filter((f) => f.pending_update);
    expect(held.map((f) => f.feed)).toEqual(["hagezi-pro"]);
    expect(request<Schemas["FeedStatus"]>("GET", "/feeds/hagezi-pro/status").body.pending_update).toEqual(held[0].pending_update);
  });

  it("come from the checks its provider made, with as many failures", () => {
    const { state, request } = demo();
    for (const f of state.feeds.filter((x) => x.provider)) {
      const results = (path: string) => request<{ items: { id: number; ok: boolean; t: string }[] }>("GET", `${path}/checks?limit=500`).body.items;
      const own = results(`/feeds/${f.id}`);
      expect(own.map((c) => [c.id, c.ok]), f.id).toEqual(results(`/feed-providers/${f.provider}`).map((c) => [c.id, c.ok]));
      const failed = own.filter((c) => !c.ok && Date.parse(c.t) >= state.startedAt - 86_400_000).length;
      expect(request("GET", `/feeds/${f.id}/status`), f.id).toMatchObject({ body: { failures_24h: failed } });
    }
  });

  it("open for every feed that lists them", () => {
    const { state, request } = demo();
    for (const f of state.feeds) {
      const runs = request<{ items: { id: number }[] }>("GET", `/feeds/${f.id}/runs`).body.items;
      expect(runs.length, f.id).toBeGreaterThan(0);
      for (const run of runs) expect(request("GET", `/feeds/${f.id}/runs/${run.id}`), f.id).toMatchObject({ status: 200, body: { run: { id: run.id } } });
    }
  });
});
