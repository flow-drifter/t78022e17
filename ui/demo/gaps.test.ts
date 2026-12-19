// What the pages read that the demo works out from its own state: the delivery of a configuration
// save, what needs attention, the diagnostic lines and the SQS queues.
import { describe, expect, it } from "vitest";
import type { components } from "../src/api/schema";
import core from "../src/test/fixtures/core.json";
import kinds from "../src/test/fixtures/alert-kinds.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle, uiEvents } from "./api";
import { BUILD_MS, PUBLISH_MS, recordProviderImport, seed, startBuild } from "./seed";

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
    const saved = request<Schemas["Outcome"]>("PUT", "/profiles/kids", { ...state.profiles[1], query_log: "none" });
    const effects = saved.body.effects!;
    expect(effects).toMatchObject({ edges: ["e-home", "e-office", "e-cabin"], blocked: {}, none: false });
    expect(effects.revision).toBeGreaterThan(before.config_revision!);
    for (const edge of ["e-home", "e-office"]) expect(status(edge, 0).rollout.config).toMatchObject({ published: effects.edge_configs[edge], state: "pending" });
    for (const edge of ["e-home", "e-office"]) {
      expect(status(edge, 10_000)).toMatchObject({ config_revision: effects.revision, rollout: { config: { applied: effects.edge_configs[edge], state: "applied" } } });
    }
    expect(status("e-cabin", 60_000).rollout.config).toMatchObject({ published: effects.edge_configs["e-cabin"], state: "pending", reason: "offline" });
  });

  it("gives a profile save effects, and says when a save changes no edge", () => {
    const { state, request } = demo();
    const writes: [string, unknown][] = [
      ["/profiles/kids", { ...state.profiles[1], query_log: "none" }],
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
  it("reopens an alert resolved by hand, and resolves a held update's alert with the decision", () => {
    const { request } = demo();
    const held = () => request<{ items: Schemas["Alert"][] }>("GET", "/alerts?limit=500").body.items.find((a) => a.kind === "feed_held")!;
    const id = held().id;
    expect(request<Schemas["Alert"]>("POST", `/alerts/${id}/resolve`).body).toMatchObject({ state: "resolved", resolved_by_hand: true });
    expect(request<Schemas["Alert"]>("POST", `/alerts/${id}/reopen`).body).toMatchObject({ state: "open", resolved_by_hand: false });
    expect(request("POST", "/feeds/hagezi-pro/runs/12/accept").status).toBe(200);
    expect(held()).toMatchObject({ state: "resolved", resolved_by_hand: false });
    expect(request("POST", `/alerts/${id}/reopen`).status).toBe(409);
  });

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
    const { id } = request<{ id: string }>("POST", `/edges/pending/${pending.key_path}/approve`, { name: "Garage" }).body;
    const watched = (after: number) => request<Schemas["Attention"]>("GET", "/attention", undefined, after).body.watched;
    expect(watched(60_000)).toMatchObject([{ alert_kind: "edge_offline", edge: id, alert_after_s: 300 }]);
    expect(watched(301_000)).toEqual([]);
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

  it("builds the kids’ bundles from the initial manual runs shown by Explain", () => {
    const { request } = demo();
    for (const [id, feeds] of [
      ["block-kids", ["kids-video", "kids-social"]],
      ["block-social-trial", ["kids-social"]],
    ] as const) {
      const built = request<Schemas["BundleDetail"]>("GET", `/bundles/${id}/status`).body.feed_runs;
      expect(built).toEqual(Object.fromEntries(feeds.map((feed) => [feed, 1])));
      expect(request("GET", `/bundles/${id}/explain?name=chat.example.social`).body).toMatchObject({ feed_runs: built });
      for (const feed of feeds) expect(request("GET", `/feeds/${feed}/runs/1`).status).toBe(200);
    }
  });

  it("keeps each manual feed's latest edit consistent across status, runs, Explain and the next build", () => {
    const { request } = demo();
    const status = (id: string) => request<Schemas["FeedStatus"]>("GET", `/feeds/${id}/status`).body;
    const canaries = status("canaries");
    expect(canaries.latest_run).toMatchObject({ feed_id: "canaries", id: 1 });
    const before = status("manual-block");
    const append = () => request("POST", "/feeds/manual-block/file/lines", { lines: ["||new.example^"] }, 1000);
    expect(append().body).toMatchObject({ changed: true });
    expect(append().body).toMatchObject({ changed: false });
    const updated = status("manual-block");
    const run = updated.latest_run;
    expect(run).toMatchObject({ id: 8, feed_id: "manual-block", added: { dns: 1 }, total: { dns: 3 } });
    expect(updated.last_change).not.toEqual(before.last_change);
    expect(updated.last_change).toEqual(run?.confirmed_at);
    const statuses = request<Schemas["FeedStatusPage"]>("GET", "/feed-status").body.items;
    expect(statuses.find((f) => f.feed === "manual-block")).toEqual(updated);
    expect(request("GET", "/feeds/manual-block/runs/8").body).toMatchObject({ run });
    expect(request<{ items: Schemas["RunRow"][] }>("GET", "/feeds/manual-block/runs").body.items.map((r) => r.id)).toEqual([8, 7, 2]);
    expect(request("GET", "/bundles/block-common/explain?name=new.example").body).toMatchObject({ feed_runs: { "manual-block": 8 } });
    expect(request("GET", "/bundles/block-common/status", undefined, 4000).body).toMatchObject({ feed_runs: { "manual-block": 8 } });
    expect(status("canaries")).toEqual(canaries);
    expect(request("GET", "/feeds/canaries/runs/7").status).toBe(404);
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

/** Deleting a feed removes it from its bundle on the next build. */
const deletes: [string, (request: ReturnType<typeof demo>["request"]) => { status: number; body: Schemas["Outcome"] }][] = [
  ["the feed", (request) => request("DELETE", "/feeds/hagezi-tif")],
];

describe("a bundle's figures", () => {
  const read = (request: ReturnType<typeof demo>["request"], after: number) => {
    const status = request<Schemas["BundleDetail"]>("GET", "/bundles/block-common/status", undefined, after).body;
    return { keys: status.shards.reduce((n, x) => n + x.keys, 0), feeds: Object.keys(status.feed_runs).sort(), building: status.building };
  };

  it("take in an accepted update once the bundle is built again, as the feed's own count does at once", () => {
    const { request } = demo();
    const total = (after: number) => request<Schemas["FeedStatus"]>("GET", "/feeds/hagezi-pro/status", undefined, after).body.totals!.dns;
    const chart = (after: number) => {
      const { series } = request<{ series: { labels: Record<string, string>; points: [number, number][] }[] }>("GET", "/metrics?series=feed_records&window=1h", undefined, after).body;
      return series.find((x) => x.labels.feed === "hagezi-pro")!.points.map((p) => p[1]);
    };
    const before = read(request, 0);
    expect([total(0), chart(0).at(-1)]).toEqual([184_000, 184_000]);
    request("POST", "/feeds/hagezi-pro/runs/12/accept", undefined, 1_000);
    expect([total(1_000), chart(1_000).at(-1), chart(1_000)[0]]).toEqual([73_990, 73_990, 184_000]);
    const runs = request<{ items: Schemas["RunRow"][] }>("GET", "/feeds/hagezi-pro/runs", undefined, 1_000).body.items;
    expect(runs.map((r) => [r.id, r.total!.dns])).toEqual([[13, 73_990], [12, 73_990], [11, 184_000]]);
    expect(read(request, 1_000)).toEqual({ ...before, building: true });
    expect(read(request, 60_000)).toEqual({ ...before, keys: before.keys - 184_000 + 73_990 });
  });

  it("lose a deleted feed's entries only once the bundle is built again, whichever page deletes it", () => {
    for (const [by, remove] of deletes) {
      const { state, request } = demo();
      const before = read(request, 0);
      expect(remove(request).status, by).toBe(200);
      expect(read(request, 0), by).toEqual({ ...before, building: true });
      expect(state.bundles.filter((b) => b.next).map((b) => b.def.id), by).toEqual(["block-common"]);
      expect(read(request, 60_000), by).toEqual({ keys: before.keys - 184_000, feeds: before.feeds.filter((f) => f !== "hagezi-tif"), building: false });
    }
  });

  it("stay those of the last finished build while a later change starts another", () => {
    const { request } = demo();
    const status = (after: number) => request<Schemas["BundleDetail"]>("GET", "/bundles/block-common/status", undefined, after).body;
    const before = read(request, 0).keys;
    const run = status(0).feed_runs["manual-block"];
    const append = (name: string, after: number) => request("POST", "/feeds/manual-block/file/lines", { lines: [`||${name}^`] }, after);
    // The append's build is replaced by the accept's at 2 s, which ends at 5 s.
    append("one.example", 0);
    request("POST", "/feeds/hagezi-pro/runs/12/accept", undefined, 2_000);
    expect(status(3_100).feed_runs["manual-block"]).toBe(run);
    // That build ended before this append, though nothing read it: its figures are kept.
    append("two.example", 6_000);
    expect(read(request, 6_100)).toMatchObject({ keys: before + 1 - 184_000 + 73_990, building: true });
    expect(status(6_100).feed_runs["manual-block"]).toBe(run + 1);
    expect(status(9_000).feed_runs["manual-block"]).toBe(run + 2);
  });

  it("keeps provider import counts, accepted revisions and bundle builds aligned across repeated builds", () => {
    const { state, request } = demo();
    const before = read(request, 0);
    const common = state.bundles.find((b) => b.def.id === "block-common")!;
    recordProviderImport(state, "hagezi-light", state.startedAt + 1_000, { dns: 1, ip: 0, browser: 0 });
    startBuild(state, common, state.startedAt + 1_000);

    const status = request<Schemas["FeedStatus"]>("GET", "/feeds/hagezi-light/status", undefined, 1_000).body;
    expect(status.totals).toEqual({ dns: 184_001, ip: 0, browser: 0 });
    expect(status.latest_run?.id).toBe(12);
    expect(request("GET", "/feeds/hagezi-light/runs/12", undefined, 1_000)).toMatchObject({
      status: 200,
      body: { run: { id: 12, kind: "import", status: "accepted", total: { dns: 184_001, ip: 0, browser: 0 } } },
    });
    expect(read(request, 1_000)).toEqual({ ...before, building: true });
    expect(read(request, 1_000 + BUILD_MS)).toEqual({ ...before, keys: before.keys + 1 });
    expect(request<Schemas["BundleDetail"]>("GET", "/bundles/block-common/status", undefined, 1_000 + BUILD_MS).body.feed_runs["hagezi-light"]).toBe(12);

    // Rebuilding the bundle again keeps the updated provider count and revision instead of reverting to SEEDED_ENTRIES.
    startBuild(state, common, state.startedAt + 10_000);
    expect(read(request, 10_000 + BUILD_MS)).toEqual({ ...before, keys: before.keys + 1 });
    expect(request<Schemas["BundleDetail"]>("GET", "/bundles/block-common/status", undefined, 10_000 + BUILD_MS).body.feed_runs["hagezi-light"]).toBe(12);
  });

  it("don't count an accepted update for a feed created again with a deleted one's id", () => {
    const { request } = demo();
    request("POST", "/feeds/hagezi-pro/runs/12/accept");
    request("DELETE", "/feeds/hagezi-pro");
    expect(request("POST", "/feed-providers/hagezi/files", { file: "adblock/pro.txt", feed: {} }).body).toMatchObject({ feeds_added: ["hagezi-pro"] });
    expect(request("GET", "/feeds/hagezi-pro/status").body).toMatchObject({ totals: { dns: 184_000 } });
  });
});

describe("the demo's builds", () => {
  it("each send core's bundle_version event once they end, whichever change starts them", () => {
    const changes: [string, (d: ReturnType<typeof demo>) => unknown][] = [
      ["a bundle save", ({ state, request }) => request("PUT", "/bundles/block-kids", state.bundles.find((b) => b.def.id === "block-kids")!.def)],
      ["a rule added to a list", ({ request }) => request("POST", "/feeds/manual-block/file/lines", { lines: ["||added.example^"] })],
      ["a deleted feed", ({ request }) => request("DELETE", "/feeds/hagezi-tif")],
      ["an accepted update", ({ request }) => request("POST", "/feeds/hagezi-pro/runs/12/accept")],
    ];
    for (const [by, change] of changes) {
      const d = demo();
      const events = (after: number) => uiEvents(d.state, d.state.startedAt + after);
      expect(events(0), by).toEqual([]);
      change(d);
      const building = d.state.bundles.filter((b) => b.next).map((b) => b.def.id ?? "");
      expect(building.length, by).toBeGreaterThan(0);
      expect(events(2_900), by).toEqual([]);
      // A read in between moves the build on; the event still comes, once.
      const heads = building.map((id) => d.request<Schemas["BundleDetail"]>("GET", `/bundles/${id}/status`, undefined, 3_000).body.head);
      expect(events(3_000), by).toEqual(building.map((bundle, i) => ({ type: "bundle_version", data: { bundle, head: heads[i], published: true, stats: expect.objectContaining({ shards: expect.any(Number) }) } })));
      expect(events(60_000), by).toEqual([]);
    }
  });

  it("send no event for a build a later change replaces before it ends", () => {
    const { state, request } = demo();
    request("POST", "/feeds/manual-block/file/lines", { lines: ["||one.example^"] });
    request("POST", "/feeds/hagezi-pro/runs/12/accept", undefined, 2_000);
    const head = request<Schemas["BundleDetail"]>("GET", "/bundles/block-common/status", undefined, 60_000).body.head;
    expect(uiEvents(state, state.startedAt + 60_000)).toEqual([{ type: "bundle_version", data: expect.objectContaining({ bundle: "block-common", head }) }]);
  });

  it("read each feed's latest accepted run, so Explain names a newer one until the bundle is built again", () => {
    const { request } = demo();
    const inUse = (after: number) => new Map(request<{ items: Schemas["FeedStatus"][] }>("GET", "/feed-status", undefined, after).body.items.map((f) => [f.feed, f.pending_update?.in_use?.run ?? f.latest_run?.id]));
    const runs = inUse(0);
    const read = request<Schemas["BundleStatus"][]>("GET", "/bundle-status").body.flatMap((st) => Object.entries(st.feed_runs).map(([feed, run]) => [`${st.bundle}: ${feed}`, run, runs.get(feed)]));
    expect(read.length).toBeGreaterThan(10);
    for (const [what, run, latest] of read) expect(run, String(what)).toBe(latest);
    const built = (after: number) => request<Schemas["BundleDetail"]>("GET", "/bundles/block-common/status", undefined, after).body.feed_runs;
    const explained = (after: number) => request<Schemas["Explanation"]>("GET", "/bundles/block-common/explain?name=example.com", undefined, after).body.feed_runs;
    expect(built(0)).toEqual({ "manual-block": 7, canaries: 1, "hagezi-light": 11, "hagezi-tif": 11, "hagezi-pro": 11, "partner-threats": 11 });
    expect(explained(0)).toEqual(built(0));
    request("POST", "/feeds/hagezi-pro/runs/12/accept", undefined, 1_000);
    expect(inUse(1_000).get("hagezi-pro")).toBe(13);
    expect(explained(1_000)).toEqual({ ...built(0), "hagezi-pro": 13 });
    expect(built(1_000)).toEqual(built(0));
    expect(built(4_000)).toEqual(explained(1_000));
  });

  it("are named in a deletion's effects, and its edges get the new configuration only once those builds are published", () => {
    for (const [by, remove] of deletes) {
      const { request } = demo();
      const status = (after: number) => request<Schemas["EdgeStatusView"]>("GET", "/edges/e-home/status", undefined, after).body;
      const before = status(0);
      const saved = remove(request);
      expect(saved.status, by).toBe(200);
      expect(saved.body.effects, by).toEqual({ builds: ["block-common"], edges: ["e-home", "e-office", "e-cabin"], edge_configs: {}, blocked: {}, none: false, revision: before.config_revision! + 1 });
      expect(status(PUBLISH_MS - 1), by).toMatchObject({ config: before.config, config_revision: before.config_revision });
      const published = status(PUBLISH_MS);
      expect(published.config, by).not.toBe(before.config);
      expect(published.config_revision, by).toBe(saved.body.effects!.revision);
      expect(status(60_000).rollout.config, by).toMatchObject({ published: published.config, applied: published.config, state: "applied" });
    }
  });
});
