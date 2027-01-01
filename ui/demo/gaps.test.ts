import { FILE_DOWN } from "./lists";
import { EXAMPLE } from "./plugin-ids";
import { EDGE_CABIN, EDGE_HOME, EDGE_OFFICE, KIDS_BUNDLE, KIDS_SOCIAL, KIDS_VIDEO, PARTNER_THREATS, SOCIAL_TRIAL } from "./ids";
// What the pages read that the demo works out from its own state: the delivery of a configuration
// save, alerts, the diagnostic lines, SQS queues, feed updates and bundle builds.
import { describe, expect, it } from "vitest";
import type { components } from "../src/api/schema";
import type { FeedProviderDef } from "../src/api/types";
import core from "../src/test/fixtures/core.json";
import kinds from "../src/test/fixtures/alert-kinds.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { queueStatus } from "./connections";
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

type Request = ReturnType<typeof demo>["request"];
const bundleStatus = (request: Request, id: string, after = 0) => request<Schemas["BundleStatus"][]>("GET", "/bundle-status", undefined, after).body.find((b) => b.bundle === id)!;
const runIds = (request: Request, feed: string) => request<{ items: Schemas["RunRow"][] }>("GET", `/feeds/${feed}/runs`).body.items.map((r) => r.id);

describe("a configuration save's delivery", () => {
  it("names in its effects the configuration of every edge", () => {
    const { state, request } = demo();
    const before = state.configSeq;
    const { status, body } = request<Schemas["Outcome"]>("PUT", "/profiles/kids", { ...state.profiles[1], query_log: "blocked_and_problems" });
    expect(status).toBe(200);
    expect(state.configSeq).toBeGreaterThan(before);
    expect(body.effects).toEqual({ builds: [], edges: [EDGE_HOME, EDGE_OFFICE, EDGE_CABIN], edge_configs: state.config, blocked: {}, none: false, revision: state.configSeq });
  });
});

describe("an alert", () => {
  it("reopens an alert resolved by hand, and resolves a held update's alert with the decision", () => {
    const { state, request } = demo();
    const { id } = state.alerts.find((a) => a.kind === "feed_held")!;
    const held = () => request<Schemas["AlertDetail"]>("GET", `/alerts/${id}`).body.alert;
    expect(request<Schemas["Alert"]>("POST", `/alerts/${id}/resolve`).body).toMatchObject({ state: "resolved", resolved_by_hand: true });
    expect(request<Schemas["Alert"]>("POST", `/alerts/${id}/reopen`).body).toMatchObject({ state: "open", resolved_by_hand: false });
    expect(request("POST", "/feeds/hagezi-adblock-pro/runs/12/accept").status).toBe(200);
    expect(held()).toMatchObject({ state: "resolved", resolved_by_hand: false });
    expect(request("POST", `/alerts/${id}/reopen`).status).toBe(409);
  });
});

describe("a feed's runs", () => {
  it("hold at least one for every feed", () => {
    const { state, request } = demo();
    expect(state.feeds.filter((f) => !runIds(request, f.id ?? "").length).map((f) => f.id)).toEqual([]);
  });
});

describe("what a bundle answers for a name", () => {
  const outcome = (bundle: string, name: string) => demo().request<{ outcome: unknown }>("GET", `/bundles/${bundle}/explain?name=${name}`).body.outcome;

  it("follows the rules that Core puts into its own feeds", () => {
    expect(outcome("block-common", "use-application-dns.net")).toEqual({ rewrite: { rcode: 3 } });
    expect(outcome("allow-common", "ipv4only.arpa")).not.toBe("none");
    expect(outcome("allow-common", "x.ipv4only.arpa")).toBe("none");
  });
});

describe("the diagnostic lines", () => {
  const lines = (items: { at: string }[]) => items.map((l) => l.at);

  it("come from core and each connected edge, newest first, by page and filter", () => {
    const { request } = demo();
    const first = request<Schemas["DiagPage"]>("GET", "/diagnostics/core?limit=50").body;
    expect(lines(first.items)).toEqual(lines(first.items).sort().reverse());
    const second = request<Schemas["DiagPage"]>("GET", `/diagnostics/core?limit=50&cursor=${encodeURIComponent(first.next_cursor!)}`).body;
    expect(second.items[0].at <= first.items[49].at).toBe(true);
    expect(second.items.some((l) => first.items.some((f) => f.id === l.id))).toBe(false);
    const worse = request<Schemas["DiagPage"]>("GET", "/diagnostics/core?severity=warn").body.items;
    expect(worse.map((l) => [l.severity, l.target])).toEqual(
      [...["edges::status", "feeds::check", "feeds::ingest", "feeds::check", "metrics"].map((target) => ["warn", "picket_core::" + target]), ["warn", ""]]);
    expect(worse.at(-1)?.plugin).toBe(EXAMPLE);
    const named = request<Schemas["DiagPage"]>("GET", "/diagnostics/core?q=HAGEZI").body.items;
    expect(named.length).toBeGreaterThan(0);
    expect(named.every((l) => l.text.includes("hagezi"))).toBe(true);
    for (const process of ["edge", "helper", "updater"]) expect(request<Schemas["EdgeDiagPage"]>("GET", `/diagnostics/edges/${EDGE_HOME}?process=${process}`).body.items.length).toBeGreaterThan(0);
  });

  it("can't be read from an offline edge", () => {
    expect(demo().request("GET", `/diagnostics/edges/${EDGE_CABIN}`)).toMatchObject({ status: 503, body: { error: { code: "offline" } } });
  });
});

describe("the SQS queues", () => {
  it("are read while a provider that is on subscribes", () => {
    const { state, request } = demo();
    const status = (id: string) => request<Schemas["QueueStatus"]>("GET", `/sqs-queues/${id}/status`).body;
    expect(status("partner-events")).toMatchObject({ subscribers: [PARTNER_THREATS], polled: true, received: 214 });
    expect(status("staging")).toMatchObject({ subscribers: [], polled: false, received: 0 });
    const off = request<{ items: FeedProviderDef[] }>("GET", "/feed-providers").body.items.map((p) => ({ ...p, enabled: false }));
    const paused = (after: number) => queueStatus(state, "partner-events", off, state.startedAt + after);
    expect(paused(0)).toMatchObject({ subscribers: [PARTNER_THREATS], polled: false, received: 214 });
    expect(paused(3_600_000)).toEqual(paused(0));
  });
});

describe("a feed's updates", () => {
  it("are held for one feed", () => {
    const { state, request } = demo();
    const held = state.feeds.filter((f) => request<Schemas["FeedStatus"]>("GET", `/feeds/${f.id}/status`).body.pending_update);
    expect(held.map((f) => f.id)).toEqual(["hagezi-adblock-pro"]);
  });

  it("come from the checks its provider made, with as many failures", () => {
    const { state, request } = demo();
    for (const f of state.feeds.filter((x) => x.provider)) {
      const results = (path: string) => request<{ items: { id: number; ok: boolean; t: string; error: string | null }[] }>("GET", `${path}/checks?limit=500`).body.items;
      const own = results(`/feeds/${f.id}`);
      // One file can fail while its provider answers.
      expect(own.map((c) => [c.id, c.ok || c.error === FILE_DOWN]), f.id).toEqual(results(`/feed-providers/${f.provider}`).map((c) => [c.id, c.ok]));
      const failed = own.filter((c) => !c.ok && Date.parse(c.t) >= state.startedAt - 86_400_000).length;
      expect(request("GET", `/feeds/${f.id}/status`), f.id).toMatchObject({ body: { failures_24h: failed } });
    }
  });

  it("builds the kids’ bundles from the initial manual runs shown by Explain", () => {
    const { request } = demo();
    for (const [id, feeds] of [
      [KIDS_BUNDLE, [KIDS_VIDEO, KIDS_SOCIAL]],
      [SOCIAL_TRIAL, [KIDS_SOCIAL]],
    ] as const) {
      const built = bundleStatus(request, id).feed_runs;
      expect(built).toEqual(Object.fromEntries(feeds.map((feed) => [feed, 1])));
      expect(request("GET", `/bundles/${id}/explain?name=chat.example.social`).body).toMatchObject({ feed_runs: built });
      for (const feed of feeds) expect(runIds(request, feed)).toEqual([1]);
    }
  });

  it("keeps each manual feed's latest edit consistent across status, runs, Explain and the next build", () => {
    const { request } = demo();
    const status = (id: string) => request<Schemas["FeedStatus"]>("GET", `/feeds/${id}/status`).body;
    const other = status("picket--block");
    expect(other.latest_run).toMatchObject({ feed_id: "picket--block", id: 1 });
    const before = status("manual-block");
    const append = () => request("POST", "/feeds/manual-block/file/lines", { lines: ["||new.example^"] }, 1000);
    expect(append().body).toMatchObject({ changed: true });
    expect(append().body).toMatchObject({ changed: false });
    const updated = status("manual-block");
    const run = updated.latest_run;
    expect(run).toMatchObject({ id: 8, feed_id: "manual-block", added: { dns: 1 }, total: { dns: 3 } });
    expect(updated.last_change).not.toEqual(before.last_change);
    expect(updated.last_change).toEqual(run?.confirmed_at);
    expect(runIds(request, "manual-block")).toEqual([8, 7, 2]);
    expect(request("GET", "/bundles/block-common/explain?name=new.example").body).toMatchObject({ feed_runs: { "manual-block": 8 } });
    expect(bundleStatus(request, "block-common", 4000)).toMatchObject({ feed_runs: { "manual-block": 8 } });
    expect(status("picket--block")).toEqual(other);
    expect(runIds(request, "picket--block")).toEqual([1]);
  });
});

/** Deleting a feed removes it from its bundle on the next build. */
const deletes: [string, (request: Request) => { status: number; body: Schemas["Outcome"] }][] = [
  ["the feed", (request) => request("DELETE", "/feeds/hagezi-adblock-tif")],
];

describe("a bundle's figures", () => {
  const read = (request: Request, after: number) => {
    const status = bundleStatus(request, "block-common", after);
    return { keys: status.compiled_totals.dns_keys, feeds: Object.keys(status.feed_runs).sort(), building: status.building };
  };

  it("take in an accepted update once the bundle is built again, as the feed's own count does at once", () => {
    const { request } = demo();
    const total = (after: number) => request<Schemas["FeedStatus"]>("GET", "/feeds/hagezi-adblock-pro/status", undefined, after).body.totals!.dns;
    const chart = (after: number) => {
      const { series } = request<{ series: { labels: Record<string, string>; points: [number, number][] }[] }>("GET", "/metrics?series=feed_records&window=1h", undefined, after).body;
      return series.find((x) => x.labels.feed === "hagezi-adblock-pro")!.points.map((p) => p[1]);
    };
    const before = read(request, 0);
    expect([total(0), chart(0).at(-1)]).toEqual([184_000, 184_000]);
    request("POST", "/feeds/hagezi-adblock-pro/runs/12/accept", undefined, 1_000);
    expect([total(1_000), chart(1_000).at(-1), chart(1_000)[0]]).toEqual([73_990, 73_990, 184_000]);
    const runs = request<{ items: Schemas["RunRow"][] }>("GET", "/feeds/hagezi-adblock-pro/runs", undefined, 1_000).body.items;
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
      expect(read(request, 60_000), by).toEqual({ keys: before.keys - 642_310, feeds: before.feeds.filter((f) => f !== "hagezi-adblock-tif"), building: false });
    }
  });

  it("stay those of the last finished build while a later change starts another", () => {
    const { request } = demo();
    const status = (after: number) => bundleStatus(request, "block-common", after);
    const before = read(request, 0).keys;
    const run = status(0).feed_runs["manual-block"];
    const append = (name: string, after: number) => request("POST", "/feeds/manual-block/file/lines", { lines: [`||${name}^`] }, after);
    // The append's build is replaced by the accept's at 2 s, which ends at 5 s.
    append("one.example", 0);
    request("POST", "/feeds/hagezi-adblock-pro/runs/12/accept", undefined, 2_000);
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
    recordProviderImport(state, "hagezi-adblock-light", state.startedAt + 1_000, { dns: 1, ip: 0, browser: 0 });
    startBuild(state, common, state.startedAt + 1_000);

    const status = request<Schemas["FeedStatus"]>("GET", "/feeds/hagezi-adblock-light/status", undefined, 1_000).body;
    expect(status.totals).toEqual({ dns: 184_001, ip: 0, browser: 0 });
    expect(status.latest_run?.id).toBe(12);
    const runs = request<{ items: Schemas["RunRow"][] }>("GET", "/feeds/hagezi-adblock-light/runs", undefined, 1_000).body.items;
    expect(runs[0]).toMatchObject({ id: 12, kind: "import", status: "accepted", total: { dns: 184_001, ip: 0, browser: 0 } });
    expect(read(request, 1_000)).toEqual({ ...before, building: true });
    expect(read(request, 1_000 + BUILD_MS)).toEqual({ ...before, keys: before.keys + 1 });
    expect(bundleStatus(request, "block-common", 1_000 + BUILD_MS).feed_runs["hagezi-adblock-light"]).toBe(12);

    // Rebuilding the bundle again keeps the updated provider count and revision instead of reverting to SEEDED_ENTRIES.
    startBuild(state, common, state.startedAt + 10_000);
    expect(read(request, 10_000 + BUILD_MS)).toEqual({ ...before, keys: before.keys + 1 });
    expect(bundleStatus(request, "block-common", 10_000 + BUILD_MS).feed_runs["hagezi-adblock-light"]).toBe(12);
  });

  it("change once a day in a chart of any range", () => {
    const { request } = demo();
    const changes = (window: string) => {
      const { series } = request<{ series: { points: [number, number | null][] }[] }>("GET", `/metrics?series=feed_records_added&window=${window}`).body;
      return series[0]!.points.filter(([, v]) => v).length;
    };
    expect([changes("24h"), changes("72h")]).toEqual([1, 3]);
  });

  it("are what the feed holds, also in its updates", () => {
    const { state, request } = demo();
    for (const f of state.feeds.filter((x) => x.provider)) {
      const { totals, latest_run: run } = request<Schemas["FeedStatus"]>("GET", `/feeds/${f.id}/status`).body;
      if (run?.status !== "accepted") continue;
      expect(run.parse?.entries, f.id).toEqual(totals);
      for (const type of ["dns", "ip", "browser"] as const) expect(run.added?.[type] ?? 0, `${f.id} ${type}`).toBeLessThanOrEqual(totals?.[type] ?? 0);
    }
  });

  it("don't count an accepted update for a feed created again with a deleted one's id", () => {
    const { state, request } = demo();
    const feed = state.feeds.find((f) => f.id === "hagezi-adblock-pro")!;
    request("POST", "/feeds/hagezi-adblock-pro/runs/12/accept");
    request("DELETE", "/feeds/hagezi-adblock-pro");
    state.feeds.push(feed);
    expect(request("GET", "/feeds/hagezi-adblock-pro/status").body).toMatchObject({ totals: { dns: 184_000 }, pending_update: null, latest_run: { id: 11, status: "accepted" } });
    expect(request("POST", "/feeds/hagezi-adblock-pro/runs/12/accept").status).toBe(404);
  });

  it("leave no open alert of a deleted feed", () => {
    const { state, request } = demo();
    expect(state.alerts.some((a) => a.kind === "feed_held" && a.state === "open")).toBe(true);
    request("DELETE", "/feeds/hagezi-adblock-pro");
    expect(state.alerts.filter((a) => a.feed === "hagezi-adblock-pro" && a.state === "open")).toEqual([]);
  });
});

describe("the demo's builds", () => {
  it("publish the new head and stats once a build ends, whichever change starts it", () => {
    const changes: [string, (d: ReturnType<typeof demo>) => unknown][] = [
      ["a bundle save", ({ state, request }) => request("PUT", `/bundles/${KIDS_BUNDLE}`, state.bundles.find((b) => b.def.id === KIDS_BUNDLE)!.def)],
      ["a rule added to a list", ({ request }) => request("POST", "/feeds/manual-block/file/lines", { lines: ["||added.example^"] })],
      ["a deleted feed", ({ request }) => request("DELETE", "/feeds/hagezi-adblock-tif")],
      ["an accepted update", ({ request }) => request("POST", "/feeds/hagezi-adblock-pro/runs/12/accept")],
    ];
    for (const [by, change] of changes) {
      const d = demo();
      change(d);
      const building = d.state.bundles.filter((b) => b.next);
      expect(building.length, by).toBeGreaterThan(0);
      for (const b of building) {
        const status = (after: number) => bundleStatus(d.request, b.def.id!, after);
        const head = b.next!.head;
        expect(status(BUILD_MS - 1).head, by).not.toBe(head);
        expect(status(BUILD_MS), by).toMatchObject({ head, building: false, stats: { shards: expect.any(Number) } });
        expect(status(60_000).head, by).toBe(head);
      }
    }
  });

  it("publishes only the replacement when a change supersedes a pending build", () => {
    const { state, request } = demo();
    request("POST", "/feeds/manual-block/file/lines", { lines: ["||one.example^"] });
    const bundle = state.bundles.find((b) => b.def.id === "block-common")!;
    const original = bundle.head;
    const superseded = bundle.next!.head;
    request("POST", "/feeds/hagezi-adblock-pro/runs/12/accept", undefined, 2_000);
    const replacement = bundle.next!.head;
    expect(replacement).not.toBe(superseded);
    const head = (after: number) => bundleStatus(request, "block-common", after).head;
    expect(head(BUILD_MS)).toBe(original);
    expect(head(2_000 + BUILD_MS)).toBe(replacement);
  });

  it("read each feed's latest accepted run, so Explain names a newer one until the bundle is built again", () => {
    const { state, request } = demo();
    const inUse = (after: number) =>
      new Map(state.feeds.map((f) => {
        const { pending_update, latest_run } = request<Schemas["FeedStatus"]>("GET", `/feeds/${f.id}/status`, undefined, after).body;
        return [f.id, pending_update?.in_use?.run ?? latest_run?.id];
      }));
    const runs = inUse(0);
    const read = request<Schemas["BundleStatus"][]>("GET", "/bundle-status").body.flatMap((st) => Object.entries(st.feed_runs).map(([feed, run]) => [`${st.bundle}: ${feed}`, run, runs.get(feed)]));
    expect(read.length).toBeGreaterThan(10);
    for (const [what, run, latest] of read) expect(run, String(what)).toBe(latest);
    const built = (after: number) => bundleStatus(request, "block-common", after).feed_runs;
    const explained = (after: number) => request<Schemas["Explanation"]>("GET", "/bundles/block-common/explain?name=example.com", undefined, after).body.feed_runs;
    expect(built(0)).toMatchObject({ "manual-block": 7, "picket--block": 1, "hagezi-adblock-light": 11, "hagezi-adblock-pro": 11, alphamountain: 11, [PARTNER_THREATS]: 11 });
    expect(explained(0)).toEqual(built(0));
    request("POST", "/feeds/hagezi-adblock-pro/runs/12/accept", undefined, 1_000);
    expect(inUse(1_000).get("hagezi-adblock-pro")).toBe(13);
    expect(explained(1_000)).toEqual({ ...built(0), "hagezi-adblock-pro": 13 });
    expect(built(1_000)).toEqual(built(0));
    expect(built(4_000)).toEqual(explained(1_000));
  });

  it("are named in a deletion's effects, and its edges get the new configuration only once those builds are published", () => {
    for (const [by, remove] of deletes) {
      const { state, request } = demo();
      const before = { config: { ...state.config }, revision: state.configSeq };
      const saved = remove(request);
      expect(saved.status, by).toBe(200);
      expect(saved.body.effects, by).toEqual({ builds: ["block-common"], edges: [EDGE_HOME, EDGE_OFFICE, EDGE_CABIN], edge_configs: {}, blocked: {}, none: false, revision: before.revision + 1 });
      bundleStatus(request, "block-common", PUBLISH_MS - 1);
      expect({ config: state.config, revision: state.configSeq }, by).toEqual(before);
      bundleStatus(request, "block-common", PUBLISH_MS);
      expect(state.configSeq, by).toBe(saved.body.effects!.revision);
      for (const [edge, config] of Object.entries(state.config)) expect(config, by).not.toBe(before.config[edge]);
    }
  });
});
