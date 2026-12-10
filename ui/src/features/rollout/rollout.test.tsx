import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { EdgeStatusView, EdgeView } from "@/api/types";
import { appliedStage } from "@/components/patterns/rollout";
import { FOLLOW_MAX_MS, FOLLOW_POLL_MS, SETTLE_MS, clearFollows, endFollow, followEffects, followStarts, startFollow, useFollow, useFollowClock, type Follow } from "./follow";
import { bundleRollout, configBaseline, configRollout, edgeVersions, publishedStage, rolloutSettled, type EdgeStatuses, type RolloutItem } from "./rollout";

// Where a saved change is on its way to the edges (DESIGN §6.4): what is said about each edge
// from core's statuses, and how long a page keeps asking.

const SAVED = Date.parse("2026-11-29T10:00:00Z");
const before = "2026-11-29T09:00:00Z";
const after = "2026-11-29T10:00:05Z";

const edge = (id: string) => ({ id, name: id }) as EdgeView;
type Named = { id: string; named_at?: string; active_at?: string | null; reason?: string; state?: string; detail?: string };
/** Core's rollout item for one version (`RolloutItem`, API-NEEDS A-3). */
const item = (kind: string, target: string, n: Named, online = true) => ({
  kind,
  target,
  published: n.id,
  published_at: n.named_at ?? before,
  applied: n.active_at ? n.id : null,
  applied_at: n.active_at ?? null,
  state: n.state ?? (n.active_at ? "applied" : "pending"),
  reason: n.active_at ? null : (n.reason ?? (online ? "activating" : "offline")),
  detail: n.detail ?? null,
  mixed: false,
}) as RolloutItem;
const status = (s: { online?: boolean; last_seen?: string; config?: Named | null; bundles?: (Named & { target: string })[]; revision?: number | null; held?: string }) => {
  const online = s.online ?? true;
  return {
    edge: "x",
    name: "x",
    online,
    last_seen: s.last_seen,
    config_revision: s.revision ?? null,
    config_held: s.held ? { reason: "over_budget", message: s.held } : null,
    rollout: { state: "applied", config: s.config ? item("config", "", s.config, online) : null, bundles: (s.bundles ?? []).map((b) => item("bundle", b.target, b, online)), verdict_sets: [] },
  } as unknown as EdgeStatusView;
};

function statuses(by: Record<string, EdgeStatusView | "unread" | "loading">): EdgeStatuses {
  const m = new Map<string, EdgeStatusView>();
  for (const [id, s] of Object.entries(by)) if (typeof s !== "string") m.set(id, s);
  return { edges: Object.keys(by).map(edge), statuses: m, loading: Object.values(by).includes("loading"), unread: Object.keys(by).filter((id) => by[id] === "unread"), error: null };
}

const follow = (baseline?: Record<string, string | null>): Follow => ({ what: "Client entry saved", since: SAVED, baseline: baseline ? new Map(Object.entries(baseline)) : undefined });
/** `f` once core answered: the save, made at revision 7, changes edge `a` once its builds are in. */
const answered = (f: Follow): Follow => ({ ...f, effects: { builds: ["b"], edges: ["a"], edge_configs: {}, blocked: {}, revision: 7, none: false } });

afterEach(() => {
  clearFollows();
  vi.useRealTimers();
});

describe("each edge's state for a configuration change", () => {
  it("confirms no edge until core's answer says at which revision the save was made (#251)", () => {
    const old = statuses({ a: status({ config: { id: "c1", named_at: before, active_at: before } }) });
    // The configuration from before the save is applied, which says nothing about this change.
    expect(configRollout(old, follow({ a: "c1" }))[0]).toMatchObject({ state: "unconfirmed", reason: "Waiting for core to publish the new configuration to this edge…" });
    // Without a followed change the same status is simply "applied".
    expect(configRollout(old)[0]!.state).toBe("applied");
    // Another change's configuration, published before the save but read only after it: while
    // the save's answer is not in (or had no effects), it is not taken for the save's.
    const other = statuses({ a: status({ config: { id: "c2", named_at: after, active_at: after }, revision: 6 }) });
    expect(configRollout(other, follow({ a: "c1" }))[0]!.state).toBe("unconfirmed");
    expect(configRollout(other, follow())[0]!.state).toBe("unconfirmed");
    // Once it is: rendered before the save's revision, still not the save's.
    expect(configRollout(other, answered(follow({ a: "c1" })))[0]!.state).toBe("unconfirmed");
  });

  it("counts an edge, once the save's revision is known but not its new id, only for a configuration newer than the baseline", () => {
    const f = answered(follow({ a: "c1" }));
    // Rendered at the save's revision with the configuration from before it: the save builds first.
    const same = statuses({ a: status({ config: { id: "c1", named_at: before, active_at: before }, revision: 7 }) });
    expect(configRollout(same, f)[0]).toMatchObject({ state: "unconfirmed", reason: "Waiting for the bundles this change builds again; core publishes the new configuration once they are built." });
    const published = statuses({ a: status({ config: { id: "c2", named_at: after }, revision: 7 }) });
    expect(configRollout(published, f)[0]!.state).toBe("pending");
    const applied = statuses({ a: status({ config: { id: "c2", named_at: after, active_at: after }, revision: 7 }) });
    expect(configRollout(applied, f)[0]!.state).toBe("applied");
  });

  it("judges an edge whose status was not read before the save by when its configuration was named", () => {
    // The save came before the statuses did: there is no baseline for the edge.
    const s = (named_at: string) => statuses({ a: status({ config: { id: "c9", named_at, active_at: named_at }, revision: 7 }) });
    expect(configRollout(s(before), answered(follow()))[0]!.state).toBe("unconfirmed");
    expect(configRollout(s(after), answered(follow()))[0]!.state).toBe("applied");
    expect(configRollout(s(after), answered(follow({})))[0]!.state).toBe("applied");
    // The baseline is what core named for the edges that were read.
    expect([...configBaseline(statuses({ a: status({ config: { id: "c1", named_at: before } }), b: "loading", c: status({ config: null }) }))]).toEqual([
      ["a", "c1"],
      ["c", null],
    ]);
  });

  it("says so once core had time to answer and its answer named no configuration", () => {
    const newer = statuses({ a: status({ config: { id: "c2", named_at: after, active_at: after } }) });
    const late = configRollout(newer, follow({ a: "c1" }), true)[0]!;
    expect(late.state).toBe("unconfirmed");
    expect(late.reason).toMatch(/^Core did not say which configuration holds this change, so whether this edge runs it is not confirmed/);
  });

  it("says an edge the save's effects leave out is not affected, and one they name waits for its builds (A-3)", () => {
    const s = statuses({ a: status({ config: { id: "c1", named_at: before, active_at: before } }), b: status({ config: { id: "c1", named_at: before, active_at: before } }) });
    const f = { ...follow({ a: "c1", b: "c1" }), effects: { builds: ["block-common"], edges: ["b"], edge_configs: {}, blocked: {}, none: false } };
    const [a, b] = configRollout(s, f, true);
    expect(a).toMatchObject({ state: "applied", reason: "Not affected: this change leaves its configuration as it is." });
    expect(b).toMatchObject({ state: "unconfirmed", reason: "Waiting for the bundles this change builds again; core publishes the new configuration once they are built." });
  });

  it("keeps an edge core can't render the save for unconfirmed with the failure, apart from changed and unaffected edges (#265)", () => {
    const cfg = { config: { id: "c1", named_at: before, active_at: before } };
    const s = statuses({ blocked: status(cfg), changed: status(cfg), same: status(cfg) });
    const f = { ...follow({ blocked: "c1", changed: "c1", same: "c1" }), effects: { builds: [], edges: ["changed"], edge_configs: { changed: "c2" }, blocked: { blocked: 'edge "blocked" needs lookup module "http_json" for synchronous provider "q9"' }, revision: 7, none: false } };
    const [blocked, changed, same] = configRollout(s, f, true);
    expect(blocked).toMatchObject({ state: "unconfirmed", reason: 'Core can\'t render this change for it: edge "blocked" needs lookup module "http_json" for synchronous provider "q9".' });
    expect(changed).toMatchObject({ state: "unconfirmed", reason: "Waiting for core to publish the new configuration to this edge…" });
    expect(same).toMatchObject({ state: "applied", reason: "Not affected: this change leaves its configuration as it is." });
    // The save's answer says why even when the edge's status could not be read.
    const unread = configRollout(statuses({ blocked: "unread" }), f, true)[0];
    expect(unread).toMatchObject({ state: "unconfirmed", reason: blocked!.reason });
    // Only the edges core names are blocked: an id that is also an object property is not.
    const proto = configRollout(statuses({ constructor: status(cfg) }), { ...follow({ constructor: "c1" }), effects: { ...f.effects, edges: [] } }, true)[0];
    expect(proto).toMatchObject({ state: "applied", reason: "Not affected: this change leaves its configuration as it is." });
  });

  it("drops a blocked edge's render failure once its status names a configuration at the save's revision or later (#395)", () => {
    const f = { ...follow({ a: "c1" }), effects: { builds: [], edges: [], edge_configs: {}, blocked: { a: 'edge "a" needs lookup module "http_json" for synchronous provider "q9"' }, revision: 7, none: false } };
    const failure = 'Core can\'t render this change for it: edge "a" needs lookup module "http_json" for synchronous provider "q9".';
    // Rendered before the save's revision: the failure still holds.
    const old = statuses({ a: status({ config: { id: "c1", named_at: before, active_at: before }, revision: 6 }) });
    expect(configRollout(old, f, true)[0]).toMatchObject({ state: "unconfirmed", reason: failure });
    // Core rendered it at the save's revision or later: its normal rollout state, never "Not affected".
    const pending = statuses({ a: status({ config: { id: "c2", named_at: after }, revision: 7 }) });
    expect(configRollout(pending, f, true)[0]).toMatchObject({ state: "pending" });
    const applied = statuses({ a: status({ config: { id: "c2", named_at: after, active_at: after }, revision: 8 }) });
    const done = configRollout(applied, f, true)[0]!;
    expect(done.state).toBe("applied");
    expect(done.reason).toMatch(/^since /);
    // A later change restored the old configuration: rendered at a later revision, it holds the save, same id or not.
    const restored = statuses({ a: status({ config: { id: "c1", named_at: after, active_at: after }, revision: 8 }) });
    expect(configRollout(restored, f, true)[0]!.state).toBe("applied");
    const failed = statuses({ a: status({ config: { id: "c2", named_at: after, state: "failed", reason: "rejected" }, revision: 7 }) });
    expect(configRollout(failed, f, true)[0]!.state).toBe("failed");
  });

  it("counts only the configuration the save gives the edge, or one core rendered at the save's revision or later (#148, #251)", () => {
    const f = { ...follow({ a: "c1" }), effects: { builds: [], edges: ["a"], edge_configs: { a: "c3" }, blocked: {}, revision: 7, none: false } };
    // Another administrator's change (c2, revision 6) published after this page read c1: not this save's.
    const other = statuses({ a: status({ config: { id: "c2", named_at: after, active_at: after }, revision: 6 }) });
    expect(configRollout(other, f)[0]).toMatchObject({ state: "unconfirmed", reason: "Waiting for core to publish the new configuration to this edge…" });
    // The save's own configuration.
    const own = statuses({ a: status({ config: { id: "c3", named_at: after, active_at: after }, revision: 7 }) });
    expect(configRollout(own, f)[0]!.state).toBe("applied");
    // A newer change on top of it: rendered at a later revision, it holds this one too.
    const newer = statuses({ a: status({ config: { id: "c4", named_at: after, active_at: after }, revision: 9 }) });
    expect(configRollout(newer, f)[0]!.state).toBe("applied");
    // Core holds the new configuration back: it says why.
    const held = statuses({ a: status({ config: { id: "c1", named_at: before, active_at: before }, revision: 5, held: "Bundle b doesn't fit the edge's memory budgets, so core keeps serving the configuration it has" }) });
    expect(configRollout(held, f)[0]).toMatchObject({ state: "unconfirmed", reason: "Bundle b doesn't fit the edge's memory budgets, so core keeps serving the configuration it has." });
    // No new id yet (the save builds first): another change's configuration, rendered before the save's revision, is not the save's.
    const building = { ...f, effects: { ...f.effects, builds: ["block-common"], edge_configs: {} } };
    expect(configRollout(other, building)[0]!.state).toBe("unconfirmed");
    const built = statuses({ a: status({ config: { id: "c5", named_at: after, active_at: after }, revision: 8 }) });
    expect(configRollout(built, building)[0]!.state).toBe("applied");
    // Also before core published any configuration to it.
    const first = statuses({ a: status({ config: null, held: "Bundle b doesn't fit the edge's memory budgets" }) });
    expect(configRollout(first, f)[0]).toMatchObject({ state: "unconfirmed", reason: "Bundle b doesn't fit the edge's memory budgets." });
  });

  it("says an offline edge is waited for, and an unread status is not confirmed, never applied", () => {
    const s = statuses({
      on: status({ config: { id: "c2", named_at: after }, revision: 7 }),
      off: status({ online: false, last_seen: before, config: { id: "c2", named_at: after }, revision: 7 }),
      never: status({ online: false, config: { id: "c2", named_at: after }, revision: 7 }),
      unread: "unread",
      loading: "loading",
    });
    const f = follow({ on: "c1", off: "c1", never: "c1" });
    const list = configRollout(s, { ...f, effects: { builds: [], edges: ["on", "off", "never", "unread", "loading"], edge_configs: { on: "c2", off: "c2", never: "c2" }, blocked: {}, revision: 7, none: false } });
    expect(list.map((e) => [e.edge, e.state, e.offline ?? false])).toEqual([
      ["on", "pending", false],
      ["off", "pending", true],
      ["never", "pending", true],
      ["unread", "unconfirmed", false],
      ["loading", "unconfirmed", false],
    ]);
    expect(list[1]!.reason).toMatch(/^Offline, last seen .* It applies this when it reconnects\.$/);
    expect(list[2]!.reason).toBe("Offline: it has not connected yet. It applies this when it connects.");
    expect(list[3]!.reason).toBe("Its status could not be read.");
    expect(list[4]!.reason).toBe("Reading its status…");
  });
});

describe("when a rollout has settled", () => {
  const applied = { edge: "a", name: "a", state: "applied" as const };
  const offline = { edge: "b", name: "b", state: "pending" as const, offline: true };
  const online = { edge: "c", name: "c", state: "pending" as const };
  const unconfirmed = { edge: "d", name: "d", state: "unconfirmed" as const };

  it("is when every edge applied or failed, or the only ones left are offline", () => {
    expect(rolloutSettled([applied])).toBe(true);
    expect(rolloutSettled([applied, offline])).toBe(true);
    expect(rolloutSettled([applied, { ...online, state: "failed" }])).toBe(true);
    expect(rolloutSettled([applied, online])).toBe(false);
    expect(rolloutSettled([applied, unconfirmed])).toBe(false);
    // No edges read yet is not "done".
    expect(rolloutSettled([])).toBe(false);
  });

  it("the Applied stage waits for offline edges in words, spins only for a connected one, and is done only when all confirmed", () => {
    expect(appliedStage([applied, offline])).toEqual({ id: "applied", state: "waiting", detail: "On 1 of 2 edges; waiting for 1 offline edge" });
    expect(appliedStage([applied, online, offline])).toMatchObject({ state: "active", detail: "On 1 of 3 edges" });
    expect(appliedStage([applied, unconfirmed])).toMatchObject({ state: "unknown" });
    expect(appliedStage([applied])).toMatchObject({ state: "done", detail: "On 1 of 1 edge" });
    expect(publishedStage([applied, online, unconfirmed], 2)).toEqual({ id: "published", state: "active", detail: "To 2 of 3 edges" });
    expect(publishedStage([], 0)).toMatchObject({ state: "waiting", detail: "No edge uses it" });
  });
});

describe("each edge's state for a bundle version", () => {
  it("lists only the edges that use the bundle, and applied only for the version core published", () => {
    const s = statuses({
      a: status({ bundles: [{ target: "b1", id: "v2", active_at: after }] }),
      b: status({ bundles: [{ target: "b1", id: "v1", active_at: before }] }),
      c: status({ online: false, bundles: [{ target: "b1", id: "v2" }] }),
      d: status({ bundles: [{ target: "b1", id: "v2", active_at: after }] }),
      e: "unread",
    });
    const items = Object.fromEntries(
      Object.entries({ a: { id: "v2", active_at: after }, b: { id: "v1", active_at: before }, c: { id: "v2", reason: "offline" }, e: { id: "v2", state: "unconfirmed", reason: "unknown" } }).map(([k, v]) => [k, item("bundle", "b1", v)]),
    ) as Parameters<typeof bundleRollout>[2];
    const list = bundleRollout(s, "v2", items);
    expect(list.map((x) => [x.edge, x.state, x.offline ?? false])).toEqual([
      ["a", "applied", false],
      // Its configuration still names the older version.
      ["b", "pending", false],
      ["c", "pending", true],
      ["e", "unconfirmed", false],
    ]);
    expect(bundleRollout(s, null, { a: items.a! })[0]).toMatchObject({ state: "pending", reason: "There is no built version to deliver yet." });
    // Why not yet is core's, in words.
    expect(list[3]!.reason).toBe("The edge is online and does not run it, and its release does not say why.");
  });

  it("words why an edge does not run a version from core's reason, and a refusal as failed", () => {
    const s = statuses({ a: status({ bundles: [{ target: "b1", id: "v2", state: "failed", reason: "over_budget" }] }) });
    const [a] = bundleRollout(s, "v2", { a: item("bundle", "b1", { id: "v2", state: "failed", reason: "over_budget" }) });
    expect(a).toMatchObject({ state: "failed", reason: "It does not fit the edge's memory budget. The edge keeps running the previous version." });
    const [v] = edgeVersions(s.statuses.get("a")!).filter((x) => x.kind === "bundle");
    expect(v).toMatchObject({ state: "failed", version: "v2" });
  });
});

describe("following a change", () => {
  it("keeps each save's follow its own: a replaced save's answer or failure leaves the save that replaced it as it is (#251)", () => {
    const here = renderHook(() => useFollow("clients:list"));
    const effects = (revision: number) => ({ builds: [], edges: ["a"], edge_configs: { a: `c${revision}` }, blocked: {}, revision, none: false });
    let order!: Follow;
    let deletion!: Follow;
    act(() => void (order = startFollow("clients:list", { what: "Order saved" })));
    act(() => void (deletion = startFollow("clients:list", { what: "Client entry tablet deleted" })));
    act(() => followEffects("clients:list", effects(8), order));
    act(() => endFollow("clients:list", order));
    expect(here.result.current).toMatchObject({ what: "Client entry tablet deleted" });
    expect(here.result.current?.effects).toBeUndefined();
    act(() => followEffects("clients:list", effects(9), deletion));
    expect(here.result.current).toMatchObject({ what: "Client entry tablet deleted", effects: { revision: 9 } });
    // A save started is counted; its effects and a dismissal are not.
    const counted = followStarts("clients:list");
    act(() => endFollow("clients:list"));
    expect(followStarts("clients:list")).toBe(counted);
    act(() => void startFollow("clients:list", { what: "Order saved" }));
    expect(followStarts("clients:list")).toBe(counted + 1);
  });

  it("is one mechanism under a key: started by the page that saves, read by the page that shows it, ended by the reader", () => {
    const here = renderHook(() => useFollow("client:tablet"));
    const other = renderHook(() => useFollow("bundle:b1"));
    expect(here.result.current).toBeNull();
    act(() => void startFollow("client:tablet", { what: "Client entry saved", since: SAVED }));
    expect(here.result.current).toMatchObject({ what: "Client entry saved", since: SAVED });
    expect(other.result.current).toBeNull();
    // A page mounted after the save (the one the save navigated to) sees it too.
    expect(renderHook(() => useFollow("client:tablet")).result.current).not.toBeNull();
    act(() => endFollow("client:tablet"));
    expect(here.result.current).toBeNull();
  });

  it("polls while the change is on its way, says it is late after the settle time, and stops asking in the end", () => {
    vi.useFakeTimers();
    vi.setSystemTime(SAVED);
    const f = follow();
    const { result, rerender } = renderHook(({ settled }) => useFollowClock(f, settled), { initialProps: { settled: false } });
    expect(result.current).toEqual({ interval: FOLLOW_POLL_MS, late: false, stopped: false });
    act(() => void vi.advanceTimersByTime(SETTLE_MS + 1_000));
    expect(result.current).toEqual({ interval: FOLLOW_POLL_MS, late: true, stopped: false });
    act(() => void vi.advanceTimersByTime(FOLLOW_MAX_MS));
    // No endless polling for a change that never reaches an edge.
    expect(result.current).toEqual({ interval: undefined, late: true, stopped: true });
    // A settled rollout is not polled, and is not "stopped" either.
    rerender({ settled: true });
    expect(result.current).toMatchObject({ interval: undefined, stopped: false });
  });

  it("does not poll when nothing is followed, or once the rollout settled", () => {
    vi.useFakeTimers();
    vi.setSystemTime(SAVED);
    expect(renderHook(() => useFollowClock(null, false)).result.current).toEqual({ interval: undefined, late: false, stopped: false });
    expect(renderHook(() => useFollowClock(follow(), true)).result.current).toEqual({ interval: undefined, late: false, stopped: false });
  });
});

describe("what one edge was served and what it runs", () => {
  const ID = "853ad822f1864f393cd77a02c5bf7f608159ef87b44e5cf0128e2b278173e775";
  const one = (s: { online?: boolean; last_seen?: string; bundle?: Partial<Named> } = {}) =>
    edgeVersions(status({ online: s.online, last_seen: s.last_seen, config: { id: "c2", active_at: before }, bundles: [{ target: "block-common", id: ID, ...s.bundle }] }));

  it("lists the configuration first, then each bundle, by what the edge confirmed", () => {
    const rows = one();
    expect(rows.map((r) => [r.name, r.state])).toEqual([
      ["Configuration", "applied"],
      ["Bundle block-common", "pending"],
    ]);
    expect(rows[1]!.reason).toMatch(/The edge is working on it and nothing has failed/);
  });

  it("an offline edge's unconfirmed version waits for it to reconnect", () => {
    const row = one({ online: false, last_seen: before })[1]!;
    expect(row).toMatchObject({ state: "pending", offline: true });
    expect(row.reason).toMatch(/It applies this when it reconnects/);
  });

  it("says failed when core says the edge refused that version, with the edge's own words", () => {
    const row = one({ bundle: { state: "failed", reason: "rejected", detail: "over budget" } })[1]!;
    expect(row.state).toBe("failed");
    expect(row.reason).toBe("The edge refused it and keeps running the previous version until core publishes another. over budget");
    // A version core does not call failed is not failed.
    expect(one({ bundle: { reason: "retrying" } })[1]!.state).toBe("pending");
  });
});

