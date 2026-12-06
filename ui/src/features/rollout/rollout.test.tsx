import { act, fireEvent, renderHook, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { EdgeStatusView, EdgeView } from "@/api/types";
import { appliedStage } from "@/components/patterns/rollout";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { FOLLOW_MAX_MS, FOLLOW_POLL_MS, SETTLE_MS, clearFollows, endFollow, followEffects, reserveFollow, startFollow, useFollow, useFollowClock, type Follow } from "./follow";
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
const status = (s: { online?: boolean; last_seen?: string; config?: Named | null; bundles?: (Named & { target: string })[] }) => {
  const online = s.online ?? true;
  return {
    edge: "x",
    name: "x",
    online,
    last_seen: s.last_seen,
    rollout: { state: "applied", config: s.config ? item("config", "", s.config, online) : null, bundles: (s.bundles ?? []).map((b) => item("bundle", b.target, b, online)), verdict_sets: [] },
  } as unknown as EdgeStatusView;
};

function statuses(by: Record<string, EdgeStatusView | "unread" | "loading">): EdgeStatuses {
  const m = new Map<string, EdgeStatusView>();
  for (const [id, s] of Object.entries(by)) if (typeof s !== "string") m.set(id, s);
  return { edges: Object.keys(by).map(edge), statuses: m, loading: Object.values(by).includes("loading"), unread: Object.keys(by).filter((id) => by[id] === "unread"), error: null };
}

const follow = (baseline?: Record<string, string | null>): Follow => ({ what: "Client entry saved", since: SAVED, baseline: baseline ? new Map(Object.entries(baseline)) : undefined });

afterEach(() => {
  clearFollows();
  vi.useRealTimers();
});

describe("each edge's state for a configuration change", () => {
  it("counts an edge only once core names a configuration newer than the save", () => {
    const old = statuses({ a: status({ config: { id: "c1", named_at: before, active_at: before } }) });
    // The configuration from before the save is applied, which says nothing about this change.
    expect(configRollout(old, follow({ a: "c1" }))[0]).toMatchObject({ state: "unconfirmed", reason: "Waiting for core to publish the new configuration to this edge…" });
    // Without a followed change the same status is simply "applied".
    expect(configRollout(old)[0]!.state).toBe("applied");
    const published = statuses({ a: status({ config: { id: "c2", named_at: after } }) });
    expect(configRollout(published, follow({ a: "c1" }))[0]!.state).toBe("pending");
    const applied = statuses({ a: status({ config: { id: "c2", named_at: after, active_at: after } }) });
    expect(configRollout(applied, follow({ a: "c1" }))[0]!.state).toBe("applied");
  });

  it("judges an edge whose status was not read before the save by when its configuration was named", () => {
    // The save came before the statuses did: there is no baseline for the edge.
    const s = (named_at: string) => statuses({ a: status({ config: { id: "c9", named_at, active_at: named_at } }) });
    expect(configRollout(s(before), follow())[0]!.state).toBe("unconfirmed");
    expect(configRollout(s(after), follow())[0]!.state).toBe("applied");
    expect(configRollout(s(after), follow({}))[0]!.state).toBe("applied");
    // The baseline is what core named for the edges that were read.
    expect([...configBaseline(statuses({ a: status({ config: { id: "c1", named_at: before } }), b: "loading", c: status({ config: null }) }))]).toEqual([
      ["a", "c1"],
      ["c", null],
    ]);
  });

  it("stops calling it in progress once core had time to publish: the change may not concern the edge", () => {
    const old = statuses({ a: status({ config: { id: "c1", named_at: before, active_at: before } }) });
    const late = configRollout(old, follow({ a: "c1" }), true)[0]!;
    expect(late.state).toBe("unconfirmed");
    expect(late.reason).toMatch(/^Core published no new configuration to this edge after the save\. Either the change does not concern this edge, or core has not published it/);
  });

  it("says an edge the save's effects leave out is not affected, and one they name waits for its builds (A-3)", () => {
    const s = statuses({ a: status({ config: { id: "c1", named_at: before, active_at: before } }), b: status({ config: { id: "c1", named_at: before, active_at: before } }) });
    const f = { ...follow({ a: "c1", b: "c1" }), effects: { builds: ["block-common"], edges: ["b"], none: false } };
    const [a, b] = configRollout(s, f, true);
    expect(a).toMatchObject({ state: "applied", reason: "Not affected: this change leaves its configuration as it is." });
    expect(b).toMatchObject({ state: "unconfirmed", reason: "Waiting for the bundles this change builds again; core publishes the new configuration once they are built." });
  });

  it("says an offline edge is waited for, and an unread status is not confirmed, never applied", () => {
    const s = statuses({
      on: status({ config: { id: "c2", named_at: after } }),
      off: status({ online: false, last_seen: before, config: { id: "c2", named_at: after } }),
      never: status({ online: false, config: { id: "c2", named_at: after } }),
      unread: "unread",
      loading: "loading",
    });
    const list = configRollout(s, follow({ on: "c1", off: "c1", never: "c1" }));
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
  it("dismisses the displayed rollout while a later save is in flight", async () => {
    mockApi();
    const key = "clients:list";
    startFollow(key, { what: "First save" });
    renderApp("/devices?tab=clients");
    const dismiss = await screen.findByRole("button", { name: "Dismiss" });
    const pending = reserveFollow(key);
    fireEvent.click(dismiss);
    expect(screen.queryByText("First save")).toBeNull();
    act(() => { startFollow(key, { what: "Second save" }, pending); });
    expect(await screen.findByText("Second save")).toBeInTheDocument();
  });

  it("is one mechanism under a key: started by the page that saves, read by the page that shows it, ended by the reader", () => {
    const here = renderHook(() => useFollow("client:tablet"));
    const other = renderHook(() => useFollow("bundle:b1"));
    expect(here.result.current).toBeNull();
    act(() => {
      startFollow("client:tablet", { what: "Client entry saved", since: SAVED });
    });
    expect(here.result.current).toMatchObject({ what: "Client entry saved", since: SAVED });
    expect(other.result.current).toBeNull();
    // A page mounted after the save (the one the save navigated to) sees it too.
    expect(renderHook(() => useFollow("client:tablet")).result.current).not.toBeNull();
    act(() => endFollow("client:tablet"));
    expect(here.result.current).toBeNull();
  });

  it("scopes prestarted follow rollback and effects updates to the owning follow id", () => {
    const here = renderHook(() => useFollow("clients:list"));
    let firstId = 0;
    let secondId = 0;
    act(() => {
      firstId = startFollow("clients:list", { what: "First save", since: SAVED });
      secondId = startFollow("clients:list", { what: "Second save", since: SAVED + 1_000 });
    });
    expect(secondId).toBeGreaterThan(firstId);
    // Late effects or rollback from the first writer leave the second writer's follow untouched.
    act(() => {
      followEffects("clients:list", { builds: ["b1"], edges: ["e1"], none: false }, firstId);
      endFollow("clients:list", firstId);
    });
    expect(here.result.current).toMatchObject({ id: secondId, what: "Second save" });
    expect(here.result.current?.effects).toBeUndefined();

    // The owning writer can attach effects and roll back its own follow, and Dismiss (no id) clears any active follow.
    act(() => followEffects("clients:list", { builds: [], edges: ["e2"], none: false }, secondId));
    expect(here.result.current?.effects).toEqual({ builds: [], edges: ["e2"], none: false });
    act(() => endFollow("clients:list", secondId));
    expect(here.result.current).toBeNull();

    act(() => {
      startFollow("clients:list", { what: "Third save", since: SAVED + 2_000 });
    });
    act(() => endFollow("clients:list"));
    expect(here.result.current).toBeNull();
  });

  it("delivers a displayed save's effects while a second write is reserved", () => {
    const key = "bundle:office";
    const here = renderHook(() => useFollow(key));
    const effects = { builds: ["office"], build_revisions: { office: "v1:2" }, edges: [], none: false };
    act(() => {
      const saved = startFollow(key, { what: "Settings saved", pendingWrite: true });
      const pending = reserveFollow(key);
      followEffects(key, effects, saved);
      endFollow(key, pending);
    });
    expect(here.result.current).toMatchObject({ what: "Settings saved", pendingWrite: false, effects });
  });

  it("reserves follow ownership on action start so stale late commits cannot replace a newer writer and failed writes preserve an earlier displayed follow", () => {
    const here = renderHook(() => useFollow("profile:kids"));
    let priorId = 0;
    let olderWriteId = 0;
    let newerWriteId = 0;
    act(() => {
      priorId = startFollow("profile:kids", { what: "Prior save", since: SAVED });
      olderWriteId = reserveFollow("profile:kids");
    });
    // Reserving does not prematurely clobber the prior displayed follow.
    expect(here.result.current).toMatchObject({ id: priorId, what: "Prior save" });

    // A newer write reserves ownership while the older write is still in flight.
    act(() => {
      newerWriteId = reserveFollow("profile:kids");
      // Older write finishes late: rejected because newerWriteId owns the key.
      startFollow("profile:kids", { what: "Older write", since: SAVED + 1_000 }, olderWriteId);
    });
    expect(here.result.current).toMatchObject({ id: priorId, what: "Prior save" });

    // Newer write succeeds and applies its follow.
    act(() => {
      startFollow("profile:kids", { what: "Newer write", since: SAVED + 2_000, effects: { builds: [], edges: ["e1"], none: false } }, newerWriteId);
    });
    expect(here.result.current).toMatchObject({ id: newerWriteId, what: "Newer write", effects: { builds: [], edges: ["e1"], none: false } });

    // Another write reserves and fails: rolling back its reservation leaves Newer write displayed.
    let failedWriteId = 0;
    act(() => {
      failedWriteId = reserveFollow("profile:kids");
      endFollow("profile:kids", failedWriteId);
    });
    expect(here.result.current).toMatchObject({ id: newerWriteId, what: "Newer write" });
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

