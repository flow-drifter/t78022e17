import { act, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { EdgeStatusView, EdgeView } from "@/api/types";
import { EdgeRolloutList, appliedStage } from "@/components/patterns/rollout";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { FOLLOW_MAX_MS, FOLLOW_POLL_MS, SETTLE_MS, clearFollows, dismissFollow, endFollow, followEffects, reserveFollow, startFollow, useFollow, useFollowClock, useFollowPending, type Follow } from "./follow";
import { bundleRollout, configBaseline, configRollout, edgeVersions, followConfigChange, publishedStage, rolloutSettled, type EdgeStatuses, type RolloutItem } from "./rollout";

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
      const saved = startFollow(key, { what: "Settings saved", since: SAVED, pendingWrite: true });
      const pending = reserveFollow(key);
      followEffects(key, effects, saved);
      endFollow(key, pending);
    });
    expect(here.result.current).toMatchObject({ what: "Settings saved", pendingWrite: false, effects });
    expect(here.result.current?.acceptedAt).toBeGreaterThanOrEqual(SAVED);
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

  it("preserves the latest successful save on competing failure across reserveFollow, pendingWrite, and followConfigChange in both completion orders", () => {
    const empty = statuses({});
    const effA = { builds: ["b-ads"], build_revisions: { "b-ads": "1:2" }, edges: ["e1"], none: false };
    const effB = { builds: [], edges: ["e2"], none: false };

    // 1. reserveFollow: forward (A succeeds, then B fails) AND reverse (B fails, then A succeeds).
    {
      const key = "settings:default-profile";
      const here = renderHook(() => useFollow(key));
      let a = 0;
      let b = 0;
      act(() => {
        a = reserveFollow(key);
        b = reserveFollow(key);
        startFollow(key, { what: "Save A", since: SAVED }, a);
      });
      expect(here.result.current).toMatchObject({ id: a, what: "Save A" });
      act(() => endFollow(key, b));
      expect(here.result.current).toMatchObject({ id: a, what: "Save A" });

      act(() => {
        clearFollows();
        a = reserveFollow(key);
        b = reserveFollow(key);
        endFollow(key, b);
      });
      expect(here.result.current).toBeNull();
      act(() => {
        startFollow(key, { what: "Save A", since: SAVED + 1_000 }, a);
      });
      expect(here.result.current).toMatchObject({ id: a, what: "Save A" });

      // Reverse success (B succeeds first, then stale A succeeds late): B stays displayed.
      act(() => {
        clearFollows();
        a = reserveFollow(key);
        b = reserveFollow(key);
        startFollow(key, { what: "Save B", since: SAVED + 2_000 }, b);
        startFollow(key, { what: "Save A", since: SAVED + 1_000 }, a);
      });
      expect(here.result.current).toMatchObject({ id: b, what: "Save B" });

      // Prior displayed + A succeeds + B fails -> promotes from Prior to A (both orders).
      let prior = 0;
      act(() => {
        clearFollows();
        prior = startFollow(key, { what: "Prior", since: SAVED });
        a = reserveFollow(key);
        b = reserveFollow(key);
        startFollow(key, { what: "Save A", since: SAVED + 1_000 }, a);
      });
      expect(here.result.current).toMatchObject({ id: prior, what: "Prior" });
      act(() => endFollow(key, b));
      expect(here.result.current).toMatchObject({ id: a, what: "Save A" });
    }

    // 2. pendingWrite: true (e.g. bundle Settings): preserves pending UI while A is still in flight
    //    and preserves A's committed effects when B fails (in both completion orders).
    {
      const key = "bundle:b-ads";
      const here = renderHook(() => useFollow(key));
      let a = 0;
      let b = 0;
      // Forward: A commits effects while B is still pending, then B fails -> A preserved.
      act(() => {
        a = followConfigChange(key, "Save A", empty, { pendingWrite: true });
        b = followConfigChange(key, "Save B", empty, { pendingWrite: true });
      });
      expect(here.result.current).toMatchObject({ id: b, what: "Save B", pendingWrite: true });
      act(() => followEffects(key, effA, a));
      expect(here.result.current).toMatchObject({ id: b, what: "Save B", pendingWrite: true });
      act(() => endFollow(key, b));
      expect(here.result.current).toMatchObject({ id: a, what: "Save A", pendingWrite: false, effects: effA });

      // Reverse: B fails while A is still pending -> A stays pendingWrite: true, then commits effects.
      act(() => {
        clearFollows();
        a = followConfigChange(key, "Save A", empty, { pendingWrite: true });
        b = followConfigChange(key, "Save B", empty, { pendingWrite: true });
        endFollow(key, b);
      });
      expect(here.result.current).toMatchObject({ id: a, what: "Save A", pendingWrite: true });
      act(() => followEffects(key, effA, a));
      expect(here.result.current).toMatchObject({ id: a, what: "Save A", pendingWrite: false, effects: effA });
    }

    // 3. Pre-started followConfigChange (non-pendingWrite, e.g. edges/listeners/upstreams):
    //    forward & reverse failure preserves A, and dismissFollow clears superseded history without
    //    cancelling a newer reservation.
    {
      const key = "edge:edge-1";
      const here = renderHook(() => useFollow(key));
      let a = 0;
      let b = 0;
      act(() => {
        a = followConfigChange(key, "Edge save A", empty);
        b = followConfigChange(key, "Edge save B", empty);
        followEffects(key, effA, a);
        endFollow(key, b);
      });
      expect(here.result.current).toMatchObject({ id: a, what: "Edge save A", effects: effA });

      act(() => {
        clearFollows();
        a = followConfigChange(key, "Edge save A", empty);
        b = followConfigChange(key, "Edge save B", empty);
        endFollow(key, b);
        followEffects(key, effA, a);
      });
      expect(here.result.current).toMatchObject({ id: a, what: "Edge save A", effects: effA });

      // Dismissing without an explicit ID uses the displayed follow's ID as the cutoff, removing
      // older reservations while keeping newer reservations intact.
      let c = 0;
      let olderRes = 0;
      act(() => {
        clearFollows();
        olderRes = reserveFollow(key);
        a = followConfigChange(key, "Historical A", empty);
        b = followConfigChange(key, "Displayed B", empty, { pendingWrite: true });
        c = reserveFollow(key);
        dismissFollow(key);
      });
      expect(here.result.current).toBeNull();
      act(() => {
        // Older reservation `olderRes < b` completing after dismissing `b` must NOT revive it.
        startFollow(key, { what: "Stale reserved A", since: SAVED + 4_000, effects: effA }, olderRes);
      });
      expect(here.result.current).toBeNull();
      act(() => {
        startFollow(key, { what: "Newer C", since: SAVED + 5_000, effects: effB }, c);
      });
      expect(here.result.current).toMatchObject({ id: c, what: "Newer C", effects: effB });
    }

    // 4. Confirming follow 2 while earlier write 1 (including a prestarted `followConfigChange`
    //    like Edge Settings) is still in flight keeps follow 2 displayed AND keeps pending/polling
    //    state active until write 1 finishes.
    {
      const key = "clients:list";
      const here = renderHook(() => ({ follow: useFollow(key), pending: useFollowPending(key) }));
      let a = 0;
      let b = 0;
      act(() => {
        clearFollows();
        a = followConfigChange(key, "Earlier edge settings save A", empty);
        b = followConfigChange(key, "Newer save B", empty);
      });
      expect(here.result.current.follow).toMatchObject({ id: b, what: "Newer save B", pendingWrite: true });
      expect(here.result.current.pending).toBe(true);
      act(() => followEffects(key, { builds: [], edges: [], none: true }, b));
      expect(here.result.current.follow).toMatchObject({ id: b, what: "Newer save B", pendingWrite: false });
      expect(here.result.current.pending).toBe(true);
      act(() => followEffects(key, effA, a));
      expect(here.result.current.follow).toMatchObject({ id: b, what: "Newer save B", pendingWrite: false });
      expect(here.result.current.pending).toBe(false);
    }
  });

  it("preserves a successful default-profile save when a competing save submitted after navigating away and back fails 503", async () => {
    const T = { timeout: 5_000 };
    clearFollows();
    const user = userEvent.setup();
    const base = mockApi().fixtures;
    const baseSettingsView = base["/settings"] as { settings: Record<string, unknown> };
    let settingsDoc: Record<string, unknown> = { ...baseSettingsView.settings };
    let writeCount = 0;
    let finishA!: () => void;
    let finishB!: () => void;
    const gateA = new Promise<void>((r) => (finishA = r));
    const gateB = new Promise<void>((r) => (finishB = r));
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => ({ ...baseSettingsView, settings: settingsDoc }) },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: async (c: Call) => {
          writeCount += 1;
          const n = writeCount;
          if (n === 1) {
            await gateA;
            settingsDoc = { ...settingsDoc, ...(c.body as Record<string, unknown>) };
            return { ...baseSettingsView, settings: settingsDoc };
          }
          await gateB;
          return reply(503, { error: { code: "unavailable", message: "core busy on save B" } });
        },
      },
    ]);

    const { router, unmount } = renderApp("/devices?tab=clients");
    await screen.findByRole("table", { name: "Clients" }, T);

    // Submit save A (in flight).
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    await user.click(screen.getByRole("button", { name: "Save default profile" }));
    await waitFor(() => expect(writeCount).toBe(1), T);

    // Navigate away and back while save A is still in flight, then submit competing save B.
    // Save B reserves ownership immediately and queues behind save A in `serialised("settings")`.
    await act(async () => {
      await router.navigate({ to: "/alerts" });
    });
    await act(async () => {
      await router.navigate({ to: "/devices", search: { tab: "clients" } });
    });
    await screen.findByRole("table", { name: "Clients" }, T);
    await user.click(screen.getByRole("combobox", { name: "Default profile" }));
    await user.click(await screen.findByRole("option", { name: "None (refuse)" }));
    await user.click(screen.getByRole("button", { name: "Save default profile" }));
    await waitFor(() => expect(document.querySelector("[data-slot=outcome][data-state=running]")).toHaveTextContent("Saving the default profile…"), T);

    // Save A succeeds 200 -> queued save B runs and fails 503.
    await act(async () => finishA());
    await waitFor(() => expect(writeCount).toBe(2), T);
    await act(async () => finishB());

    expect(await screen.findByText("The default profile was not saved", undefined, T)).toBeInTheDocument();
    // Save A already updated settings to null (matching the draft), so DefaultProfile immediately
    // renders its ConfigRollout region preserving Save A's follow despite Save B's 503 failure.
    const region = await screen.findByRole("region", { name: "The default profile's way to the edges" }, T);
    expect(region).toHaveTextContent("Default profile saved");
    unmount();
  });

  it("preserves a successful clients:list write when a concurrent write on the same follow key fails in either order (forward and reverse)", async () => {
    const T = { timeout: 5_000 };
    const tablet = { name: "tablet", macs: ["aa:bb:cc:dd:ee:01"], source_ips: [], profile: "default", tags: [], position: 0 };
    const lan = { name: "lan", macs: [], source_ips: ["192.168.1.0/24"], profile: null, tags: [], position: 1 };
    for (const order of ["delete-then-order", "order-then-delete"] as const) {
      clearFollows();
      const user = userEvent.setup();
      let deleteStarted = 0;
      let deleteDone = false;
      let orderStarted = 0;
      let finishDelete!: () => void;
      let finishOrder!: () => void;
      const gateDelete = new Promise<void>((r) => (finishDelete = r));
      const gateOrder = new Promise<void>((r) => (finishOrder = r));
      mockApi([
        { method: "GET", path: "/clients", pure: true, body: () => ({ items: deleteDone ? [lan] : [tablet, lan], next_cursor: null }) },
        { method: "GET", path: "/clients/tablet", pure: true, body: tablet },
        {
          method: "DELETE",
          path: "/clients/tablet",
          refuses: true,
          body: async () => {
            deleteStarted += 1;
            await gateDelete;
            deleteDone = true;
            return reply(200, { id: "tablet", entity: null, warnings: [] });
          },
        },
        {
          method: "PUT",
          path: "/clients/order",
          refuses: true,
          body: async () => {
            orderStarted += 1;
            await gateOrder;
            return reply(503, { error: { code: "unavailable", message: "order failed 503" } });
          },
        },
      ]);

      // Start write A (delete client `tablet` -> follows `clients:list`, serialised on `clients:tablet`).
      const { router, unmount } = renderApp("/clients/tablet");
      await screen.findByRole("form", { name: "Edit client" }, T);
      await user.click(screen.getByRole("button", { name: "Delete client" }));
      const dialog = await screen.findByRole("alertdialog", undefined, T);
      await user.click(within(dialog).getByRole("button", { name: "Delete client" }));
      await waitFor(() => expect(deleteStarted).toBe(1), T);

      // Navigate to /devices?tab=clients while delete A is still in flight and start write B
      // (`PUT /clients/order` -> also follows `clients:list`, runs concurrently with delete A).
      await act(async () => {
        await router.navigate({ to: "/devices", search: { tab: "clients" } });
      });
      const table = await screen.findByRole("table", { name: "Clients" }, T);
      await user.click(within(table).getByRole("button", { name: "Move lan up" }));
      await waitFor(() => expect(orderStarted).toBe(1), T);

      const { result: deletionFollow, unmount: unmountFollow } = renderHook(() => useFollow("clients:list"));
      try {
        if (order === "delete-then-order") {
          await act(async () => finishDelete());
          // Wait for both the post-delete table refetch removing `tablet` AND `followEffects`
          // clearing `pendingWrite` on the deletion follow before releasing the failing order request.
          await waitFor(() => {
            expect(within(table).queryByText("tablet")).toBeNull();
            expect(deletionFollow.current).toMatchObject({ what: "Client entry tablet deleted", pendingWrite: false });
          }, T);
          const region = await screen.findByRole("region", { name: "The client list's way to the edges" }, T);
          expect(region).toHaveTextContent("Client entry tablet deleted");
          await act(async () => finishOrder());
          expect(await screen.findByText(/order failed 503/i, undefined, T)).toBeInTheDocument();
        } else {
          await act(async () => finishOrder());
          expect(await screen.findByText(/order failed 503/i, undefined, T)).toBeInTheDocument();
          await act(async () => finishDelete());
          await waitFor(() => {
            expect(within(table).queryByText("tablet")).toBeNull();
            expect(deletionFollow.current).toMatchObject({ what: "Client entry tablet deleted", pendingWrite: false });
          }, T);
        }

        const region = await screen.findByRole("region", { name: "The client list's way to the edges" }, T);
        expect(region).toHaveTextContent("Client entry tablet deleted");
      } finally {
        unmountFollow();
        unmount();
      }
    }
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

  it("handles superseded configurations via config_generation, Core restarts, and Core hold dispositions", () => {
    const f: Follow = {
      ...follow({ e1: "cfg-a" }),
      effects: {
        builds: [],
        config_epoch: "epoch-1",
        config_generation: 10,
        edge_configs: { e1: "cfg-c" },
        edges: ["e1"],
        none: false,
      },
    };
    const edgeStatuses = (
      cfg: Named,
      extra: Pick<EdgeStatusView, "config_epoch" | "config_generation" | "config_held" | "config_held_generation">,
    ): EdgeStatuses => ({
      edges: [edge("e1")],
      statuses: new Map([["e1", { ...status({ config: cfg }), ...extra }]]),
      loading: false,
      unread: [],
      error: null,
    });

    // Pre-save config B (gen 9 < 10) is rejected as still waiting.
    const preSave = configRollout(
      edgeStatuses({ id: "cfg-b", named_at: before, active_at: before }, { config_epoch: "epoch-1", config_generation: 9 }),
      f,
    );
    expect(preSave[0]).toMatchObject({ state: "unconfirmed", published: false });
    expect(rolloutSettled(preSave)).toBe(false);

    // Reused config ID: cached status already names exact `cfg-c`, but from an older generation
    // (gen 8 < 10) before a B -> C revert; MUST stay waiting until gen >= 10 publishes.
    const reusedOlderGen = configRollout(
      edgeStatuses({ id: "cfg-c", named_at: before, active_at: before }, { config_epoch: "epoch-1", config_generation: 8 }),
      f,
    );
    expect(reusedOlderGen[0]).toMatchObject({ state: "unconfirmed", published: false });
    expect(rolloutSettled(reusedOlderGen)).toBe(false);

    // A hold cannot be attributed to a follow without numeric target generation or across epochs.
    const holdPayload = {
      config_epoch: "epoch-1",
      config_generation: 9,
      config_held: { reason: "over_budget" as const, message: "Bundle b doesn't fit." },
      config_held_generation: 10,
    };
    const followNoEffects: Follow = { what: "Default profile saved", since: SAVED, baseline: new Map([["e1", "cfg-b"]]) };
    expect(configRollout(edgeStatuses({ id: "cfg-b", named_at: before, active_at: before }, holdPayload), followNoEffects)[0]).toMatchObject({
      state: "unconfirmed",
      published: false,
    });
    expect(
      configRollout(edgeStatuses({ id: "cfg-b", named_at: before, active_at: before }, { ...holdPayload, config_epoch: "epoch-2" }), f)[0],
    ).toMatchObject({ state: "unconfirmed", published: false });
    expect(
      configRollout(
        edgeStatuses({ id: "cfg-b", named_at: before, active_at: before }, { ...holdPayload, config_held_generation: null }),
        f,
      )[0],
    ).toMatchObject({ state: "unconfirmed", published: false });

    // A stale hold from gen 9 (< 10) must NOT fail a newer save (e.g. raising budgets to clear the hold).
    const staleHold = configRollout(
      edgeStatuses(
        { id: "cfg-b", named_at: before, active_at: before },
        {
          config_epoch: "epoch-1",
          config_generation: 9,
          config_held: { reason: "over_budget", message: "Bundle b doesn't fit." },
          config_held_generation: 9,
        },
      ),
      f,
    );
    expect(staleHold[0]).toMatchObject({ state: "unconfirmed" });

    // A hold evaluated at gen 10 (>= 10) surfaces Core's exact hold message, sets held: true
    // (so Published does not count it as published), and settles the wait as failed.
    const activeHold = configRollout(
      edgeStatuses(
        { id: "cfg-b", named_at: before, active_at: before },
        {
          config_epoch: "epoch-1",
          config_generation: 9,
          config_held: { reason: "over_budget", message: "Bundle b doesn't fit." },
          config_held_generation: 10,
        },
      ),
      f,
    );
    expect(activeHold[0]).toMatchObject({ state: "failed", held: true, published: false, reason: "Bundle b doesn't fit." });
    // A recoverable Core hold stays unsettled so follow polling can confirm recovery once cleared.
    expect(rolloutSettled(activeHold)).toBe(false);
    expect(activeHold.filter((e) => e.published === true)).toHaveLength(0);
    // A Core hold fails the Published stage while keeping Applied waiting (not failed) and rendering a hold label.
    expect(publishedStage(activeHold, 0)).toMatchObject({ id: "published", state: "failed", detail: "To 0 of 1 edge" });
    expect(appliedStage(activeHold)).toMatchObject({ id: "applied", state: "waiting" });
    const applyFailure = { edge: "e2", name: "e2", state: "failed" as const, published: true, reason: "Rejected." };
    expect(rolloutSettled([applyFailure])).toBe(true);
    expect(appliedStage([applyFailure])).toMatchObject({ id: "applied", state: "failed" });
    const rendered = render(<EdgeRolloutList edges={[{ ...activeHold[0]!, link: undefined }, applyFailure]} />);
    expect(within(rendered.container).getByText("Held by core")).toBeInTheDocument();
    expect(within(rendered.container).getByText("Failed to apply")).toBeInTheDocument();
    rendered.unmount();

    // When Core names the exact target for an online edge whose application state is still
    // unconfirmed, the row carries affirmative publication evidence (`published: true`).
    const exactUnconfirmed = configRollout(
      edgeStatuses(
        { id: "cfg-c", named_at: after, active_at: null, state: "unconfirmed", reason: "unknown" },
        { config_epoch: "epoch-1", config_generation: 10 },
      ),
      f,
    );
    expect(exactUnconfirmed[0]).toMatchObject({ state: "unconfirmed", published: true });

    // Later save D (gen 11 >= 10) supersedes C: pending while activating, then settles applied once D applies.
    const supersededPending = configRollout(
      edgeStatuses(
        { id: "cfg-d", named_at: after, active_at: null, state: "pending", reason: "activating" },
        { config_epoch: "epoch-1", config_generation: 11 },
      ),
      f,
    );
    expect(supersededPending[0]).toMatchObject({ state: "pending" });
    expect(rolloutSettled(supersededPending)).toBe(false);

    const supersededApplied = configRollout(
      edgeStatuses({ id: "cfg-d", named_at: after, active_at: after }, { config_epoch: "epoch-1", config_generation: 11 }),
      f,
    );
    expect(supersededApplied[0]).toMatchObject({
      state: "applied",
      reason: "Superseded by a newer configuration.",
    });
    expect(rolloutSettled(supersededApplied)).toBe(true);

    // Later hold E at gen 12 after D already published & applied at gen 11 (>= 10) must NOT taint C as failed.
    const laterHoldAfterDelivery = configRollout(
      edgeStatuses(
        { id: "cfg-d", named_at: after, active_at: after },
        {
          config_epoch: "epoch-1",
          config_generation: 11,
          config_held: { reason: "over_budget", message: "Later save E doesn't fit." },
          config_held_generation: 12,
        },
      ),
      f,
    );
    expect(laterHoldAfterDelivery[0]).toMatchObject({
      state: "applied",
      reason: "Superseded by a newer configuration.",
    });

    // Across a Core restart (`epoch-2`), generations reset: a pre-save restored config (`before`)
    // is still rejected, while a post-save published config (`after`) settles as superseded.
    const restartedPreSave = configRollout(
      edgeStatuses({ id: "cfg-b", named_at: before, active_at: before }, { config_epoch: "epoch-2", config_generation: 1 }),
      f,
    );
    expect(restartedPreSave[0]).toMatchObject({ state: "unconfirmed", published: false });

    // A predecessor config published AFTER follow start (`10:00:00`) at `10:00:01` but BEFORE the
    // write was accepted (`10:00:02`) must NOT settle the follow as superseded after a Core restart.
    const midPredecessor = "2026-11-29T10:00:01Z";
    const writeCommitted = "2026-11-29T10:00:02Z";
    const postCommitSuccessor = "2026-11-29T10:00:03Z";
    const clientReceivedAfterPublish = "2026-11-29T10:00:04Z";
    const fWithCommit: Follow = {
      ...f,
      // Client receipt is strictly after `postCommitSuccessor` so the assertion below proves
      // `targetConfigRelation` trusts Core's `config_committed_at` over browser receipt time.
      acceptedAt: Date.parse(clientReceivedAfterPublish),
      effects: { ...f.effects!, config_committed_at: writeCommitted },
    };
    const restartedMidPredecessor = configRollout(
      edgeStatuses({ id: "cfg-b", named_at: midPredecessor, active_at: midPredecessor }, { config_epoch: "epoch-2", config_generation: 1 }),
      fWithCommit,
    );
    expect(restartedMidPredecessor[0]).toMatchObject({ state: "unconfirmed", published: false });
    // Cached reused target config ID (`cfg-c`) from an earlier epoch published BEFORE the write
    // must NOT confirm the follow until Core republishes `cfg-c` at or after commit time.
    const cachedEarlierEpochMatch = configRollout(
      edgeStatuses({ id: "cfg-c", named_at: midPredecessor, active_at: midPredecessor }, { config_epoch: "epoch-2", config_generation: 1 }),
      fWithCommit,
    );
    expect(cachedEarlierEpochMatch[0]).toMatchObject({ state: "unconfirmed", published: false });
    const postCommitEarlierEpochMatch = configRollout(
      edgeStatuses({ id: "cfg-c", named_at: postCommitSuccessor, active_at: postCommitSuccessor }, { config_epoch: "epoch-2", config_generation: 1 }),
      fWithCommit,
    );
    expect(postCommitEarlierEpochMatch[0]).toMatchObject({ state: "applied", published: true });
    // Even without server `config_committed_at`, client `acceptedAt` rejects the mid-flight predecessor.
    const fAcceptedOnly: Follow = { ...f, acceptedAt: Date.parse(writeCommitted) };
    expect(
      configRollout(
        edgeStatuses({ id: "cfg-b", named_at: midPredecessor, active_at: midPredecessor }, { config_epoch: "epoch-2", config_generation: 1 }),
        fAcceptedOnly,
      )[0],
    ).toMatchObject({ state: "unconfirmed", published: false });
    expect(
      configRollout(
        edgeStatuses({ id: "cfg-d", named_at: postCommitSuccessor, active_at: postCommitSuccessor }, { config_epoch: "epoch-2", config_generation: 1 }),
        fWithCommit,
      )[0],
    ).toMatchObject({ state: "applied", published: true, reason: "Superseded by a newer configuration." });

    const restartedSuperseded = configRollout(
      edgeStatuses({ id: "cfg-d", named_at: after, active_at: after }, { config_epoch: "epoch-2", config_generation: 1 }),
      f,
    );
    expect(restartedSuperseded[0]).toMatchObject({
      state: "applied",
      published: true,
      reason: "Superseded by a newer configuration.",
    });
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

