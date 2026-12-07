// Bundles (DESIGN §9 journeys 3 and 9: add lists to a bundle and follow them to the edges): several
// feeds picked and added together, what the change does said before it is saved, the outcome
// kept on the page, and the change followed.
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { BundleDef, BundleDetail } from "@/api/types";
import { qk } from "@/api/queries";
import { FOLLOW_POLL_MS, clearFollows, endFollow, followEffects, reserveFollow, startFollow, useFollow } from "@/features/rollout/follow";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { jobFrame } from "@/test/events";
import { openSocket, socket } from "@/test/sockets";
import { renderApp } from "@/test/render";
import { builtStage, followBuildState } from "./delivery";
import { buildProgress, type BuildAsk } from "./data";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;

afterEach(() => clearFollows());

function makeAdsBundle(overrides: Rec = {}): Rec {
  return {
    purpose: "block",
    feeds: [{ feed: "manual-block" }],
    hot_max_mib: null,
    id: "b-ads",
    max_shard_keys: 1_000_000,
    name: "Ads",
    ...overrides,
  };
}

function makeAdsStatus(overrides: Rec = {}): Rec {
  const baseStatus = mockApi().fixtures["/bundles/block-common/status"] as Rec;
  return {
    ...baseStatus,
    bundle: "b-ads",
    building: false,
    status: "ok",
    error: null,
    failed_at: null,
    attempt: 1,
    head: "h-old",
    built_at: "2026-11-23T09:00:00Z",
    feed_runs: { "manual-block": 7 },
    edges: {},
    ...overrides,
  };
}

function setupAdsBundle(opts: {
  doc?: Rec;
  status?: Rec;
  putEffects?: Rec | ((doc: Rec, call: Call) => Rec);
  buildRequestId?: string;
  delayFirstStatus?: boolean;
  extraRoutes?: Route[];
}) {
  let bundleDoc: Rec = makeAdsBundle(opts.doc);
  let statusBody: Rec = makeAdsStatus(opts.status);
  let releaseFirstStatus: (() => void) | null = null;
  const firstStatusGate = opts.delayFirstStatus
    ? new Promise<void>((resolve) => {
        releaseFirstStatus = resolve;
      })
    : null;
  let statusReadCount = 0;
  const routes: Route[] = [
    { method: "GET", path: "/bundles/b-ads", pure: true, body: () => bundleDoc },
    {
      method: "PUT",
      path: "/bundles/b-ads",
      body: (c: Call) => {
        bundleDoc = c.body as Rec;
        const effects =
          typeof opts.putEffects === "function"
            ? opts.putEffects(bundleDoc, c)
            : (opts.putEffects ?? { builds: ["b-ads"], build_definitions: { "b-ads": "def-2" }, edges: [], none: false });
        return { id: "b-ads", entity: bundleDoc, warnings: [], effects };
      },
    },
    ...(opts.buildRequestId
      ? [
          {
            method: "POST",
            path: "/bundles/b-ads/build",
            status: 202,
            body: () => {
              statusBody = { ...statusBody, building: true };
              return { queued: true, request_id: opts.buildRequestId };
            },
          } satisfies Route,
        ]
      : []),
    {
      method: "GET",
      path: "/bundles/b-ads/status",
      body: async () => {
        statusReadCount += 1;
        if (firstStatusGate && statusReadCount === 1) await firstStatusGate;
        return { ...statusBody };
      },
    },
    ...(opts.extraRoutes ?? []),
  ];
  const { calls, fetchMock } = core(routes);
  const statusReads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/b-ads/status").length;
  return {
    calls,
    fetchMock,
    statusReads,
    getStatus: () => statusBody,
    setStatus: (patch: Rec) => {
      statusBody = { ...statusBody, ...patch };
    },
    replaceStatus: (next: Rec) => {
      statusBody = next;
    },
    releaseFirstStatus: () => releaseFirstStatus?.(),
  };
}

async function saveBundleNameToOverview(
  user: ReturnType<typeof userEvent.setup>,
  calls: Call[],
  name: string,
  expectedMutations = 1,
) {
  await user.click(screen.getByRole("tab", { name: "Settings" }));
  const nameInput = await screen.findByLabelText("Name", undefined, T);
  await user.clear(nameInput);
  await user.type(nameInput, name);
  await user.click(screen.getByRole("button", { name: "Save bundle" }));
  await waitFor(() => expect(mutations(calls)).toHaveLength(expectedMutations), T);
  await user.click(screen.getByRole("tab", { name: "Overview" }));
}

async function saveManualFeedTierToOverview(
  user: ReturnType<typeof userEvent.setup>,
  calls: Call[],
  tierOption: "On disk" | "In memory",
  expectedMutations = 1,
) {
  await screen.findByRole("form", { name: "Edit bundle" }, T);
  await user.click(screen.getByLabelText("Where manual-block's entries live on an edge"));
  await user.click(await screen.findByRole("option", { name: tierOption }, T));
  await user.click(screen.getByRole("button", { name: "Save bundle" }));
  await waitFor(() => expect(mutations(calls)).toHaveLength(expectedMutations), T);
  await user.click(screen.getByRole("tab", { name: "Overview" }));
}

async function emitBuildEndAndWaitRead(
  statusReads: () => number,
  payload: { ms: number; outcome: "ok" | "failed" },
) {
  const before = statusReads();
  act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", payload)));
  await waitFor(() => expect(statusReads()).toBeGreaterThan(before), T);
}

async function assertPollingStopped(statusReads: () => number) {
  const settledReads = statusReads();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
  });
  expect(statusReads()).toBe(settledReads);
}

function core(extra: Route[] = []) {
  let bundle: Rec = { purpose: "block", feeds: [{ feed: "manual-block" }], hot_max_mib: null, id: "b-ads", max_shard_keys: 1_000_000, name: "Ads" };
  const base = mockApi().fixtures;
  const feeds = (base["/feeds"] as { items: Rec[] }).items;
  const profiles = (base["/profiles"] as { items: Rec[] }).items;
  const status = base["/bundles/block-common/status"] as Rec;
  const more = [
    { ...feeds[0], id: "oisd-small", name: "OISD small", provider: "oisd" },
    { ...feeds[0], id: "hagezi-light", name: "Hagezi light", provider: "hagezi" },
    { ...feeds[0], id: "hagezi-pro", name: "Hagezi pro", provider: "hagezi" },
  ];
  return mockApi([
    ...extra,
    { method: "GET", path: "/bundles", pure: true, body: () => ({ items: [bundle], next_cursor: null }) },
    { method: "GET", path: "/bundles/b-ads", pure: true, body: () => bundle },
    {
      method: "PUT",
      path: "/bundles/b-ads",
      body: (c: Call) => {
        bundle = c.body as Rec;
        return { id: "b-ads", entity: bundle, warnings: [] };
      },
    },
    { path: "/bundles/b-ads/status", body: { ...status, bundle: "b-ads", feed_runs: { "manual-block": 7 } } },
    { path: "/bundles/b-ads/versions", body: base["/bundles/block-common/versions"] },
    { path: "/bundles/b-ads/safety-findings", body: base["/bundles/block-common/safety-findings"] },
    { path: "/feeds", body: { items: [...feeds, ...more], next_cursor: null } },
    { path: "/profiles", body: { items: profiles.map((p) => (p.id === "default" ? { ...p, block: ["block-common", "b-ads"] } : p)), next_cursor: null } },
  ]);
}

describe("adding feeds to a bundle", () => {
  it("adds several picked feeds together, says what the change does before saving, and follows it after", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/bundles/b-ads");
    const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
    // Nothing is selected: no bulk bar.
    expect(screen.queryByRole("region", { name: "Selected rows" })).toBeNull();
    await user.click(within(candidates).getByRole("checkbox", { name: "Select OISD small" }));
    await user.click(within(candidates).getByRole("checkbox", { name: "Select Hagezi light" }));
    const bar = screen.getByRole("region", { name: "Selected rows" });
    expect(bar).toHaveTextContent("2 selected");
    await user.click(within(bar).getByRole("button", { name: "Add 2 feeds" }));

    // Staged, not saved: both are in the bundle's table as additions, and out of the candidates.
    const table = screen.getByRole("table", { name: "Bundle feeds" });
    expect(within(table).getAllByText("Will be added")).toHaveLength(2);
    expect(within(screen.getByRole("table", { name: "Feeds that can be added" })).queryByRole("link", { name: "OISD small" })).toBeNull();
    expect(screen.queryByRole("region", { name: "Selected rows" })).toBeNull();
    expect(mutations(calls)).toHaveLength(0);

    // What it does, before saving: who is reached, and that edges keep the current version until the new one is applied.
    const impact = document.querySelector<HTMLElement>("[data-slot=impact]")!;
    expect(impact).toHaveTextContent("What this change does");
    expect(impact).toHaveTextContent("Names listed by OISD small, Hagezi light become blocked for the profiles that use this bundle.");
    await waitFor(() => expect(impact).toHaveTextContent(/Used by default, which \d+ seen devices? gets?\./), T);
    expect(impact).toHaveTextContent("Edges keep the current version until the new one is built, published and applied");

    // One of them is taken back before saving.
    await user.click(within(table).getByRole("button", { name: "Undo the change to Hagezi light" }));
    expect(within(table).getAllByText("Will be added")).toHaveLength(1);
    await user.click(within(screen.getByRole("table", { name: "Feeds that can be added" })).getByRole("button", { name: "Add Hagezi pro" }));

    await user.click(screen.getByRole("button", { name: "Save feeds" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/bundles/b-ads", body: { id: "b-ads", feeds: [{ feed: "manual-block" }, { feed: "oisd-small" }, { feed: "hagezi-pro" }] } });
    // The outcome stays on the page, not in a toast that is gone in a second.
    const outcome = await waitFor(() => {
      const el = document.querySelector<HTMLElement>("[data-slot=outcome][data-state=done]");
      expect(el).not.toBeNull();
      return el!;
    }, T);
    expect(outcome).toHaveTextContent("Feeds saved. The bundle is being rebuilt; its way to the edges is shown above.");
    expect(document.querySelector("[data-slot=impact]")).toBeNull();
    // The delivery chain says the saved feeds are not built yet, and the change is followed.
    await waitFor(() => expect(within(screen.getByRole("list", { name: "Delivery to edges" })).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);
    const chain = screen.getByRole("list", { name: "Delivery to edges" });
    expect(within(chain).getByText("The saved feeds are not in a built version yet")).toBeInTheDocument();
    expect(within(chain).getByText("Applied").closest("li")).toHaveAttribute("data-state", "waiting");
    expect(renderHook(() => useFollow("bundle:b-ads")).result.current).toMatchObject({ what: "Feeds saved" });
  });

  it("keeps a refused save on the page with core's reasons, and the staged change with it", async () => {
    const user = userEvent.setup();
    const refusal = { error: { code: "validation_failed", message: "the bundle is not valid", issues: [{ severity: "error", code: "feed_disabled", message: "feed oisd-small is disabled", field: "feeds" }] } };
    const { calls } = core([{ method: "PUT", path: "/bundles/b-ads", refuses: true, body: () => reply(422, refusal) }]);
    renderApp("/bundles/b-ads");
    const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
    await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
    await user.click(screen.getByRole("button", { name: "Save feeds" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    const failed = await screen.findByRole("alert", undefined, T);
    expect(failed).toHaveAttribute("data-slot", "outcome");
    expect(failed).toHaveTextContent("The feeds were not saved");
    expect(failed).toHaveTextContent("feed oisd-small is disabled");
    // Still staged, still unsaved: nothing is followed.
    expect(within(screen.getByRole("table", { name: "Bundle feeds" })).getByText("Will be added")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save feeds" })).toBeEnabled();
    expect(renderHook(() => useFollow("bundle:b-ads")).result.current).toBeNull();
    // It stays until dismissed.
    await user.click(within(failed).getByRole("button", { name: "Dismiss" }));
    expect(document.querySelector("[data-slot=outcome]")).toBeNull();
  });

  it("removes a feed only on Save, and says what stops", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/bundles/b-ads");
    const table = await screen.findByRole("table", { name: "Bundle feeds" }, T);
    await user.click(await within(table).findByRole("button", { name: "Remove Manual block" }, T));
    expect(within(table).getByText("Will be removed")).toBeInTheDocument();
    expect(document.querySelector("[data-slot=impact]")).toHaveTextContent("Names listed only by Manual block stop being blocked by this bundle.");
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(within(table).queryByText("Will be removed")).toBeNull();
    expect(document.querySelector("[data-slot=impact]")).toBeNull();
  });

  it("shows a feed named like an Object.prototype property as not yet built when feed_runs is empty", async () => {
    const base = mockApi().fixtures;
    const feeds = (base["/feeds"] as { items: Rec[] }).items;
    const status = base["/bundles/block-common/status"] as Rec;
    const bundle: Rec = { purpose: "block", feeds: [{ feed: "constructor" }], hot_max_mib: null, id: "b-proto", max_shard_keys: 1_000_000, name: "Proto" };
    const protoFeed: Rec = { ...feeds[0], id: "constructor", name: "Constructor feed" };
    core([
      { method: "GET", path: "/bundles", pure: true, body: () => ({ items: [bundle], next_cursor: null }) },
      { method: "GET", path: "/bundles/b-proto", pure: true, body: () => bundle },
      { path: "/bundles/b-proto/status", body: { ...status, bundle: "b-proto", feed_runs: {} } },
      { path: "/bundles/b-proto/versions", body: base["/bundles/block-common/versions"] },
      { path: "/bundles/b-proto/safety-findings", body: base["/bundles/block-common/safety-findings"] },
      { path: "/feeds", body: { items: [...feeds, protoFeed], next_cursor: null } },
    ]);
    renderApp("/bundles/b-proto");
    const table = await screen.findByRole("table", { name: "Bundle feeds" }, T);
    await waitFor(() => expect(within(table).getByText("Not in a built version yet")).toBeInTheDocument(), T);
    expect(within(table).queryByText("Built with its current content")).toBeNull();
  });

  it("keeps following and polling newly saved feeds after a previous build failed until the replacement build succeeds and reaches edges", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup();
      const base = mockApi().fixtures;
      const baseStatus = base["/bundles/block-common/status"] as Rec;
      const edgeId = "e-cacc845b";
      const edgeItem = (published: string, applied: string | null) => ({
        kind: "bundle",
        target: "b-ads",
        published,
        published_at: "2026-11-23T09:00:00Z",
        applied,
        applied_at: applied ? "2026-11-23T09:00:00Z" : null,
        state: applied === published ? "applied" : "pending",
        reason: applied === published ? null : "activating",
        detail: null,
        mixed: false,
      });
      let statusBody: Rec = {
        ...baseStatus,
        bundle: "b-ads",
        building: false,
        status: "failed",
        error: "out of memory",
        head: "h-old",
        built_at: "2026-11-23T09:00:00Z",
        feed_runs: { "manual-block": 7 },
        edges: { [edgeId]: edgeItem("h-old", "h-old") },
      };
      const { calls } = core([{ method: "GET", path: "/bundles/b-ads/status", body: () => statusBody }]);
      renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);

      const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
      await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
      await user.click(screen.getByRole("button", { name: "Save feeds" }));
      await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);

      // Previous build failed and replacement has not started yet: Built waits instead of settling on the old failure.
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);
      expect(within(chain()).getByText("The saved feeds are not in a built version yet")).toBeInTheDocument();

      const statusReads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/b-ads/status").length;
      const afterSave = statusReads();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      await waitFor(() => expect(statusReads()).toBeGreaterThan(afterSave), T);

      // Replacement build starts.
      statusBody = { ...statusBody, building: true };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "active"), T);

      // Replacement build succeeds with a new head; edge still runs the previous head, so polling continues.
      statusBody = {
        ...statusBody,
        building: false,
        status: "ok",
        error: null,
        head: "h-new",
        built_at: "2026-11-23T11:00:00Z",
        feed_runs: { "manual-block": 7, "oisd-small": 2 },
        edges: { [edgeId]: edgeItem("h-old", "h-old") },
      };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
      expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "waiting");

      // Core publishes and the edge applies the new head: rollout settles and polling stops.
      statusBody = { ...statusBody, edges: { [edgeId]: edgeItem("h-new", "h-new") } };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      await waitFor(() => expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done"), T);
      await assertPollingStopped(statusReads);
    } finally {
      vi.useRealTimers();
    }
  });

  it("follows a replacement build after a previous failure through to its own failure and then stops polling", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup();
      let statusBody: Rec = makeAdsStatus({ status: "failed", error: "out of memory", attempt: undefined });
      const { calls } = core([{ method: "GET", path: "/bundles/b-ads/status", body: () => statusBody }]);
      renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);

      const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
      await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
      await user.click(screen.getByRole("button", { name: "Save feeds" }));
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

      // Replacement build starts, then fails with the same error and unchanged feed_runs.
      statusBody = { ...statusBody, building: true };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "active"), T);

      statusBody = { ...statusBody, building: false, status: "failed", error: "out of memory" };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);

      const statusReads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/b-ads/status").length;
      const settledReads = statusReads();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      expect(statusReads()).toBe(settledReads);
    } finally {
      vi.useRealTimers();
    }
  });

  it("distinguishes a previous failure from a newly requested build in builtStage and followBuildState", () => {
    const bundle = { id: "b-ads", purpose: "block", feeds: [{ feed: "manual-block" }, { feed: "oisd-small" }] } as BundleDef;
    const failedPrev = {
      bundle: "b-ads",
      purpose: "block",
      building: false,
      status: "failed",
      error: "out of memory",
      head: "h-old",
      built_at: "2026-11-23T09:00:00Z",
      feed_runs: { "manual-block": 7 },
      edges: {},
      shards: [],
      ip_shards: [],
      safety_checks: [],
      open_alerts: 0,
    } as unknown as BundleDetail;

    // Without a followed change or requested build, a failed status stays failed even with unbuilt feeds.
    expect(builtStage(bundle, failedPrev)).toMatchObject({ state: "failed" });

    // A queued Build now request does not treat the prior failure as the requested build's outcome.
    const queuedState = followBuildState({
      id: "b-ads",
      bundle: { ...bundle, feeds: [{ feed: "manual-block" }] },
      d: failedPrev,
      follow: null,
      baseline: null,
      fromPreSave: false,
      sawBuilding: false,
      buildingSeenAt: 0,
      report: undefined,
      build: { ask: { at: 1000, answered: null }, progress: { state: "queued" } },
    });
    expect(queuedState).toEqual({ waiting: true });
    expect(builtStage({ ...bundle, feeds: [{ feed: "manual-block" }] }, failedPrev, queuedState)).toEqual({
      id: "built",
      state: "waiting",
      detail: "Waiting for the new build",
    });

    // A WebSocket end report with outcome "failed" marks the followed build failed immediately.
    const failedByEvent = followBuildState({
      id: "b-ads",
      bundle,
      d: failedPrev,
      follow: { id: 1, what: "Feeds saved", since: 1000 },
      baseline: { status: "failed", head: "h-old", builtAt: "2026-11-23T09:00:00Z", error: "out of memory", building: false, feedRuns: { "manual-block": 7 }, readAt: 0 },
      fromPreSave: true,
      sawBuilding: false,
      buildingSeenAt: 0,
      report: { job: "bundle_build:b-ads", kind: "bundle_build", target: "b-ads", phase: "end", outcome: "failed", ms: 200, seen: 5 } as never,
    });
    expect(failedByEvent).toEqual({ waiting: false, failed: true });
    expect(builtStage(bundle, failedPrev, failedByEvent)).toMatchObject({ state: "failed" });

    // A followed settings change (same feed list) waits after a previous ok build until head/built_at/runs change,
    // and settles on failure if the replacement build fails even without observing building: true.
    const sameFeeds = { ...bundle, feeds: [{ feed: "manual-block" }] } as BundleDef;
    const okPrev = { ...failedPrev, status: "ok", error: null } as unknown as BundleDetail;
    const okBaseline = { status: "ok", head: "h-old", builtAt: "2026-11-23T09:00:00Z", error: null, building: false, feedRuns: { "manual-block": 7 }, readAt: 0 };
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: okPrev,
        follow: { id: 2, what: "Bundle saved", since: 2000 },
        baseline: okBaseline,
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      }),
    ).toEqual({ waiting: true });
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: { ...okPrev, status: "failed", error: "too big" },
        follow: { id: 2, what: "Bundle saved", since: 2000 },
        baseline: okBaseline,
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      }),
    ).toEqual({ waiting: false, failed: true });

    // A delayed prior scheduler end/ok with unchanged baseline must NOT settle a newer saved config
    // even when core revision hashes/attempt counts are absent.
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: okPrev,
        follow: { id: 3, what: "Bundle saved", since: 3000 },
        baseline: okBaseline,
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: { job: "bundle_build:b-ads", kind: "bundle_build", target: "b-ads", phase: "end", outcome: "ok", ms: 200, seen: 5 } as never,
      }),
    ).toEqual({ waiting: true });

    // An overlapping earlier build that finished with a different definition hash than this write's
    // `effects.build_definitions` cannot settle the follow even if head/built_at/attempt advanced.
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: {
          ...okPrev,
          head: "h-prior-overlap",
          built_at: "2026-11-23T10:00:00Z",
          attempt: 2,
          built_definition_hash: "def-1",
          attempt_definition_hash: "def-1",
        },
        follow: {
          id: 4,
          what: "Bundle saved",
          since: 4000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "def-2" }, edges: [], none: false },
        },
        baseline: { ...okBaseline, attempt: 1, builtDefinitionHash: "def-1", attemptDefinitionHash: "def-1" },
        fromPreSave: true,
        sawBuilding: true,
        buildingSeenAt: 0,
        report: { job: "bundle_build:b-ads", kind: "bundle_build", target: "b-ads", phase: "end", outcome: "ok", ms: 200, seen: 5 } as never,
      }),
    ).toEqual({ waiting: true });

    // A superseding later edit with the same feed IDs committing a newer definition hash ("def-3")
    // must NOT settle a follow bound to this write's "def-2".
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: {
          ...okPrev,
          head: "h-v3",
          built_at: "2026-11-23T11:00:00Z",
          attempt: 3,
          built_definition_hash: "def-3",
          attempt_definition_hash: "def-3",
        },
        follow: {
          id: 4,
          what: "Bundle saved",
          since: 4000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "def-2" }, edges: [], none: false },
        },
        baseline: { ...okBaseline, attempt: 1, builtDefinitionHash: "def-1", attemptDefinitionHash: "def-1" },
        fromPreSave: true,
        sawBuilding: true,
        buildingSeenAt: 0,
        report: { job: "bundle_build:b-ads", kind: "bundle_build", target: "b-ads", phase: "end", outcome: "ok", ms: 200, seen: 6 } as never,
      }),
    ).toEqual({ waiting: true });

    // A replacement failing identically after a core restart (failed_at changed) settles once hashes match.
    expect(
      followBuildState({
        id: "b-ads",
        bundle,
        d: {
          ...failedPrev,
          attempt: 1,
          failed_at: "2026-11-23T10:05:00.000000Z",
          attempt_definition_hash: "def-2",
        },
        follow: {
          id: 5,
          what: "Feeds saved",
          since: 5000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "def-2" }, edges: [], none: false },
        },
        baseline: {
          status: "failed",
          head: "h-old",
          builtAt: "2026-11-23T09:00:00Z",
          error: "out of memory",
          failedAt: "2026-11-23T09:00:00.000000Z",
          building: false,
          attempt: 1,
          attemptDefinitionHash: "def-1",
          feedRuns: { "manual-block": 7 },
          readAt: 0,
        },
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      }),
    ).toEqual({ waiting: false, failed: true });

    // A first-build failure on a newly created bundle settles immediately even without a pre-save baseline.
    expect(
      followBuildState({
        id: "b-new",
        bundle: { id: "b-new", purpose: "block", feeds: [] },
        d: {
          ...failedPrev,
          bundle: "b-new",
          head: null,
          built_at: null,
          attempt: 1,
          built_definition_hash: null,
          attempt_definition_hash: "def-new",
          feed_runs: {},
        },
        follow: {
          id: 6,
          what: "Bundle created",
          since: 6000,
          effects: { builds: ["b-new"], build_definitions: { "b-new": "def-new" }, edges: [], none: false },
        },
        baseline: null,
        fromPreSave: false,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      }),
    ).toEqual({ waiting: false, failed: true });

    // A failed explicit Build now whose later automatic retry succeeded on a held effective tier
    // (`eff-hot`) still falls through to the active follow and waits for `saved-cold-split`.
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: {
          ...okPrev,
          incarnation: "42",
          attempt: 3,
          head: "h-eff-hot",
          built_at: "2026-11-23T10:05:00Z",
          built_definition_hash: "eff-hot",
          attempt_definition_hash: "eff-hot",
          attempt_saved_definition_hash: "saved-cold-split",
          request_outcomes: [{ incarnation: "42", from_seq: 1, to_seq: 1, attempt: 2, outcome: "failed", duration_ms: 400 }],
        },
        follow: {
          id: 7,
          what: "Bundle saved",
          since: 7000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-cold-split" }, edges: [], none: false },
        },
        baseline: { ...okBaseline, attempt: 1, builtDefinitionHash: "eff-hot", attemptDefinitionHash: "eff-hot" },
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
        build: {
          ask: { at: 7500, answered: 1, requestId: "42:1", settled: { state: "failed", ms: 400 } },
          progress: { state: "failed", ms: 400 },
        },
      }),
    ).toEqual({ waiting: true });

    // The attempt belongs to B even when a tier hold still uses A's effective definition.
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: {
          ...failedPrev,
          incarnation: "42",
          attempt: 4,
          attempt_definition_hash: "saved-def-A",
          attempt_saved_definition_hash: "def-B",
          request_outcomes: [{ incarnation: "42", from_seq: 2, to_seq: 2, attempt: 4, outcome: "failed", duration_ms: 300 }],
        },
        follow: {
          id: 8,
          what: "Bundle saved",
          since: 8000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-def-A" }, edges: [], none: false },
        },
        baseline: { ...okBaseline, attempt: 1, builtDefinitionHash: "def-0", attemptDefinitionHash: "def-0" },
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
        build: {
          ask: { at: 8500, answered: 2, requestId: "42:2", settled: { state: "failed", ms: 300 } },
          progress: { state: "failed", ms: 300 },
        },
      }),
    ).toEqual({ waiting: true });

    // A latched Build now failure stays in the Build now banner, but MUST NOT override current
    // refreshed delivery (`Built`) after bundle replacement (different incarnation)...
    const retiredAsk: BuildAsk = { at: 9000, answered: 3, requestId: "11:1", settled: { state: "failed", ms: 10 } };
    const replacementOk: BundleDetail = {
      ...okPrev,
      incarnation: "22",
      attempt: 1,
      head: "h-replacement",
      built_at: "2026-11-23T11:00:00Z",
      built_definition_hash: "replacement",
      attempt_definition_hash: "replacement",
      attempt_saved_definition_hash: "replacement",
      request_outcomes: [],
    };
    const retiredProg = buildProgress(retiredAsk, undefined, replacementOk);
    expect(retiredProg).toEqual({ state: "failed", ms: 10 });
    expect(
      builtStage(
        sameFeeds,
        replacementOk,
        followBuildState({
          id: "b-ads",
          bundle: sameFeeds,
          d: replacementOk,
          follow: null,
          baseline: okBaseline,
          fromPreSave: true,
          sawBuilding: false,
          buildingSeenAt: 0,
          report: undefined,
          build: { ask: retiredAsk, progress: retiredProg },
        }),
      ).state,
    ).toBe("done");

    // ...or after retention eviction (64 newer builds aged out seq 1 while current status recovered ok).
    const evictedOk: BundleDetail = {
      ...okPrev,
      incarnation: "11",
      attempt: 66,
      head: "h-recovered",
      built_at: "2026-11-23T11:10:00Z",
      built_definition_hash: "saved-def-A",
      attempt_definition_hash: "saved-def-A",
      attempt_saved_definition_hash: "saved-def-A",
      request_outcomes: Array.from({ length: 64 }, (_, i) => ({
        incarnation: "11",
        from_seq: i + 2,
        to_seq: i + 2,
        attempt: i + 3,
        outcome: "ok",
        duration_ms: 100,
      })),
    };
    const evictedProg = buildProgress(retiredAsk, undefined, evictedOk);
    expect(evictedProg).toEqual({ state: "failed", ms: 10 });
    expect(
      builtStage(
        sameFeeds,
        evictedOk,
        followBuildState({
          id: "b-ads",
          bundle: sameFeeds,
          d: evictedOk,
          follow: {
            id: 9,
            what: "Bundle saved",
            since: 8000,
            effects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-def-A" }, edges: [], none: false },
          },
          baseline: { ...okBaseline, attempt: 1, builtDefinitionHash: "old", attemptDefinitionHash: "old" },
          fromPreSave: true,
          sawBuilding: false,
          buildingSeenAt: 0,
          report: undefined,
          build: { ask: retiredAsk, progress: evictedProg },
        }),
      ).state,
    ).toBe("done");

    // Finding (3): unchanged pre-save failure under a tier hold MUST NOT settle a new follow
    // (both when baseline captured `attemptSavedDefinitionHash` and when an older baseline only has
    // `attemptDefinitionHash` / `attempt`), whereas a fresh re-failure (`attempt` advanced) does.
    const heldPreSaveFailed: BundleDetail = {
      ...failedPrev,
      attempt: 2,
      attempt_definition_hash: "eff-A",
      attempt_saved_definition_hash: "saved-B",
      failed_at: "2026-11-23T10:02:00Z",
    };
    const checkHeldFail = (
      id: number,
      d: BundleDetail,
      baselineOverrides: Partial<NonNullable<Parameters<typeof followBuildState>[0]["baseline"]>> = {},
    ) =>
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d,
        follow: {
          id,
          what: "Bundle saved",
          since: id * 1_000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-B" }, edges: [], none: false },
        },
        baseline: {
          status: "failed",
          head: failedPrev.head ?? null,
          builtAt: failedPrev.built_at ?? null,
          error: failedPrev.error ?? null,
          failedAt: "2026-11-23T10:02:00Z",
          building: false,
          attempt: 2,
          attemptDefinitionHash: "eff-A",
          attemptSavedDefinitionHash: "saved-B",
          feedRuns: { "manual-block": 7 },
          readAt: 0,
          ...baselineOverrides,
        },
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      });

    expect(checkHeldFail(10, heldPreSaveFailed)).toEqual({ waiting: true });

    // Even if a hand-crafted baseline omitted `attempt` and `attemptSavedDefinitionHash`, an
    // unchanged pre-save failure under a tier hold (`attempt_definition_hash === "eff-A"`) waits.
    expect(
      checkHeldFail(11, { ...heldPreSaveFailed, attempt: undefined }, { attempt: null, attemptSavedDefinitionHash: undefined }),
    ).toEqual({ waiting: true });

    // A fresh attempt (`attempt: 3 > 2`) failing for saved B under held effective A DOES settle failed.
    expect(checkHeldFail(12, { ...heldPreSaveFailed, attempt: 3 })).toEqual({ waiting: false, failed: true });

    // Finding (3): a successful build from saved B on held effective tier A (`built_definition_hash: "A"`,
    // `attempt_definition_hash: "A"`, `attempt_saved_definition_hash: "B"`) MUST NOT complete a follow for A.
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: {
          ...okPrev,
          attempt: 3,
          head: "h-from-B",
          built_at: "2026-11-23T11:20:00Z",
          built_definition_hash: "saved-def-A",
          attempt_definition_hash: "saved-def-A",
          attempt_saved_definition_hash: "saved-def-B",
        },
        follow: {
          id: 13,
          what: "Bundle saved",
          since: 13_000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-def-A" }, edges: [], none: false },
        },
        baseline: { ...okBaseline, attempt: 1, builtDefinitionHash: "old", attemptDefinitionHash: "old" },
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      }),
    ).toEqual({ waiting: true });

    // Historical fallback (older server omitting `attempt_saved_definition_hash`): stays waiting on
    // unchanged `sameAttempt`, and completes once a fresh attempt succeeds with matching built hash.
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: {
          ...okPrev,
          attempt: 1,
          built_definition_hash: "saved-def-A",
          attempt_definition_hash: "saved-def-A",
          attempt_saved_definition_hash: null,
        },
        follow: {
          id: 14,
          what: "Bundle saved",
          since: 14_000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-def-A" }, edges: [], none: false },
        },
        baseline: { ...okBaseline, attempt: 1, builtDefinitionHash: "saved-def-A", attemptDefinitionHash: "saved-def-A" },
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      }),
    ).toEqual({ waiting: true });
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: {
          ...okPrev,
          attempt: 2,
          head: "h-fresh-A",
          built_at: "2026-11-23T11:25:00Z",
          built_definition_hash: "saved-def-A",
          attempt_definition_hash: "saved-def-A",
          attempt_saved_definition_hash: null,
        },
        follow: {
          id: 15,
          what: "Bundle saved",
          since: 15_000,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-def-A" }, edges: [], none: false },
        },
        baseline: { ...okBaseline, attempt: 1, builtDefinitionHash: "saved-def-A", attemptDefinitionHash: "saved-def-A" },
        fromPreSave: true,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      }),
    ).toEqual({ waiting: false });
  });

  it("refetches status on scheduler end/ok and reports compiler failure in BundleDelivery", async () => {
    const user = userEvent.setup();
    const env = setupAdsBundle({
      status: { built_definition_hash: "def-1", attempt_definition_hash: "def-1" },
      putEffects: { builds: ["b-ads"], build_definitions: { "b-ads": "def-2" }, edges: [], none: false },
    });
    let holdPostEnd = false;
    let postEndStarted = false;
    let releasePostEnd!: () => void;
    const postEndGate = new Promise<void>((r) => (releasePostEnd = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (holdPostEnd && req.method === "GET" && new URL(req.url).pathname.endsWith("/bundles/b-ads/status")) {
        postEndStarted = true;
        await postEndGate;
      }
      return env.fetchMock(req);
    });
    try {
      renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
      openSocket();

      const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
      await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
      await user.click(screen.getByRole("button", { name: "Save feeds" }));
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

      env.setStatus({ building: true });
      act(() => socket().emit(jobFrame("bundle_build", "b-ads", "start")));
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "active"), T);

      // Compiler failed and persisted status="failed", then BuildJob returned Ok(Step::Done) so scheduler emitted end/ok.
      env.setStatus({
        building: false,
        status: "failed",
        error: "budget exceeded",
        failed_at: "2026-11-23T10:00:00.000000Z",
        attempt: 2,
        attempt_definition_hash: "def-2",
      });
      // Block follow-poll intervals while verifying the scheduler `end/ok` event itself triggers the refetch.
      const realSetInterval = window.setInterval.bind(window);
      const intervalSpy = vi.spyOn(window, "setInterval").mockImplementation(((fn: TimerHandler, ms?: number, ...args: unknown[]) => {
        if (ms === FOLLOW_POLL_MS) return 0 as unknown as number;
        return realSetInterval(fn, ms, ...args);
      }) as typeof window.setInterval);
      try {
        holdPostEnd = true;
        act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 700, outcome: "ok" })));
        await waitFor(() => expect(postEndStarted).toBe(true), { timeout: 2_000 });
        expect(within(chain()).getByText("Built").closest("li")).not.toHaveAttribute("data-state", "done");

        await act(async () => releasePostEnd());
        await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);
        expect(screen.getByText("budget exceeded")).toBeInTheDocument();
      } finally {
        intervalSpy.mockRestore();
      }
    } finally {
      vi.stubGlobal("fetch", env.fetchMock);
    }
  });

  it("does not let a delayed prior scheduler end/ok settle a newer saved bundle config with unchanged baseline", async () => {
    const user = userEvent.setup();
    const env = setupAdsBundle({
      status: { built_definition_hash: "def-1", attempt_definition_hash: "def-1" },
      putEffects: { builds: ["b-ads"], build_definitions: { "b-ads": "def-2" }, edges: [], none: false },
    });
    renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    openSocket();

    // Edit bundle settings (same feed list) and save.
    await saveBundleNameToOverview(user, env.calls, "Ads and trackers updated");
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

    // Delayed prior end/ok arrives while core still reports the pre-save build (attempt 1, def-1).
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 300, outcome: "ok" });
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

    // Once the newer definition's build actually finishes, delivery settles.
    env.setStatus({
      building: false,
      status: "ok",
      attempt: 2,
      head: "h-new",
      built_at: "2026-11-23T11:00:00Z",
      built_definition_hash: "def-2",
      attempt_definition_hash: "def-2",
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 500, outcome: "ok" })));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  });

  it("does not let a superseding build with the same feed list settle an earlier followed save", async () => {
    const user = userEvent.setup();
    const env = setupAdsBundle({
      status: { built_definition_hash: "def-0", attempt_definition_hash: "def-0", head: "h-v0" },
      putEffects: { builds: ["b-ads"], build_definitions: { "b-ads": "def-v1" }, edges: [], none: false },
    });
    const { queryClient } = renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    openSocket();

    await saveBundleNameToOverview(user, env.calls, "Ads v1");
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

    // Another writer supersedes with V2 (same feed list!) and core builds def-v2 instead of def-v1:
    // this follow is bound to def-v1 from its own Outcome.effects.build_definitions, so def-v2 must not settle it.
    env.setStatus({
      building: false,
      status: "ok",
      attempt: 2,
      head: "h-v2",
      built_at: "2026-11-23T11:00:00Z",
      built_definition_hash: "def-v2",
      attempt_definition_hash: "def-v2",
    });
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 400, outcome: "ok" });
    await waitFor(
      () => expect(queryClient.getQueryData<BundleDetail>(qk.bundle("b-ads", "status"))?.built_definition_hash).toBe("def-v2"),
      T,
    );
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");
  });

  it("reports a newly created bundle's first-build failure recorded before navigation instead of treating it as its own baseline", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup();
      const base = mockApi().fixtures;
      const baseStatus = base["/bundles/block-common/status"] as Rec;
      let created: Rec | null = null;
      const { calls } = core([
        {
          method: "POST",
          path: "/bundles",
          status: 201,
          body: (c: Call) => {
            created = c.body as Rec;
            const id = typeof created.id === "string" ? created.id : "new-broken";
            return {
              id,
              entity: created,
              warnings: [],
              effects: { builds: [id], build_definitions: { [id]: "def-new" }, edges: [], none: false },
            };
          },
        },
        { method: "GET", path: "/bundles/new-broken", pure: true, body: () => created ?? reply(404, { error: { code: "not_found", message: "missing" } }) },
        {
          method: "GET",
          path: "/bundles/new-broken/status",
          body: () => ({
            ...baseStatus,
            bundle: "new-broken",
            building: false,
            status: "failed",
            error: "bad rule",
            failed_at: "2026-11-23T10:00:00.000000Z",
            attempt: 1,
            head: null,
            built_at: null,
            built_definition_hash: null,
            attempt_definition_hash: "def-new",
            feed_runs: {},
            edges: {},
          }),
        },
        { path: "/bundles/new-broken/versions", body: { items: [], next_cursor: null } },
        { path: "/bundles/new-broken/safety-findings", body: base["/bundles/block-common/safety-findings"] },
      ]);
      renderApp("/new/bundle");
      const nameInput = await screen.findByLabelText("Name", undefined, T);
      await user.type(nameInput, "New broken");
      await user.click(screen.getByRole("button", { name: "Create bundle" }));
      await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);

      // First status read after navigation already shows the first-build failure: Built reports failed and polling stops.
      const chain = await screen.findByRole("list", { name: "Delivery to edges" }, T);
      await waitFor(() => expect(within(chain).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);
      expect(screen.getByText("bad rule")).toBeInTheDocument();

      const statusReads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/new-broken/status").length;
      await assertPollingStopped(statusReads);
    } finally {
      vi.useRealTimers();
    }
  });

  it("distinguishes an identical replacement failure between polls with the socket closed via attempt and definition hash", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup();
      const frozenFailedAt = "2026-11-23T09:00:00.000000Z";
      // Socket intentionally never opened (closed socket / polling-only path).
      const env = setupAdsBundle({
        status: {
          status: "failed",
          error: "out of memory",
          failed_at: frozenFailedAt,
          built_definition_hash: "def-0",
          attempt_definition_hash: "def-1",
          built_at: "2026-11-23T08:00:00Z",
        },
        putEffects: { builds: ["b-ads"], build_definitions: { "b-ads": "def-2" }, edges: [], none: false },
      });
      renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);

      const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
      await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
      await user.click(screen.getByRole("button", { name: "Save feeds" }));
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

      // First poll: prior attempt (def-1) is still all that finished, so Built keeps waiting.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

      // Between polls, the replacement build for def-2 runs and fails with the exact same error
      // and exact same frozen timestamp, without building: true ever being observed on a poll.
      env.setStatus({
        building: false,
        status: "failed",
        error: "out of memory",
        failed_at: frozenFailedAt,
        attempt: 2,
        attempt_definition_hash: "def-2",
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);

      // Once settled on the replacement's failure, polling stops.
      await assertPollingStopped(env.statusReads);
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows first-build failure during a tiering dry-run hold via attempt_saved_definition_hash while keeping proposal delivery distinct", async () => {
    const user = userEvent.setup();
    const env = setupAdsBundle({
      status: {
        status: "never",
        attempt: 0,
        built_definition_hash: null,
        attempt_definition_hash: null,
        attempt_saved_definition_hash: null,
        head: null,
        built_at: null,
        feed_runs: {},
      },
      putEffects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-cold-split" }, edges: [], none: false },
    });
    renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);
    openSocket();

    // Save a tiering change whose dry run holds the split (effective hash = eff-hot, saved hash = saved-cold-split).
    await saveBundleNameToOverview(user, env.calls, "Ads tiered");

    // 1. First-build failure under the dry-run hold: attempt_definition_hash is eff-hot (!= saved-cold-split),
    //    but attempt_saved_definition_hash is saved-cold-split, so the failure is visible immediately.
    env.setStatus({
      building: false,
      status: "failed",
      error: "held first build failed",
      failed_at: "2026-11-23T10:00:00.000000Z",
      attempt: 1,
      attempt_definition_hash: "eff-hot",
      attempt_saved_definition_hash: "saved-cold-split",
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 200, outcome: "ok" })));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);
    expect(screen.getByText("held first build failed")).toBeInTheDocument();

    // 2. When the held build succeeds with eff-hot (proposal still waiting for dry run),
    //    actual proposal delivery stays distinct (Built remains waiting until saved-cold-split builds).
    env.setStatus({
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      attempt: 2,
      head: "h-eff-hot",
      built_at: "2026-11-23T10:05:00Z",
      feed_runs: { "manual-block": 7 },
      built_definition_hash: "eff-hot",
      attempt_definition_hash: "eff-hot",
      attempt_saved_definition_hash: "saved-cold-split",
    });
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 200, outcome: "ok" });
    await waitFor(() => {
      expect(screen.queryByText("held first build failed")).toBeNull();
      expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");
    }, T);

    // 3. Once the dry run releases the proposed split and core builds saved-cold-split, Built settles as done.
    env.setStatus({
      attempt: 3,
      head: "h-cold-split",
      built_at: "2026-11-23T10:10:00Z",
      built_definition_hash: "saved-cold-split",
      attempt_definition_hash: "saved-cold-split",
      attempt_saved_definition_hash: "saved-cold-split",
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 250, outcome: "ok" })));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  });

  it("does not let an explicit Build now succeeding on a held effective tier settle a followed saved proposal", async () => {
    const user = userEvent.setup();
    const inc = "9007199254740993";
    const env = setupAdsBundle({
      status: {
        incarnation: inc,
        built_definition_hash: "eff-hot",
        attempt_definition_hash: "eff-hot",
        attempt_saved_definition_hash: "eff-hot",
        request_outcomes: [],
        head: "h-initial",
      },
      putEffects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-cold-split" }, edges: [], none: false },
      buildRequestId: `${inc}:1`,
    });
    renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    openSocket();

    // Save a tiering change whose proposed split is held by dry run (`saved-cold-split`).
    await saveBundleNameToOverview(user, env.calls, "Ads held");
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

    // Click explicit `Build now` while the tiering dry-run hold is still active; core builds the
    // held effective tier (`eff-hot`) and succeeds.
    await user.click(await screen.findByRole("button", { name: /Build now/ }, T));
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    env.setStatus({
      building: false,
      status: "ok",
      attempt: 2,
      head: "h-eff-hot-2",
      built_at: "2026-11-23T10:05:00Z",
      built_definition_hash: "eff-hot",
      attempt_definition_hash: "eff-hot",
      attempt_saved_definition_hash: "saved-cold-split",
      request_outcomes: [{ incarnation: inc, from_seq: 1, to_seq: 1, attempt: 2, outcome: "ok", duration_ms: 1500 }],
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 1500, outcome: "ok" })));
    // Build now itself finished, yet Delivery to edges MUST remain waiting because saved-cold-split has not built yet.
    expect(await within(progress).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

    // Once the dry run releases the proposed split and core commits `saved-cold-split`, Built settles as done.
    env.setStatus({
      attempt: 3,
      head: "h-cold-split",
      built_at: "2026-11-23T10:10:00Z",
      built_definition_hash: "saved-cold-split",
      attempt_definition_hash: "saved-cold-split",
      attempt_saved_definition_hash: "saved-cold-split",
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 250, outcome: "ok" })));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  });

  it("does not let an unrelated failure after a succeeded Build now settle a followed saved definition", async () => {
    const user = userEvent.setup();
    const inc = "9007199254740993";
    const env = setupAdsBundle({
      status: {
        incarnation: inc,
        built_definition_hash: "eff-A",
        attempt_definition_hash: "eff-A",
        attempt_saved_definition_hash: "eff-A",
        request_outcomes: [],
        head: "h-initial",
      },
      putEffects: { builds: ["b-ads"], build_definitions: { "b-ads": "saved-def-A" }, edges: [], none: false },
      buildRequestId: `${inc}:1`,
    });
    renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    openSocket();

    // Save a change tracked under `saved-def-A`.
    await saveBundleNameToOverview(user, env.calls, "Ads A");
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

    // Explicit `Build now` succeeds on held `eff-A` (follow stays waiting for `saved-def-A`).
    await user.click(await screen.findByRole("button", { name: /Build now/ }, T));
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    env.setStatus({
      building: false,
      status: "ok",
      attempt: 2,
      head: "h-eff-A",
      built_at: "2026-11-23T10:05:00Z",
      built_definition_hash: "eff-A",
      attempt_definition_hash: "eff-A",
      attempt_saved_definition_hash: "saved-def-A",
      request_outcomes: [{ incarnation: inc, from_seq: 1, to_seq: 1, attempt: 2, outcome: "ok", duration_ms: 1500 }],
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 1500, outcome: "ok" })));
    expect(await within(progress).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

    // Later, an unrelated build for `def-B` fails (`status = "failed"`, hashes = `def-B` != `saved-def-A`):
    // Delivery to edges MUST stay waiting rather than letting `def-B`'s failure bypass `saved-def-A` and settle the follow.
    env.setStatus({
      building: false,
      status: "failed",
      error: "unrelated build B failed",
      failed_at: "2026-11-23T10:06:00Z",
      attempt: 3,
      attempt_definition_hash: "def-B",
      attempt_saved_definition_hash: "def-B",
    });
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 400, outcome: "ok" });
    expect(await screen.findByText("unrelated build B failed", undefined, T)).toBeInTheDocument();
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");
    expect(within(progress).getByText("Finished in 2 s")).toBeInTheDocument();

    // Once `saved-def-A` itself builds and commits, Built settles cleanly to `done`.
    env.setStatus({
      status: "ok",
      error: null,
      failed_at: null,
      attempt: 4,
      head: "h-def-A",
      built_at: "2026-11-23T10:10:00Z",
      built_definition_hash: "saved-def-A",
      attempt_definition_hash: "saved-def-A",
      attempt_saved_definition_hash: "saved-def-A",
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 300, outcome: "ok" })));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  });

  it("does not let a late WebSocket end/failed override fresh success for the saved hash or misattribute a missing-hash failure", async () => {
    const user = userEvent.setup();
    const env = setupAdsBundle({
      status: {
        built_definition_hash: "def-1",
        attempt_definition_hash: "def-1",
        attempt_saved_definition_hash: "def-1",
        head: "h-def-1",
      },
      putEffects: { builds: ["b-ads"], build_definitions: { "b-ads": "def-2" }, edges: [], none: false },
    });
    renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    openSocket();

    // Save change bound to `def-2`.
    await saveBundleNameToOverview(user, env.calls, "Ads v2");
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

    // 1. A failure missing attempt hashes (`attempt_definition_hash: null`, `attempt_saved_definition_hash: null`)
    //    even with advanced `attempt`/`failed_at` + WS `end`/`failed` MUST NOT be attributed to `def-2`.
    env.setStatus({
      building: false,
      status: "failed",
      error: "unattributed error",
      failed_at: "2026-11-23T10:01:00Z",
      attempt: 2,
      attempt_definition_hash: null,
      attempt_saved_definition_hash: null,
    });
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 400, outcome: "failed" });
    // Wait for the unattributed failure payload to render in the UI before asserting Built stays waiting.
    expect(await screen.findByText("unattributed error", undefined, T)).toBeInTheDocument();
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

    // 2. Fresh success commits `def-2`: render `Built` as `done` first, then hold the next status
    //    read while emitting a late WS `end`/`failed` and verify `Built` stays `done` both while
    //    the read is pending and after it completes.
    env.setStatus({
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      attempt: 3,
      head: "h-def-2",
      built_at: "2026-11-23T10:05:00Z",
      built_definition_hash: "def-2",
      attempt_definition_hash: "def-2",
      attempt_saved_definition_hash: "def-2",
    });
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 450, outcome: "ok" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);

    let holdLateStatus = true;
    let lateStatusStarted = false;
    let releaseLateStatus!: () => void;
    const lateStatusGate = new Promise<void>((r) => (releaseLateStatus = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (holdLateStatus && req.method === "GET" && new URL(req.url).pathname.endsWith("/bundles/b-ads/status")) {
        holdLateStatus = false;
        lateStatusStarted = true;
        await lateStatusGate;
      }
      return env.fetchMock(req);
    });
    try {
      act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 500, outcome: "failed" })));
      await waitFor(() => expect(lateStatusStarted).toBe(true), T);
      expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done");
      await act(async () => releaseLateStatus());
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    } finally {
      releaseLateStatus();
      vi.stubGlobal("fetch", env.fetchMock);
    }
  });

  it("uses durable build_revisions to block old failures and old successes of reusable cold-tier definitions when the first status read is delayed or baseline is stale", async () => {
    const user = userEvent.setup();
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Rec;
    const inc = "9007199254740993";

    // Unit causal matrix: absent baseline, delayed read, stale baseline, tier hold, and incarnation mismatch.
    const coldBundle: BundleDef = {
      id: "b-ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", tier: "cold" }],
    };
    const oldFailureSameHash: BundleDetail = {
      ...(baseStatus as BundleDetail),
      bundle: "b-ads",
      building: false,
      status: "failed",
      error: "old cold failure",
      failed_at: "2026-12-06T00:00:00Z",
      incarnation: inc,
      attempt: 3,
      built_definition_hash: "H_hot",
      attempt_definition_hash: "H_hot",
      attempt_saved_definition_hash: "H_cold",
      attempt_config_seq: 2,
      built_config_seq: 1,
      head: "h-hot-1",
      built_at: "2026-12-05T23:00:00Z",
      feed_runs: { "manual-block": 7 },
      edges: {},
    };
    const oldSuccessSameHash: BundleDetail = {
      ...(baseStatus as BundleDetail),
      bundle: "b-ads",
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc,
      attempt: 3,
      built_definition_hash: "H_cold",
      attempt_definition_hash: "H_cold",
      attempt_saved_definition_hash: "H_cold",
      attempt_config_seq: 2,
      built_config_seq: 2,
      head: "h-cold-old",
      built_at: "2026-12-06T00:00:00Z",
      feed_runs: { "manual-block": 7 },
      edges: {},
    };
    const causalFollow = {
      id: 41,
      what: "Bundle saved",
      since: 41_000,
      effects: {
        builds: ["b-ads"],
        build_definitions: { "b-ads": "H_cold" },
        build_revisions: { "b-ads": `${inc}:4` },
        edges: [],
        none: false,
      },
    };
    const staleBaseline = {
      status: "ok",
      head: "h-older",
      builtAt: "2026-12-05T20:00:00Z",
      error: null,
      failedAt: null,
      building: false,
      attempt: 1,
      builtDefinitionHash: "H_hot",
      attemptDefinitionHash: "H_hot",
      attemptSavedDefinitionHash: "H_hot",
      feedRuns: { "manual-block": 7 },
      readAt: 0,
    };

    const checkCausal = (d: BundleDetail, baseline: typeof staleBaseline | null = null) =>
      followBuildState({
        id: "b-ads",
        bundle: coldBundle,
        d,
        follow: causalFollow,
        baseline,
        fromPreSave: baseline !== null,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: undefined,
      });

    // Old failure and old success with matching reusable hash MUST wait when baseline is absent OR stale.
    expect(checkCausal(oldFailureSameHash)).toEqual({ waiting: true });
    expect(checkCausal(oldFailureSameHash, staleBaseline)).toEqual({ waiting: true });
    expect(checkCausal(oldSuccessSameHash)).toEqual({ waiting: true });
    expect(checkCausal(oldSuccessSameHash, staleBaseline)).toEqual({ waiting: true });

    // Held ok attempt (`attempt_config_seq = 4`, `built_config_seq = 3 < 4`) stays waiting.
    expect(
      checkCausal({
        ...oldSuccessSameHash,
        attempt: 4,
        built_definition_hash: "H_hot",
        attempt_definition_hash: "H_hot",
        attempt_saved_definition_hash: "H_cold",
        attempt_config_seq: 4,
        built_config_seq: 3,
      }),
    ).toEqual({ waiting: true });

    // Fresh failure (`attempt_config_seq = 4 >= 4`) and fresh completion (`built_config_seq = 4 >= 4`)
    // both settle even without a pre-save baseline; a stale older incarnation stays waiting, while
    // a newer replacement incarnation stops applying the obsolete follow.
    expect(checkCausal({ ...oldFailureSameHash, attempt: 4, attempt_config_seq: 4 })).toEqual({ waiting: false, failed: true });
    expect(checkCausal({ ...oldSuccessSameHash, attempt: 5, attempt_config_seq: 4, built_config_seq: 4 })).toEqual({ waiting: false });
    expect(
      checkCausal({ ...oldSuccessSameHash, incarnation: "9007199254740992", attempt: 5, attempt_config_seq: 4, built_config_seq: 4 }),
    ).toEqual({ waiting: true });
    expect(
      checkCausal({ ...oldSuccessSameHash, incarnation: "9007199254740994", attempt: 5, attempt_config_seq: 4, built_config_seq: 4 }),
    ).toBeUndefined();
    // Adding a second feed in another tab after revision 4 committed must NOT regress revision 4's
    // matching retained build back to `waiting`.
    const bundleWithLaterFeed: BundleDef = {
      ...coldBundle,
      feeds: [
        { feed: "manual-block", tier: "cold" },
        { feed: "manual-extra", tier: "hot" },
      ],
    };
    const rev4Done = { ...oldSuccessSameHash, attempt: 5, attempt_config_seq: 4, built_config_seq: 4 };
    const rev4FollowState = followBuildState({
      id: "b-ads",
      bundle: bundleWithLaterFeed,
      d: rev4Done,
      follow: causalFollow,
      baseline: null,
      fromPreSave: false,
      sawBuilding: false,
      buildingSeenAt: 0,
      report: undefined,
    });
    expect(rev4FollowState).toEqual({ waiting: false, done: true });
    expect(builtStage(bundleWithLaterFeed, rev4Done, rev4FollowState).state).toBe("done");
    // Without a follow, live bundle view still reports waiting when the saved feed is not yet built.
    expect(builtStage(bundleWithLaterFeed, rev4Done, undefined).state).toBe("waiting");
    // Fresh matching status after an unrelated `end/superseded` report settles instead of hanging in waiting.
    const postSuperseded = { ...oldSuccessSameHash, attempt: 5, attempt_config_seq: 4, built_config_seq: 4 };
    expect(
      followBuildState({
        id: "b-ads",
        bundle: coldBundle,
        d: postSuperseded,
        follow: causalFollow,
        baseline: null,
        fromPreSave: false,
        sawBuilding: false,
        buildingSeenAt: 0,
        report: { job: "bundle_build:b-ads", kind: "bundle_build", target: "b-ads", phase: "end", outcome: "superseded", ms: 20, seen: 1 } as never,
      }),
    ).toEqual({ waiting: false });
    // Retained successful build satisfying rev 4 (`built_config_seq: 4`, matching `built_definition_hash`)
    // keeps Built `done` even if a later Build now attempt fails on the same definition.
    const laterTabFailed: BundleDetail = {
      ...oldSuccessSameHash,
      status: "failed",
      error: "transient later build now failure",
      failed_at: "2026-12-06T00:02:00Z",
      attempt: 6,
      attempt_config_seq: 4,
      built_config_seq: 4,
    };
    const preserved = checkCausal(laterTabFailed);
    expect(preserved).toEqual({ waiting: false, done: true });
    expect(builtStage(coldBundle, laterTabFailed, preserved)).toMatchObject({ id: "built", state: "done" });

    // A held ok build whose saved definition (`attempt_saved_definition_hash`) differs from the
    // follow target must NOT settle even if `built_config_seq >= 4` and effective hash matches.
    expect(
      checkCausal({
        ...oldSuccessSameHash,
        status: "ok",
        attempt: 6,
        attempt_config_seq: 5,
        built_config_seq: 4,
        built_definition_hash: "H_cold",
        attempt_definition_hash: "H_cold",
        attempt_saved_definition_hash: "H_different_saved",
      }),
    ).toEqual({ waiting: true });

    // Once rev 4 is already satisfied, a subsequent Build now running (`d.building: true` / active
    // build progress) must keep the saved rollout's Built stage `done` instead of demoting it.
    const buildingAgain: BundleDetail = {
      ...oldSuccessSameHash,
      status: "ok",
      building: true,
      attempt: 5,
      attempt_config_seq: 4,
      built_config_seq: 4,
    };
    const duringBuildNow = followBuildState({
      id: "b-ads",
      bundle: coldBundle,
      d: buildingAgain,
      follow: causalFollow,
      baseline: null,
      fromPreSave: false,
      sawBuilding: true,
      buildingSeenAt: 1,
      report: undefined,
      build: {
        ask: { at: Date.now() + 1_000, answered: 1, requestId: `${inc}:9` },
        progress: { state: "running" },
      },
    });
    expect(duringBuildNow).toEqual({ waiting: false, done: true });
    expect(builtStage(coldBundle, buildingAgain, duringBuildNow)).toMatchObject({ id: "built", state: "done" });

    // Routed Settings flow (1): delayed first `GET /bundles/b-ads/status` + resaving previously
    // FAILED cold-tier definition (`attempt: 3`, same hash `H_cold`, `attempt_config_seq: 2 < 4`),
    // followed by post-restart completion at `attempt: 5` (`built_config_seq: 4`).
    const env = setupAdsBundle({
      status: { ...oldFailureSameHash },
      delayFirstStatus: true,
      putEffects: (doc) => {
        const feeds = doc.feeds as Rec[];
        const isCold = (feeds[0]?.tier ?? null) === "cold";
        return {
          builds: ["b-ads"],
          build_definitions: { "b-ads": isCold ? "H_cold" : "H_hot" },
          build_revisions: { "b-ads": isCold ? `${inc}:4` : `${inc}:5` },
          edges: [],
          none: false,
        };
      },
    });

    renderApp("/bundles/b-ads?tab=settings");
    // Save cold-tier definition BEFORE the first `/status` request resolves (no pre-save baseline).
    await saveManualFeedTierToOverview(user, env.calls, "On disk", 1);

    // Now release the delayed first status read carrying old pre-save failure (`attempt: 3`,
    // matching reusable hash `H_cold`, `attempt_config_seq: 2 < 4`): wait until the page observes
    // the old failure payload, then confirm Built stays waiting!
    env.releaseFirstStatus();
    expect(await screen.findByText("old cold failure", undefined, T)).toBeInTheDocument();
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");
    expect(within(chain()).getByText("Waiting for the new build")).toBeInTheDocument();

    // Simulate restart completing `attempt: 5` (`built_config_seq: 4`, `built_definition_hash: H_cold`).
    openSocket();
    env.replaceStatus({
      ...oldSuccessSameHash,
      attempt: 5,
      head: "h-cold-restart-5",
      built_at: "2026-12-06T00:05:00Z",
      attempt_config_seq: 4,
      built_config_seq: 4,
    });
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 250, outcome: "ok" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);

    // Current-baseline control: switching back to hot (`seq: 5`) waits while `attempt: 5` (`seq: 4`)
    // remains, then settles `done` once `attempt: 6` (`built_config_seq: 5`, `H_hot`) arrives.
    await user.click(screen.getByRole("tab", { name: "Settings" }));
    await saveManualFeedTierToOverview(user, env.calls, "In memory", 2);
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

    env.replaceStatus({
      ...oldSuccessSameHash,
      attempt: 6,
      head: "h-hot-6",
      built_at: "2026-12-06T00:08:00Z",
      built_definition_hash: "H_hot",
      attempt_definition_hash: "H_hot",
      attempt_saved_definition_hash: "H_hot",
      attempt_config_seq: 5,
      built_config_seq: 5,
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 180, outcome: "ok" })));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  });

  it("blocks an old success of a repeated cold-tier definition (A -> B -> A) when the first status read is delayed", async () => {
    const user = userEvent.setup();
    const inc = "9007199254740995";
    const env = setupAdsBundle({
      delayFirstStatus: true,
      status: {
        incarnation: inc,
        attempt: 3,
        head: "h-cold-prev",
        built_at: "2026-12-06T00:00:00Z",
        built_definition_hash: "H_cold",
        attempt_definition_hash: "H_cold",
        attempt_saved_definition_hash: "H_cold",
        attempt_config_seq: 2,
        built_config_seq: 2,
      },
      putEffects: {
        builds: ["b-ads"],
        build_definitions: { "b-ads": "H_cold" },
        build_revisions: { "b-ads": `${inc}:4` },
        edges: [],
        none: false,
      },
    });

    const { queryClient } = renderApp("/bundles/b-ads?tab=settings");
    await saveManualFeedTierToOverview(user, env.calls, "On disk", 1);

    // Delayed first status read arrives with OLD pre-save success (`attempt: 3`, matching reusable
    // `H_cold`, `built_config_seq: 2 < 4`): wait until that exact old status lands in QueryCache,
    // then verify Built stays waiting rather than settling done!
    env.releaseFirstStatus();
    await waitFor(
      () => expect(queryClient.getQueryData(qk.bundle("b-ads", "status"))).toMatchObject({ attempt: 3, head: "h-cold-prev" }),
      T,
    );
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

    // Fresh completion (`attempt: 5`, `built_config_seq: 4`) settles Built cleanly to `done`.
    openSocket();
    env.setStatus({
      attempt: 5,
      head: "h-cold-fresh-5",
      built_at: "2026-12-06T00:05:00Z",
      attempt_config_seq: 4,
      built_config_seq: 4,
    });
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 200, outcome: "ok" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  });

  it("blocks an old pre-save failure when Settings saves against a stale cached baseline", async () => {
    const user = userEvent.setup();
    const inc = "9007199254740996";
    const env = setupAdsBundle({
      status: {
        incarnation: inc,
        head: "h-hot-1",
        built_at: "2026-12-05T20:00:00Z",
        built_definition_hash: "H_hot",
        attempt_definition_hash: "H_hot",
        attempt_saved_definition_hash: "H_hot",
        attempt_config_seq: 1,
        built_config_seq: 1,
      },
      putEffects: () => {
        // Before this save's build starts, server still holds an earlier pre-save cold failure
        // (`attempt: 3 > stale baseline attempt: 1`, `attempt_config_seq: 2 < 4`).
        env.setStatus({
          status: "failed",
          error: "earlier cold failure",
          failed_at: "2026-12-06T00:00:00Z",
          attempt: 3,
          attempt_definition_hash: "H_hot",
          attempt_saved_definition_hash: "H_cold",
          attempt_config_seq: 2,
          built_config_seq: 1,
        });
        return {
          builds: ["b-ads"],
          build_definitions: { "b-ads": "H_cold" },
          build_revisions: { "b-ads": `${inc}:4` },
          edges: [],
          none: false,
        };
      },
    });

    renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    openSocket();

    await user.click(screen.getByRole("tab", { name: "Settings" }));
    await saveManualFeedTierToOverview(user, env.calls, "On disk", 1);

    // Trigger a fresh status read returning the pre-save `attempt: 3` failure (`attempt_config_seq: 2 < 4`):
    // wait until the response actually renders `"earlier cold failure"` on the page, then assert
    // Built is STILL waiting despite `attempt: 3 > baseline attempt: 1` and matching reusable hash `H_cold`.
    await emitBuildEndAndWaitRead(env.statusReads, { ms: 100, outcome: "failed" });
    expect(await screen.findByText("earlier cold failure", undefined, T)).toBeInTheDocument();
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

    // Once the post-save build (`attempt: 5`, `built_config_seq: 4`) finishes, Built settles `done`.
    env.setStatus({
      status: "ok",
      error: null,
      failed_at: null,
      attempt: 5,
      head: "h-cold-5",
      built_at: "2026-12-06T00:05:00Z",
      built_definition_hash: "H_cold",
      attempt_definition_hash: "H_cold",
      attempt_saved_definition_hash: "H_cold",
      attempt_config_seq: 4,
      built_config_seq: 4,
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 200, outcome: "ok" })));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  });

  it("settles a name-only save (effects.none === true) immediately without 3s Overview polling while keeping pending, failed, newer, and edge-only saves distinct", async () => {
    const user = userEvent.setup();
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Rec;
    const baseEdgeStatus = base["/edges/edge-1/status"] as Rec;
    const edgeItem = (id: string, applied: boolean) => ({
      kind: "config",
      target: "",
      published: id,
      published_at: "2026-12-06T00:00:00Z",
      applied: applied ? id : null,
      applied_at: applied ? "2026-12-06T00:00:00Z" : null,
      state: applied ? "applied" : "pending",
      reason: applied ? null : "activating",
      detail: null,
      mixed: false,
    });
    let bundleDoc: Rec = {
      purpose: "block",
      feeds: [{ feed: "manual-block" }],
      hot_max_mib: null,
      id: "b-ads",
      max_shard_keys: 1_000_000,
      name: "Ads",
    };
    let statusBody: Rec = {
      ...baseStatus,
      bundle: "b-ads",
      building: false,
      status: "never",
      error: null,
      failed_at: null,
      head: null,
      built_at: null,
      incarnation: "9007199254741001",
      attempt: 0,
      attempt_config_seq: 0,
      built_config_seq: 0,
      feed_runs: {},
      edges: { "edge-1": { published: null, active: null } },
    };
    let edgeStatus: Rec = {
      ...baseEdgeStatus,
      edge: "edge-1",
      name: "edge-1",
      online: true,
      rollout: {
        state: "applied",
        config: edgeItem("cfg-1", true),
        bundles: [],
        verdict_sets: [],
      },
    };
    const { calls } = core([
      { method: "GET", path: "/bundles/b-ads", pure: true, body: () => bundleDoc },
      {
        method: "PUT",
        path: "/bundles/b-ads",
        body: (c: Call) => {
          bundleDoc = c.body as Rec;
          return {
            id: "b-ads",
            entity: bundleDoc,
            warnings: [],
            effects: { builds: [], edges: [], none: true },
          };
        },
      },
      { method: "GET", path: "/bundles/b-ads/status", body: () => ({ ...statusBody }) },
      { method: "GET", path: "/edges", pure: true, body: () => ({ items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null }) },
      { method: "GET", path: "/edges/edge-1/status", body: () => ({ ...edgeStatus }) },
    ]);

    const setIntervalSpy = vi.spyOn(window, "setInterval");
    const followKey = "bundle:b-ads";
    const { result: followSnap } = renderHook(() => useFollow(followKey));
    try {
      const { queryClient } = renderApp("/bundles/b-ads");
      const edgePolling = () =>
        (queryClient.getQueryCache().find({ queryKey: qk.edgeStatus("edge-1") })?.observers ?? []).some(
          (o) => (o.options as { refetchInterval?: unknown }).refetchInterval === FOLLOW_POLL_MS,
        );
      await waitFor(() => expect(screen.getByRole("list", { name: "Delivery to edges" })).toBeInTheDocument(), T);
      await waitFor(() => expect(edgePolling()).toBe(false), T);

      // 1. Mounted Overview + pending write -> 3s polling IS active while write is in flight.
      const beforePendingPolls = setIntervalSpy.mock.calls.filter(([, ms]) => ms === FOLLOW_POLL_MS).length;
      let pendingId = 0;
      act(() => {
        pendingId = startFollow(followKey, { what: "Bundle saved", pendingWrite: true });
      });
      await waitFor(() => expect(edgePolling()).toBe(true), T);
      expect(setIntervalSpy.mock.calls.filter(([, ms]) => ms === FOLLOW_POLL_MS).length).toBeGreaterThan(beforePendingPolls);

      // Another write reserves ownership while the displayed write settles with `effects.none === true`:
      // this follow settles immediately without 3s polling AND clears only itself, keeping the newer reservation intact.
      let reservedId = 0;
      act(() => {
        reservedId = reserveFollow(followKey);
        followEffects(followKey, { builds: [], edges: [], none: true }, pendingId);
      });
      await waitFor(() => expect(edgePolling()).toBe(false), T);
      await waitFor(() => expect(followSnap.current).toBeNull(), T);

      // The newer reserved write can still start and later fail cleanly (endFollow stops its 3s polling).
      act(() => {
        startFollow(followKey, { what: "Newer save", pendingWrite: true }, reservedId);
      });
      await waitFor(() => expect(edgePolling()).toBe(true), T);
      act(() => {
        endFollow(followKey, reservedId);
      });
      await waitFor(() => expect(edgePolling()).toBe(false), T);

      // 2. Routed Settings name-only save -> returning to Overview must NOT start any 3s poll.
      await user.click(screen.getByRole("tab", { name: "Settings" }));
      const nameInput = await screen.findByLabelText("Name", undefined, T);
      await user.clear(nameInput);
      await user.type(nameInput, "Ads renamed");
      await user.click(screen.getByRole("button", { name: "Save bundle" }));
      await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);

      const pollsBeforeOverview = setIntervalSpy.mock.calls.filter(([, ms]) => ms === FOLLOW_POLL_MS).length;
      await user.click(screen.getByRole("tab", { name: "Overview" }));
      await waitFor(() => expect(screen.getByRole("list", { name: "Delivery to edges" })).toBeInTheDocument(), T);
      await waitFor(() => expect(followSnap.current).toBeNull(), T);
      expect(edgePolling()).toBe(false);
      expect(setIntervalSpy.mock.calls.filter(([, ms]) => ms === FOLLOW_POLL_MS)).toHaveLength(pollsBeforeOverview);

      // 3. Save with `effects.edges` non-empty (no rebuild of this bundle) keeps polling at 3s
      //    AND reflects actual edge config rollout stages & edge rows (unconfirmed -> pending ->
      //    failed -> applied) rather than showing the previous bundle head's Applied state.
      const bundleEdgeItem = {
        kind: "bundle",
        target: "b-ads",
        published: "h-1",
        published_at: "2026-12-06T00:00:00Z",
        applied: "h-1",
        applied_at: "2026-12-06T00:00:00Z",
        state: "applied",
        reason: null,
        detail: null,
        mixed: false,
      };
      statusBody = {
        ...statusBody,
        status: "ok",
        head: "h-1",
        built_at: "2026-12-06T00:00:00Z",
        feed_runs: { "manual-block": 7 },
        edges: { "edge-1": bundleEdgeItem },
      };
      edgeStatus = {
        ...edgeStatus,
        rollout: {
          state: "applied",
          config: edgeItem("cfg-1", true),
          bundles: [bundleEdgeItem],
          verdict_sets: [],
        },
      };
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: qk.bundle("b-ads", "status") });
        await queryClient.invalidateQueries({ queryKey: qk.edgeStatus("edge-1") });
      });
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      const edgeList = () => screen.getByRole("list", { name: "Edges" });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
      await waitFor(() => expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done"), T);
      await waitFor(() => expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done"), T);
      await waitFor(() => expect(within(edgeList()).getByText("edge-1").closest("li")).toHaveAttribute("data-state", "applied"), T);

      act(() => {
        startFollow(followKey, {
          what: "Edge config saved",
          baseline: new Map([["edge-1", "cfg-1"]]),
          effects: { builds: [], edges: ["edge-1"], none: false },
        });
      });
      // Immediately unconfirmed while core still names cfg-1 (previous bundle head h-1 must NOT show Applied).
      await waitFor(() => expect(edgePolling()).toBe(true), T);
      expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "waiting");
      expect(within(chain()).getByText("Published").closest("li")).toHaveTextContent("To 0 of 1 edge");
      expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "waiting");
      expect(within(chain()).getByText("Applied").closest("li")).toHaveTextContent("After it is published");
      expect(within(edgeList()).getByText("edge-1").closest("li")).toHaveAttribute("data-state", "unconfirmed");
      expect(within(edgeList()).getByText("edge-1").closest("li")).toHaveTextContent("Waiting for core to publish the new configuration to this edge…");

      // Core publishes cfg-2 (edge pending): Published -> done, Applied -> active, row -> pending, still polling.
      edgeStatus = {
        ...edgeStatus,
        rollout: {
          ...(edgeStatus.rollout as Rec),
          config: edgeItem("cfg-2", false),
        },
      };
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: qk.edgeStatus("edge-1") });
      });
      await waitFor(() => expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done"), T);
      expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "active");
      expect(within(edgeList()).getByText("edge-1").closest("li")).toHaveAttribute("data-state", "pending");
      expect(edgePolling()).toBe(true);

      // Edge refuses cfg-2 (failed): Published -> done, Applied -> failed, row -> failed, polling settles.
      edgeStatus = {
        ...edgeStatus,
        rollout: {
          ...(edgeStatus.rollout as Rec),
          config: {
            ...edgeItem("cfg-2", false),
            state: "failed",
            reason: "rejected",
            detail: "bad config",
          },
        },
      };
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: qk.edgeStatus("edge-1") });
      });
      await waitFor(() => expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "failed"), T);
      expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
      expect(within(edgeList()).getByText("edge-1").closest("li")).toHaveAttribute("data-state", "failed");
      await waitFor(() => expect(edgePolling()).toBe(false), T);

      // Next config cfg-3 is applied: Published -> done, Applied -> done, row -> applied, polling stays settled.
      edgeStatus = {
        ...edgeStatus,
        rollout: {
          ...(edgeStatus.rollout as Rec),
          config: edgeItem("cfg-3", true),
        },
      };
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: qk.edgeStatus("edge-1") });
      });
      await waitFor(() => expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done"), T);
      expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
      expect(within(edgeList()).getByText("edge-1").closest("li")).toHaveAttribute("data-state", "applied");
      expect(edgePolling()).toBe(false);
    } finally {
      setIntervalSpy.mockRestore();
    }
  });

  it("preserves a successful bundle Settings save (pendingWrite) when a competing save submitted after navigating away and back fails, and keeps pending UI active in reverse completion", async () => {
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Rec;
    const inc = "9007199254741009";
    clearFollows();
    const user = userEvent.setup();
    let bundleDoc: Rec = {
      purpose: "block",
      feeds: [{ feed: "manual-block" }],
      hot_max_mib: null,
      id: "b-ads",
      max_shard_keys: 1_000_000,
      name: "Ads",
    };
    const statusBody: Rec = {
      ...baseStatus,
      bundle: "b-ads",
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc,
      attempt: 1,
      head: "h-1",
      built_at: "2026-12-06T00:00:00Z",
      built_definition_hash: "H_1",
      attempt_definition_hash: "H_1",
      attempt_saved_definition_hash: "H_1",
      attempt_config_seq: 1,
      built_config_seq: 1,
      feed_runs: { "manual-block": 7 },
      edges: {},
    };
    let writeCount = 0;
    let finishA!: () => void;
    const gateA = new Promise<void>((r) => (finishA = r));
    core([
      { method: "GET", path: "/bundles/b-ads", pure: true, body: () => bundleDoc },
      {
        method: "PUT",
        path: "/bundles/b-ads",
        refuses: true,
        body: async (c: Call) => {
          writeCount += 1;
          const n = writeCount;
          if (n === 1) {
            await gateA;
            bundleDoc = c.body as Rec;
            return {
              id: "b-ads",
              entity: bundleDoc,
              warnings: [],
              effects: {
                builds: ["b-ads"],
                build_definitions: { "b-ads": "H_A" },
                build_revisions: { "b-ads": `${inc}:2` },
                edges: [],
                none: false,
              },
            };
          }
          return reply(503, { error: { code: "unavailable", message: "save B unavailable" } });
        },
      },
      { method: "GET", path: "/bundles/b-ads/status", body: () => ({ ...statusBody }) },
    ]);

    const { result: followSnap } = renderHook(() => useFollow("bundle:b-ads"));
    const { router, unmount } = renderApp("/bundles/b-ads?tab=settings");
    const nameInputA = await screen.findByLabelText("Name", undefined, T);
    await user.clear(nameInputA);
    await user.type(nameInputA, "Ads A");
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(writeCount).toBe(1), T);
    const idA = followSnap.current?.id;
    expect(idA).toBeDefined();
    expect(followSnap.current?.pendingWrite).toBe(true);

    // Navigate away (confirming the unsaved-changes guard while save A is still in flight) and
    // back to Settings, then submit competing save B. Save B pre-starts its own pendingWrite
    // follow and queues behind save A in `serialised("bundles:b-ads")`.
    const navAway = router.navigate({ to: "/alerts" });
    await user.click(await screen.findByRole("button", { name: "Discard" }, T));
    await act(async () => {
      await navAway;
    });
    await act(async () => {
      await router.navigate({ to: "/bundles/$bundleId", params: { bundleId: "b-ads" }, search: { tab: "settings" } });
    });
    const nameInputB = await screen.findByLabelText("Name", undefined, T);
    await user.clear(nameInputB);
    await user.type(nameInputB, "Ads B");
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(followSnap.current?.id).not.toBe(idA), T);
    expect(followSnap.current?.pendingWrite).toBe(true);

    // Save A succeeds 200 -> queued save B runs and fails (stale conflict because save A moved the
    // bundle): save A's committed follow (including build_revisions `${inc}:2`) is preserved!
    await act(async () => finishA());
    await waitFor(
      () =>
        expect(followSnap.current).toMatchObject({
          id: idA,
          pendingWrite: false,
          effects: { builds: ["b-ads"], build_definitions: { "b-ads": "H_A" }, build_revisions: { "b-ads": `${inc}:2` } },
        }),
      T,
    );

    await user.click(screen.getByRole("tab", { name: "Overview" }));
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

    // Also verify mounted Overview reverse completion (`pendingWrite: true` A & B -> B fails first
    // while A is still in flight -> Built stays waiting and pending UI stays active until A lands).
    let pendingA = 0;
    let pendingB = 0;
    act(() => {
      pendingA = startFollow("bundle:b-ads", { what: "Pending A", pendingWrite: true });
      pendingB = startFollow("bundle:b-ads", { what: "Pending B", pendingWrite: true });
      endFollow("bundle:b-ads", pendingB);
    });
    expect(followSnap.current).toMatchObject({ id: pendingA, what: "Pending A", pendingWrite: true });
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");
    act(() => {
      followEffects(
        "bundle:b-ads",
        { builds: ["b-ads"], build_definitions: { "b-ads": "H_REV" }, build_revisions: { "b-ads": `${inc}:3` }, edges: [], none: false },
        pendingA,
      );
    });
    expect(followSnap.current).toMatchObject({
      id: pendingA,
      pendingWrite: false,
      effects: { builds: ["b-ads"], build_revisions: { "b-ads": `${inc}:3` } },
    });
    unmount();
  });

  it("keeps a satisfied saved rollout done when a later Build now request fails on the same definition", async () => {
    const user = userEvent.setup();
    const inc = "9007199254740995";
    const env = setupAdsBundle({
      status: {
        incarnation: inc,
        attempt: 1,
        attempt_config_seq: 3,
        built_config_seq: 3,
        head: "h-rev3",
        built_definition_hash: "def-3",
        attempt_definition_hash: "def-3",
        attempt_saved_definition_hash: "def-3",
      },
      putEffects: {
        builds: ["b-ads"],
        build_definitions: { "b-ads": "def-4" },
        build_revisions: { "b-ads": `${inc}:4` },
        edges: [],
        none: false,
      },
      buildRequestId: `${inc}:1`,
      extraRoutes: [
        { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null } },
      ],
    });
    renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    openSocket();

    // Save revision 4 and let it build and reach the edge (`Built`, `Published`, `Applied` all done).
    await saveBundleNameToOverview(user, env.calls, "Ads Rev 4");
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);
    env.setStatus({
      building: false,
      status: "ok",
      attempt: 2,
      attempt_config_seq: 4,
      built_config_seq: 4,
      head: "h-rev4",
      built_at: "2026-11-23T10:15:00Z",
      built_definition_hash: "def-4",
      attempt_definition_hash: "def-4",
      attempt_saved_definition_hash: "def-4",
      edges: {
        "edge-1": {
          published: "h-rev4",
          published_at: "2026-11-23T10:15:01Z",
          applied: "h-rev4",
          applied_at: "2026-11-23T10:15:02Z",
          state: "applied",
          reason: null,
          detail: null,
          mixed: false,
        },
      },
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 400, outcome: "ok" })));
    await waitFor(() => {
      expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done");
      expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
      expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done");
    }, T);

    // Click Build now on the same page and let that request fail on the same definition (`def-4`).
    // The Build now banner reports the failure, while the already-satisfied rollout stages stay done.
    await user.click(await screen.findByRole("button", { name: /Build now/ }, T));
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    env.setStatus({
      building: false,
      status: "failed",
      error: "manual retry failed",
      failed_at: "2026-11-23T10:20:00Z",
      attempt: 3,
      attempt_config_seq: 4,
      built_config_seq: 4,
      head: "h-rev4",
      built_at: "2026-11-23T10:15:00Z",
      built_definition_hash: "def-4",
      attempt_definition_hash: "def-4",
      attempt_saved_definition_hash: "def-4",
      request_outcomes: [{ incarnation: inc, from_seq: 1, to_seq: 1, attempt: 3, outcome: "failed", duration_ms: 1500 }],
    });
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 1500, outcome: "failed" })));
    expect(await within(progress).findByText(/Failed after 2 s/, undefined, T)).toBeInTheDocument();
    expect(await screen.findByText("manual retry failed", undefined, T)).toBeInTheDocument();
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done");
    expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
    expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done");
  });

  it("does not settle a build-and-edge save before its edge configuration applies", async () => {
    const inc = "9007199254740996";
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    let cfgPublished = "cfg-old";
    let cfgApplied = "cfg-old";
    let cfgGen = 9;
    let cfgState = "applied";
    let statusReads = 0;
    let edgeStatusReads = 0;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 1_000_000,
      hot_max_mib: null,
    };
    mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null } },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: () => {
          statusReads += 1;
          return {
            ...baseStatus,
            bundle: "b-ads",
            incarnation: inc,
            status: "ok",
            building: false,
            attempt: 2,
            attempt_config_seq: 2,
            built_config_seq: 2,
            head: "h-new",
            built_at: "2026-11-23T10:15:00Z",
            built_definition_hash: "def-2",
            attempt_definition_hash: "def-2",
            attempt_saved_definition_hash: "def-2",
            feed_runs: { "manual-block": 1 },
            edges: {
              "edge-1": {
                published: "h-new",
                published_at: "2026-11-23T10:15:01Z",
                applied: "h-new",
                applied_at: "2026-11-23T10:15:02Z",
                state: "applied",
                reason: null,
                detail: null,
                mixed: false,
              },
            },
          };
        },
      },
      {
        method: "GET",
        path: "/edges/edge-1/status",
        body: () => {
          edgeStatusReads += 1;
          return {
            edge: "edge-1",
            name: "edge-1",
            online: true,
            last_seen: "2026-11-23T10:15:06Z",
            config_generation: cfgGen,
            activation: null,
            rollout: {
              config: {
                kind: "config",
                target: "",
                published: cfgPublished,
                published_at: "2026-11-23T10:15:05Z",
                applied: cfgApplied,
                applied_at: cfgState === "applied" ? "2026-11-23T10:15:06Z" : null,
                state: cfgState,
                reason: null,
                detail: null,
                mixed: false,
              },
              bundles: [],
              verdict_sets: [],
              secrets: null,
            },
          };
        },
      },
    ]);

    const activePolls = new Set<unknown>();
    const origSetInterval = window.setInterval.bind(window);
    const origClearInterval = window.clearInterval.bind(window);
    const spy = vi.spyOn(window, "setInterval").mockImplementation(((fn: TimerHandler, ms?: number, ...args: unknown[]) => {
      const id = origSetInterval(fn, ms, ...args);
      if (ms === FOLLOW_POLL_MS) activePolls.add(id);
      return id;
    }) as typeof window.setInterval);
    const clearSpy = vi.spyOn(window, "clearInterval").mockImplementation(((id?: number) => {
      activePolls.delete(id);
      origClearInterval(id);
    }) as typeof window.clearInterval);
    try {
      clearFollows();
      startFollow("bundle:b-ads", {
        what: "Bundle saved",
        baseline: new Map([["edge-1", "cfg-old"]]),
        effects: {
          builds: ["b-ads"],
          build_definitions: { "b-ads": "def-2" },
          build_revisions: { "b-ads": `${inc}:2` },
          config_generation: 10,
          edge_configs: { "edge-1": "cfg-new" },
          edges: ["edge-1"],
          none: false,
        },
      });
      const { unmount, queryClient } = renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      // Bundle head reached edge-1, but edge-1's config is still on `cfg-old` (`edgeConfigSettled === false`),
      // so `Built` is done while `Published`/`Applied` wait and the follow poll interval stays active.
      await waitFor(() => {
        expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done");
        expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "waiting");
      }, T);
      await waitFor(() => expect(statusReads).toBeGreaterThanOrEqual(1), T);
      await waitFor(() => expect(edgeStatusReads).toBeGreaterThanOrEqual(1), T);
      expect(activePolls.size).toBeGreaterThanOrEqual(1);

      // Even if an earlier config `cfg-other` (different from baseline `cfg-old`, generation 9 < 10)
      // is observed by the page, `edge_configs` binds confirmation to exact `cfg-new` (or gen >= 10)
      // so follow polling MUST stay active.
      cfgPublished = "cfg-other";
      cfgApplied = "cfg-other";
      cfgGen = 9;
      cfgState = "applied";
      const readsBeforeOther = edgeStatusReads;
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: ["edges"] });
      });
      await waitFor(() => {
        expect(edgeStatusReads).toBeGreaterThan(readsBeforeOther);
        expect(queryClient.getQueryData(["edges", "edge-1", "status"])).toMatchObject({
          rollout: { config: { published: "cfg-other" } },
        });
      }, T);
      expect(activePolls.size).toBeGreaterThanOrEqual(1);

      // Once edge-1 applies exact `cfg-new` (gen 10), the follow settles cleanly and clears all follow poll timers.
      cfgPublished = "cfg-new";
      cfgApplied = "cfg-new";
      cfgGen = 10;
      cfgState = "applied";
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: ["edges"] });
      });
      await waitFor(() => {
        expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
        expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done");
        expect(activePolls.size).toBe(0);
      }, T);
      unmount();
    } finally {
      clearSpy.mockRestore();
      spy.mockRestore();
    }
  });

  it("settles a bundle-only save once the new bundle head applies even when edge config_id is unchanged", async () => {
    const inc = "9007199254740997";
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    let bundleApplied = false;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 500_000,
      hot_max_mib: null,
    };
    mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null } },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: () => ({
          ...baseStatus,
          bundle: "b-ads",
          incarnation: inc,
          status: "ok",
          building: false,
          attempt: 2,
          attempt_config_seq: 2,
          built_config_seq: 2,
          head: "h-new",
          built_at: "2026-11-23T10:15:00Z",
          built_definition_hash: "def-2",
          attempt_definition_hash: "def-2",
          attempt_saved_definition_hash: "def-2",
          feed_runs: { "manual-block": 1 },
          edges: {
            "edge-1": {
              published: "h-new",
              published_at: "2026-11-23T10:15:01Z",
              applied: bundleApplied ? "h-new" : "h-old",
              applied_at: bundleApplied ? "2026-11-23T10:15:02Z" : null,
              state: bundleApplied ? "applied" : "pending",
              reason: bundleApplied ? null : "activating",
              detail: null,
              mixed: false,
            },
          },
        }),
      },
      {
        method: "GET",
        path: "/edges/edge-1/status",
        body: {
          edge: "edge-1",
          name: "edge-1",
          online: true,
          last_seen: "2026-11-23T10:15:06Z",
          config_generation: 5,
          activation: null,
          rollout: {
            config: {
              kind: "config",
              target: "",
              published: "cfg-same",
              published_at: "2026-11-23T10:10:00Z",
              applied: "cfg-same",
              applied_at: "2026-11-23T10:10:01Z",
              state: "applied",
              reason: null,
              detail: null,
              mixed: false,
            },
            bundles: [],
            verdict_sets: [],
            secrets: null,
          },
        },
      },
    ]);

    const activePolls = new Set<unknown>();
    const origSetInterval = window.setInterval.bind(window);
    const origClearInterval = window.clearInterval.bind(window);
    const spy = vi.spyOn(window, "setInterval").mockImplementation(((fn: TimerHandler, ms?: number, ...args: unknown[]) => {
      const id = origSetInterval(fn, ms, ...args);
      if (ms === FOLLOW_POLL_MS) activePolls.add(id);
      return id;
    }) as typeof window.setInterval);
    const clearSpy = vi.spyOn(window, "clearInterval").mockImplementation(((id?: number) => {
      activePolls.delete(id);
      origClearInterval(id);
    }) as typeof window.clearInterval);
    try {
      clearFollows();
      startFollow("bundle:b-ads", {
        what: "Bundle saved",
        baseline: new Map([["edge-1", "cfg-same"]]),
        effects: {
          builds: ["b-ads"],
          build_definitions: { "b-ads": "def-2" },
          build_revisions: { "b-ads": `${inc}:2` },
          config_generation: 6,
          edges: ["edge-1"],
          none: false,
        },
      });
      const { unmount, queryClient } = renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      // Wait until the pending `h-new` status has actually rendered (`Published` done, `Applied`
      // active), then verify follow polling remains live while delivery is still in flight.
      await waitFor(() => {
        expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
        expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "active");
        expect(activePolls.size).toBeGreaterThanOrEqual(1);
      }, T);

      // Once edge-1 applies the new bundle head, `isBundleDeliveryDone` reaches done and clears
      // all follow poll timers even though edge-1's `config_id` stayed `cfg-same` (bundle-only
      // saves omit `edge_configs`, so `edgeConfigSettled` does not require a new `config_id`).
      bundleApplied = true;
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: ["bundles"] });
      });
      await waitFor(() => {
        expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done");
        expect(activePolls.size).toBe(0);
      }, T);
      unmount();
    } finally {
      clearSpy.mockRestore();
      spy.mockRestore();
    }
  });

  it("confirms exact edge_configs target on an edge-only bundle save instead of accepting an intermediate config", async () => {
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    let cfgPublished = "cfg-b";
    let cfgApplied = "cfg-b";
    let cfgGen = 9;
    let edgeStatusReads = 0;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 1_000_000,
      hot_max_mib: null,
    };
    mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null } },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: {
          ...baseStatus,
          bundle: "b-ads",
          status: "ok",
          building: false,
          head: "h-1",
          edges: {
            "edge-1": {
              published: "h-1",
              published_at: "2026-11-23T10:15:01Z",
              applied: "h-1",
              applied_at: "2026-11-23T10:15:02Z",
              state: "applied",
              reason: null,
              detail: null,
              mixed: false,
            },
          },
        },
      },
      {
        method: "GET",
        path: "/edges/edge-1/status",
        body: () => {
          edgeStatusReads += 1;
          return {
            edge: "edge-1",
            name: "edge-1",
            online: true,
            last_seen: "2026-11-23T10:15:06Z",
            config_generation: cfgGen,
            activation: null,
            rollout: {
              config: {
                kind: "config",
                target: "",
                published: cfgPublished,
                published_at: "2026-11-23T10:15:05Z",
                applied: cfgApplied,
                applied_at: "2026-11-23T10:15:06Z",
                state: "applied",
                reason: null,
                detail: null,
                mixed: false,
              },
              bundles: [],
              verdict_sets: [],
              secrets: null,
            },
          };
        },
      },
    ]);

    clearFollows();
    // Baseline cached in browser is `cfg-a`, edge already runs `cfg-b` (gen 9), operator saved `cfg-c` (gen 10).
    startFollow("bundle:b-ads", {
      what: "Bundle saved",
      baseline: new Map([["edge-1", "cfg-a"]]),
      effects: {
        builds: [],
        config_generation: 10,
        edge_configs: { "edge-1": "cfg-c" },
        edges: ["edge-1"],
        none: false,
      },
    });
    const { unmount, queryClient } = renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    // Wait until the `cfg-b` edge status response has actually arrived and rendered its mismatch
    // reason (not the initial "Reading its status..." placeholder) before checking waiting stages.
    await waitFor(() => {
      expect(edgeStatusReads).toBeGreaterThanOrEqual(1);
      expect(queryClient.getQueryData(["edges", "edge-1", "status"])).toMatchObject({
        rollout: { config: { published: "cfg-b" } },
      });
      expect(screen.getByText(/Waiting for core to publish the new configuration to this edge/i)).toBeInTheDocument();
      expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "waiting");
      expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "waiting");
    }, T);

    cfgPublished = "cfg-c";
    cfgApplied = "cfg-c";
    cfgGen = 10;
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: ["edges"] });
    });
    await waitFor(() => {
      expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
      expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done");
    }, T);
    unmount();
  });

  it("does not count a Core-held edge configuration as Published on an edge-only bundle save", async () => {
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    let isHeld = true;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 1_000_000,
      hot_max_mib: null,
    };
    mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null } },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: {
          ...baseStatus,
          bundle: "b-ads",
          status: "ok",
          building: false,
          head: "h-1",
          edges: {
            "edge-1": {
              published: "h-1",
              published_at: "2026-11-23T10:15:01Z",
              applied: "h-1",
              applied_at: "2026-11-23T10:15:02Z",
              state: "applied",
              reason: null,
              detail: null,
              mixed: false,
            },
          },
        },
      },
      {
        method: "GET",
        path: "/edges/edge-1/status",
        body: () =>
          isHeld
            ? {
                edge: "edge-1",
                name: "edge-1",
                online: true,
                last_seen: "2026-11-23T10:15:06Z",
                config_epoch: "epoch-1",
                config_generation: 9,
                config_held: { reason: "over_budget", message: "Bundle b-ads doesn't fit the edge's memory budgets." },
                config_held_generation: 10,
                activation: null,
                rollout: {
                  config: {
                    kind: "config",
                    target: "",
                    published: "cfg-old",
                    published_at: "2026-11-23T10:15:00Z",
                    applied: "cfg-old",
                    applied_at: "2026-11-23T10:15:01Z",
                    state: "applied",
                    reason: null,
                    detail: null,
                    mixed: false,
                  },
                  bundles: [],
                  verdict_sets: [],
                  secrets: null,
                },
              }
            : {
                edge: "edge-1",
                name: "edge-1",
                online: true,
                last_seen: "2026-11-23T10:15:10Z",
                config_epoch: "epoch-1",
                config_generation: 10,
                activation: null,
                rollout: {
                  config: {
                    kind: "config",
                    target: "",
                    published: "cfg-new",
                    published_at: "2026-11-23T10:15:09Z",
                    applied: "cfg-new",
                    applied_at: "2026-11-23T10:15:10Z",
                    state: "applied",
                    reason: null,
                    detail: null,
                    mixed: false,
                  },
                  bundles: [],
                  verdict_sets: [],
                  secrets: null,
                },
              },
      },
    ]);

    clearFollows();
    const activePolls = new Set<unknown>();
    const realSetInterval = window.setInterval.bind(window);
    const realClearInterval = window.clearInterval.bind(window);
    const setSpy = vi.spyOn(window, "setInterval").mockImplementation(((fn: TimerHandler, ms?: number, ...args: unknown[]) => {
      const handle = realSetInterval(fn, ms, ...args);
      if (ms === FOLLOW_POLL_MS) activePolls.add(handle);
      return handle;
    }) as typeof window.setInterval);
    const clearSpy = vi.spyOn(window, "clearInterval").mockImplementation(((handle?: number) => {
      activePolls.delete(handle);
      realClearInterval(handle);
    }) as typeof window.clearInterval);
    try {
      startFollow("bundle:b-ads", {
        what: "Bundle saved",
        baseline: new Map([["edge-1", "cfg-old"]]),
        effects: {
          builds: [],
          config_epoch: "epoch-1",
          config_generation: 10,
          edge_configs: { "edge-1": "cfg-new" },
          edges: ["edge-1"],
          none: false,
        },
      });
      const { unmount, queryClient } = renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => {
        expect(screen.getByText(/Bundle b-ads doesn't fit the edge's memory budgets\./i)).toBeInTheDocument();
        expect(screen.getByText("Held by core")).toBeInTheDocument();
        expect(screen.queryByText("Failed to apply")).not.toBeInTheDocument();
        const publishedLi = within(chain()).getByText("Published").closest("li");
        expect(publishedLi).toHaveAttribute("data-state", "failed");
        expect(publishedLi).toHaveTextContent("To 0 of 1 edge");
        expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "waiting");
        // Recoverable Core hold keeps follow polling active to observe recovery.
        expect(activePolls.size).toBeGreaterThanOrEqual(1);
      }, T);

      // Once Core clears the hold and publishes `cfg-new`, polling confirms recovery and stops.
      isHeld = false;
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: ["edges"] });
      });
      await waitFor(() => {
        expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
        expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done");
        expect(activePolls.size).toBe(0);
      }, T);
      unmount();
    } finally {
      clearSpy.mockRestore();
      setSpy.mockRestore();
    }
  });

  it("reports an edge configuration rejection on a mixed bundle+config save instead of marking every stage done", async () => {
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 1_000_000,
      hot_max_mib: null,
    };
    mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null } },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: {
          ...baseStatus,
          bundle: "b-ads",
          status: "ok",
          building: false,
          incarnation: "1",
          attempt: 2,
          built_config_seq: 2,
          attempt_config_seq: 2,
          built_definition_hash: "def-2",
          attempt_definition_hash: "def-2",
          attempt_saved_definition_hash: "def-2",
          head: "h-2",
          built_at: "2026-11-23T10:15:01Z",
          feed_runs: { "manual-block": 1 },
          edges: {
            "edge-1": {
              published: "h-2",
              published_at: "2026-11-23T10:15:01Z",
              applied: "h-2",
              applied_at: "2026-11-23T10:15:02Z",
              state: "applied",
              reason: null,
              detail: null,
              mixed: false,
            },
          },
        },
      },
      {
        method: "GET",
        path: "/edges/edge-1/status",
        body: {
          edge: "edge-1",
          name: "edge-1",
          online: true,
          last_seen: "2026-11-23T10:15:06Z",
          config_epoch: "epoch-1",
          config_generation: 10,
          activation: null,
          rollout: {
            config: {
              kind: "config",
              target: "",
              published: "cfg-new",
              published_at: "2026-11-23T10:15:05Z",
              applied: null,
              applied_at: null,
              state: "failed",
              reason: "rejected",
              detail: "config validation failed",
              mixed: false,
            },
            bundles: [],
            verdict_sets: [],
            secrets: null,
          },
        },
      },
    ]);

    clearFollows();
    startFollow("bundle:b-ads", {
      what: "Bundle saved",
      baseline: new Map([["edge-1", "cfg-old"]]),
      effects: {
        builds: ["b-ads"],
        build_definitions: { "b-ads": "def-2" },
        build_revisions: { "b-ads": "1:2" },
        config_epoch: "epoch-1",
        config_generation: 10,
        edge_configs: { "edge-1": "cfg-new" },
        edges: ["edge-1"],
        none: false,
      },
    });
    const { unmount } = renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => {
      expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done");
      expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
      expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "failed");
      expect(screen.getByText("Failed to apply")).toBeInTheDocument();
      expect(screen.getByText(/config validation failed/i)).toBeInTheDocument();
    }, T);
    unmount();
  });

  it("marks Published done and Applied not confirmed when Core publishes exact target to an online unconfirmed edge", async () => {
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 1_000_000,
      hot_max_mib: null,
    };
    mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null } },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: {
          ...baseStatus,
          bundle: "b-ads",
          status: "ok",
          building: false,
          head: "h-1",
          edges: {
            "edge-1": {
              published: "h-1",
              published_at: "2026-11-23T10:15:01Z",
              applied: "h-1",
              applied_at: "2026-11-23T10:15:02Z",
              state: "applied",
              reason: null,
              detail: null,
              mixed: false,
            },
          },
        },
      },
      {
        method: "GET",
        path: "/edges/edge-1/status",
        body: {
          edge: "edge-1",
          name: "edge-1",
          online: true,
          last_seen: "2026-11-23T10:15:06Z",
          config_epoch: "epoch-1",
          config_generation: 10,
          activation: null,
          rollout: {
            config: {
              kind: "config",
              target: "",
              published: "cfg-new",
              published_at: "2026-11-23T10:15:05Z",
              applied: null,
              applied_at: null,
              state: "unconfirmed",
              reason: "unknown",
              detail: null,
              mixed: false,
            },
            bundles: [],
            verdict_sets: [],
            secrets: null,
          },
        },
      },
    ]);

    clearFollows();
    startFollow("bundle:b-ads", {
      what: "Bundle saved",
      baseline: new Map([["edge-1", "cfg-old"]]),
      effects: {
        builds: [],
        config_epoch: "epoch-1",
        config_generation: 10,
        edge_configs: { "edge-1": "cfg-new" },
        edges: ["edge-1"],
        none: false,
      },
    });
    const { unmount } = renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => {
      const publishedLi = within(chain()).getByText("Published").closest("li");
      expect(publishedLi).toHaveAttribute("data-state", "done");
      expect(publishedLi).toHaveTextContent("To 1 of 1 edge");
      const appliedLi = within(chain()).getByText("Applied").closest("li");
      expect(appliedLi).toHaveAttribute("data-state", "unknown");
      expect(appliedLi).toHaveTextContent("On 0 of 1 edge");
    }, T);
    unmount();
  });

  it("keeps polling edge configuration on a mixed save when the build fails before the edge confirms config", async () => {
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    let configRejected = false;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 1_000_000,
      hot_max_mib: null,
    };
    mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "edge-1", name: "edge-1" }], next_cursor: null } },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: {
          ...baseStatus,
          bundle: "b-ads",
          status: "failed",
          error: "build failed",
          failed_at: "2026-11-23T10:15:01Z",
          building: false,
          incarnation: "1",
          attempt: 2,
          attempt_config_seq: 2,
          built_config_seq: 1,
          built_definition_hash: "def-1",
          attempt_definition_hash: "def-2",
          attempt_saved_definition_hash: "def-2",
          head: "h-1",
          built_at: "2026-11-23T10:10:00Z",
          feed_runs: { "manual-block": 1 },
          edges: {
            "edge-1": {
              published: "h-1",
              published_at: "2026-11-23T10:10:01Z",
              applied: "h-1",
              applied_at: "2026-11-23T10:10:02Z",
              state: "applied",
              reason: null,
              detail: null,
              mixed: false,
            },
          },
        },
      },
      {
        method: "GET",
        path: "/edges/edge-1/status",
        body: () =>
          configRejected
            ? {
                edge: "edge-1",
                name: "edge-1",
                online: true,
                last_seen: "2026-11-23T10:15:08Z",
                config_epoch: "epoch-1",
                config_generation: 10,
                activation: null,
                rollout: {
                  config: {
                    kind: "config",
                    target: "",
                    published: "cfg-new",
                    published_at: "2026-11-23T10:15:06Z",
                    applied: null,
                    applied_at: null,
                    state: "failed",
                    reason: "rejected",
                    detail: "edge rejected config",
                    mixed: false,
                  },
                  bundles: [],
                  verdict_sets: [],
                  secrets: null,
                },
              }
            : {
                edge: "edge-1",
                name: "edge-1",
                online: true,
                last_seen: "2026-11-23T10:15:03Z",
                config_epoch: "epoch-1",
                config_generation: 9,
                activation: null,
                rollout: {
                  config: {
                    kind: "config",
                    target: "",
                    published: "cfg-old",
                    published_at: "2026-11-23T10:10:00Z",
                    applied: "cfg-old",
                    applied_at: "2026-11-23T10:10:01Z",
                    state: "applied",
                    reason: null,
                    detail: null,
                    mixed: false,
                  },
                  bundles: [],
                  verdict_sets: [],
                  secrets: null,
                },
              },
      },
    ]);

    clearFollows();
    const activePolls = new Set<unknown>();
    const realSetInterval = window.setInterval.bind(window);
    const realClearInterval = window.clearInterval.bind(window);
    const setSpy = vi.spyOn(window, "setInterval").mockImplementation(((fn: TimerHandler, ms?: number, ...args: unknown[]) => {
      const handle = realSetInterval(fn, ms, ...args);
      if (ms === FOLLOW_POLL_MS) activePolls.add(handle);
      return handle;
    }) as typeof window.setInterval);
    const clearSpy = vi.spyOn(window, "clearInterval").mockImplementation(((handle?: number) => {
      activePolls.delete(handle);
      realClearInterval(handle);
    }) as typeof window.clearInterval);
    try {
      startFollow("bundle:b-ads", {
        what: "Bundle saved",
        baseline: new Map([["edge-1", "cfg-old"]]),
        effects: {
          builds: ["b-ads"],
          build_definitions: { "b-ads": "def-2" },
          build_revisions: { "b-ads": "1:2" },
          config_epoch: "epoch-1",
          config_generation: 10,
          edge_configs: { "edge-1": "cfg-new" },
          edges: ["edge-1"],
          none: false,
        },
      });
      const { unmount, queryClient } = renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => {
        expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed");
        expect(activePolls.size).toBeGreaterThanOrEqual(1);
      }, T);

      configRejected = true;
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: ["edges"] });
      });
      await waitFor(() => {
        expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed");
        expect(screen.getByText("Failed to apply")).toBeInTheDocument();
        expect(screen.getByText(/edge rejected config/i)).toBeInTheDocument();
        expect(activePolls.size).toBe(0);
      }, T);
      unmount();
    } finally {
      clearSpy.mockRestore();
      setSpy.mockRestore();
    }
  });

  it("keeps Applied waiting and polling active when an edge in d.edges is missing from the edge list", async () => {
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    let includeEdge2 = false;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 1_000_000,
      hot_max_mib: null,
    };
    mockApi([
      {
        method: "GET",
        path: "/edges",
        body: () => ({
          items: includeEdge2
            ? [
                { id: "edge-1", name: "edge-1" },
                { id: "edge-2", name: "edge-2" },
              ]
            : [{ id: "edge-1", name: "edge-1" }],
          next_cursor: null,
        }),
      },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: {
          ...baseStatus,
          bundle: "b-ads",
          status: "ok",
          building: false,
          incarnation: "1",
          attempt: 2,
          attempt_config_seq: 2,
          built_config_seq: 2,
          built_definition_hash: "def-2",
          attempt_definition_hash: "def-2",
          attempt_saved_definition_hash: "def-2",
          head: "h-2",
          built_at: "2026-11-23T10:15:01Z",
          feed_runs: { "manual-block": 1 },
          edges: {
            "edge-1": {
              published: "h-2",
              published_at: "2026-11-23T10:15:01Z",
              applied: "h-2",
              applied_at: "2026-11-23T10:15:02Z",
              state: "applied",
              reason: null,
              detail: null,
              mixed: false,
            },
            "edge-2": {
              published: "h-2",
              published_at: "2026-11-23T10:15:01Z",
              applied: "h-2",
              applied_at: "2026-11-23T10:15:02Z",
              state: "applied",
              reason: null,
              detail: null,
              mixed: false,
            },
          },
        },
      },
    ]);

    clearFollows();
    const activePolls = new Set<unknown>();
    const realSetInterval = window.setInterval.bind(window);
    const realClearInterval = window.clearInterval.bind(window);
    const setSpy = vi.spyOn(window, "setInterval").mockImplementation(((fn: TimerHandler, ms?: number, ...args: unknown[]) => {
      const handle = realSetInterval(fn, ms, ...args);
      if (ms === FOLLOW_POLL_MS) activePolls.add(handle);
      return handle;
    }) as typeof window.setInterval);
    const clearSpy = vi.spyOn(window, "clearInterval").mockImplementation(((handle?: number) => {
      activePolls.delete(handle);
      realClearInterval(handle);
    }) as typeof window.clearInterval);
    try {
      startFollow("bundle:b-ads", {
        what: "Bundle saved",
        effects: {
          builds: ["b-ads"],
          build_definitions: { "b-ads": "def-2" },
          build_revisions: { "b-ads": "1:2" },
          edges: ["edge-1", "edge-2"],
          none: false,
        },
      });
      const { unmount, queryClient } = renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => {
        expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done");
        expect(within(chain()).getByText("Published").closest("li")).toHaveAttribute("data-state", "done");
        const appliedLi = within(chain()).getByText("Applied").closest("li");
        expect(appliedLi).not.toHaveAttribute("data-state", "done");
        expect(appliedLi).toHaveTextContent("On 1 of 2 edges");
        expect(activePolls.size).toBeGreaterThanOrEqual(1);
      }, T);

      includeEdge2 = true;
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: ["edges"] });
      });
      await waitFor(() => {
        expect(within(chain()).getByText("Applied").closest("li")).toHaveAttribute("data-state", "done");
        expect(activePolls.size).toBe(0);
      }, T);
      unmount();
    } finally {
      clearSpy.mockRestore();
      setSpy.mockRestore();
    }
  });

  it("clears obsolete follows on incarnation reuse and does not restore earlier rollouts after a no-delivery save", async () => {
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    const bundleDef = {
      id: "b-ads",
      name: "Ads",
      purpose: "block",
      feeds: [{ feed: "manual-block", rule_types: null, tier: null }],
      max_shard_keys: 1_000_000,
      hot_max_mib: null,
    };
    mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles/b-ads", pure: true, body: bundleDef },
      {
        method: "GET",
        path: "/bundles/b-ads/status",
        body: {
          ...baseStatus,
          bundle: "b-ads",
          status: "ok",
          building: false,
          incarnation: "200",
          attempt: 1,
          attempt_config_seq: 1,
          built_config_seq: 1,
          built_definition_hash: "def-new-inc",
          attempt_definition_hash: "def-new-inc",
          attempt_saved_definition_hash: "def-new-inc",
          head: "h-new-inc",
          built_at: "2026-11-23T10:20:00Z",
          feed_runs: { "manual-block": 1 },
          edges: {},
        },
      },
    ]);

    clearFollows();
    const followKey = "bundle:b-ads";
    const { result: followSnap, unmount: unmountSnap } = renderHook(() => useFollow(followKey));
    try {
      // 1. Reused bundle ID (incarnation 200 replaces 100): obsolete follow clears and replacement's Built shows done.
      const oldId = startFollow(followKey, {
        what: "Old incarnation save",
        effects: {
          builds: ["b-ads"],
          build_definitions: { "b-ads": "def-old-inc" },
          build_revisions: { "b-ads": "100:4" },
          edges: [],
          none: false,
        },
      });
      expect(oldId).toBeGreaterThan(0);
      const { unmount } = renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => {
        expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done");
        expect(followSnap.current).toBeNull();
      }, T);

      // 2. Confirmed delivery follow superseded by a no-delivery save: dismissing the no-delivery
      //    follow must NOT restore the earlier delivery follow.
      act(() => {
        const earlierId = startFollow(followKey, { what: "Earlier delivery save", pendingWrite: true });
        followEffects(
          followKey,
          { builds: ["b-ads"], build_definitions: { "b-ads": "def-earlier" }, build_revisions: { "b-ads": "200:2" }, edges: [], none: false },
          earlierId,
        );
        const noDeliveryId = startFollow(followKey, { what: "Name-only save", pendingWrite: true });
        followEffects(followKey, { builds: [], edges: [], none: true }, noDeliveryId);
      });
      await waitFor(() => expect(followSnap.current).toBeNull(), T);
      expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done");
      unmount();
    } finally {
      unmountSnap();
    }
  });
});
