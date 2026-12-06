// Bundles (DESIGN §9 journeys 3 and 9: add lists to a bundle and follow them to the edges): several
// feeds picked and added together, what the change does said before it is saved, the outcome
// kept on the page, and the change followed.
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { BundleDef, BundleDetail } from "@/api/types";
import { FOLLOW_POLL_MS, clearFollows, useFollow } from "@/features/rollout/follow";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { jobFrame } from "@/test/events";
import { openSocket, socket } from "@/test/sockets";
import { renderApp } from "@/test/render";
import { builtStage, followBuildState } from "./delivery";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;

afterEach(() => clearFollows());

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
      const settledReads = statusReads();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      expect(statusReads()).toBe(settledReads);
    } finally {
      vi.useRealTimers();
    }
  });

  it("follows a replacement build after a previous failure through to its own failure and then stops polling", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup();
      const base = mockApi().fixtures;
      const baseStatus = base["/bundles/block-common/status"] as Rec;
      let statusBody: Rec = {
        ...baseStatus,
        bundle: "b-ads",
        building: false,
        status: "failed",
        error: "out of memory",
        head: "h-old",
        built_at: "2026-11-23T09:00:00Z",
        feed_runs: { "manual-block": 7 },
        edges: {},
      };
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

    // An overlapping earlier build that finished with a different built_definition_hash than
    // desired_definition_hash cannot settle the newer saved config even if head/built_at/attempt advanced.
    expect(
      followBuildState({
        id: "b-ads",
        bundle: sameFeeds,
        d: {
          ...okPrev,
          head: "h-prior-overlap",
          built_at: "2026-11-23T10:00:00Z",
          attempt: 2,
          desired_definition_hash: "def-2",
          built_definition_hash: "def-1",
          attempt_definition_hash: "def-1",
        },
        follow: { id: 4, what: "Bundle saved", since: 4000 },
        baseline: { ...okBaseline, attempt: 1, desiredDefinitionHash: "def-1", builtDefinitionHash: "def-1", attemptDefinitionHash: "def-1" },
        fromPreSave: true,
        sawBuilding: true,
        buildingSeenAt: 0,
        report: { job: "bundle_build:b-ads", kind: "bundle_build", target: "b-ads", phase: "end", outcome: "ok", ms: 200, seen: 5 } as never,
      }),
    ).toEqual({ waiting: true });

    // A replacement failing identically after a core restart (attempt reset, failed_at changed) settles once hashes match.
    expect(
      followBuildState({
        id: "b-ads",
        bundle,
        d: {
          ...failedPrev,
          attempt: 1,
          failed_at: "2026-11-23T10:05:00.000000Z",
          desired_definition_hash: "def-2",
          attempt_definition_hash: "def-2",
        },
        follow: { id: 5, what: "Feeds saved", since: 5000 },
        baseline: {
          status: "failed",
          head: "h-old",
          builtAt: "2026-11-23T09:00:00Z",
          error: "out of memory",
          failedAt: "2026-11-23T09:00:00.000000Z",
          building: false,
          attempt: 1,
          desiredDefinitionHash: "def-1",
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
  });

  it("refetches status on scheduler end/ok and reports compiler failure in BundleDelivery", async () => {
    const user = userEvent.setup();
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Rec;
    let statusBody: Rec = {
      ...baseStatus,
      bundle: "b-ads",
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      attempt: 1,
      desired_definition_hash: "def-1",
      built_definition_hash: "def-1",
      attempt_definition_hash: "def-1",
      head: "h-old",
      built_at: "2026-11-23T09:00:00Z",
      feed_runs: { "manual-block": 7 },
      edges: {},
    };
    const { fetchMock } = core([{ method: "GET", path: "/bundles/b-ads/status", body: () => ({ ...statusBody }) }]);
    let holdPostEnd = false;
    let postEndStarted = false;
    let releasePostEnd!: () => void;
    const postEndGate = new Promise<void>((r) => (releasePostEnd = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (holdPostEnd && req.method === "GET" && new URL(req.url).pathname.endsWith("/bundles/b-ads/status")) {
        postEndStarted = true;
        await postEndGate;
      }
      return fetchMock(req);
    });
    try {
      renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
      openSocket();

      const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
      await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
      statusBody = { ...statusBody, desired_definition_hash: "def-2" };
      await user.click(screen.getByRole("button", { name: "Save feeds" }));
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

      act(() => socket().emit(jobFrame("bundle_build", "b-ads", "start")));
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "active"), T);

      // Compiler failed and persisted status="failed", then BuildJob returned Ok(Step::Done) so scheduler emitted end/ok.
      statusBody = {
        ...statusBody,
        building: false,
        status: "failed",
        error: "budget exceeded",
        failed_at: "2026-11-23T10:00:00.000000Z",
        attempt: 2,
        attempt_definition_hash: "def-2",
      };
      holdPostEnd = true;
      act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 700, outcome: "ok" })));
      await waitFor(() => expect(postEndStarted).toBe(true), T);
      expect(within(chain()).getByText("Built").closest("li")).not.toHaveAttribute("data-state", "done");

      await act(async () => releasePostEnd());
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);
      expect(screen.getByText("budget exceeded")).toBeInTheDocument();
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("does not let a delayed prior scheduler end/ok settle a newer saved bundle config with unchanged baseline", async () => {
    const user = userEvent.setup();
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Rec;
    let statusBody: Rec = {
      ...baseStatus,
      bundle: "b-ads",
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      attempt: 1,
      desired_definition_hash: "def-1",
      built_definition_hash: "def-1",
      attempt_definition_hash: "def-1",
      head: "h-old",
      built_at: "2026-11-23T09:00:00Z",
      feed_runs: { "manual-block": 7 },
      edges: {},
    };
    const { calls } = core([{ method: "GET", path: "/bundles/b-ads/status", body: () => ({ ...statusBody }) }]);
    renderApp("/bundles/b-ads");
    const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
    openSocket();

    // Edit bundle settings (same feed list) and save.
    await user.click(screen.getByRole("tab", { name: "Settings" }));
    const nameInput = await screen.findByLabelText("Name", undefined, T);
    await user.clear(nameInput);
    await user.type(nameInput, "Ads and trackers updated");
    statusBody = { ...statusBody, desired_definition_hash: "def-2" };
    await user.click(screen.getByRole("button", { name: "Save bundle" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);

    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

    // Delayed prior end/ok arrives while core still reports the pre-save build (attempt 1, def-1).
    const beforeDelayed = calls.filter((c) => c.method === "GET" && c.path === "/bundles/b-ads/status").length;
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 300, outcome: "ok" })));
    await waitFor(() => expect(calls.filter((c) => c.method === "GET" && c.path === "/bundles/b-ads/status").length).toBeGreaterThan(beforeDelayed), T);
    expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

    // Once the newer definition's build actually finishes, delivery settles.
    statusBody = {
      ...statusBody,
      building: false,
      status: "ok",
      attempt: 2,
      head: "h-new",
      built_at: "2026-11-23T11:00:00Z",
      built_definition_hash: "def-2",
      attempt_definition_hash: "def-2",
    };
    act(() => socket().emit(jobFrame("bundle_build", "b-ads", "end", { ms: 500, outcome: "ok" })));
    await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  });

  it("distinguishes an identical replacement failure between polls with the socket closed via attempt and definition hash", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup();
      const base = mockApi().fixtures;
      const baseStatus = base["/bundles/block-common/status"] as Rec;
      const frozenFailedAt = "2026-11-23T09:00:00.000000Z";
      let statusBody: Rec = {
        ...baseStatus,
        bundle: "b-ads",
        building: false,
        status: "failed",
        error: "out of memory",
        failed_at: frozenFailedAt,
        attempt: 1,
        desired_definition_hash: "def-1",
        built_definition_hash: "def-0",
        attempt_definition_hash: "def-1",
        head: "h-old",
        built_at: "2026-11-23T08:00:00Z",
        feed_runs: { "manual-block": 7 },
        edges: {},
      };
      // Socket intentionally never opened (closed socket / polling-only path).
      const { calls } = core([{ method: "GET", path: "/bundles/b-ads/status", body: () => ({ ...statusBody }) }]);
      renderApp("/bundles/b-ads");
      const chain = () => screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);

      const candidates = await screen.findByRole("table", { name: "Feeds that can be added" }, T);
      await user.click(within(candidates).getByRole("button", { name: "Add OISD small" }));
      statusBody = { ...statusBody, desired_definition_hash: "def-2" };
      await user.click(screen.getByRole("button", { name: "Save feeds" }));
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting"), T);

      // First poll: prior attempt (def-1) is still all that finished, so Built keeps waiting.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "waiting");

      // Between polls, the replacement build for def-2 runs and fails with the exact same error
      // and exact same frozen timestamp, without building: true ever being observed on a poll.
      statusBody = {
        ...statusBody,
        building: false,
        status: "failed",
        error: "out of memory",
        failed_at: frozenFailedAt,
        attempt: 2,
        attempt_definition_hash: "def-2",
      };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      await waitFor(() => expect(within(chain()).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);

      // Once settled on the replacement's failure, polling stops.
      const reads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/b-ads/status").length;
      const settledReads = reads();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(FOLLOW_POLL_MS + 500);
      });
      expect(reads()).toBe(settledReads);
    } finally {
      vi.useRealTimers();
    }
  });
});
