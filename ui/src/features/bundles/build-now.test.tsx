// Build now follows a build whose events come before its request's answer.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { buildProgress, buildRequestResult } from "./data";
import { qk } from "@/api/queries";
import type { BundleDetail } from "@/api/types";
import { mockApi, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { jobFrame } from "@/test/events";
import { socket, openSocket, reconnect, sleep } from "@/test/sockets";
import { buildCore } from "@/test/build-core";
// The pages these tests open (routes load them lazily), loaded with the file: vitest transforms a
// page's module on its first use, which took most of a first test's 8 s step (T, J1's "Build now")
// on a loaded machine. T then bounds the page's own rendering and reads, not that.
import "@/features/bundles/bundle-page";
import "@/features/feeds/feed-page";
import "@/features/feed-providers/provider-page";
import "@/features/feeds/feeds-page";
import "@/features/feeds/new-feed";

const T = { timeout: 8000 };


/** A job event as core sends it (test/events.ts `jobFrame`: JobEvent with its `run` and `dropped`). */
const job = jobFrame;

describe("Build now follows a build whose events come before its request's answer", () => {
  it("takes a start and end that arrive while the answer is delayed", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    const { fetchMock } = mockApi(b.routes);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      const answer = await fetchMock(req);
      if (req.method === "POST") await gate;
      return answer;
    });
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    b.finish();
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    await act(async () => release());
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
    vi.stubGlobal("fetch", fetchMock);
  }, 20000);

  it("takes a status read after the answer that shows the build done as its end (no events)", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures, { endsAtOnce: true });
    mockApi(b.routes);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Finished", undefined, T)).toBeInTheDocument();
  }, 20000);

  it("takes a build that failed again as before (a status equal to the one read before the click) as failed", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const failed = { building: false, status: "failed", error: "out of memory" };
    let building = false;
    mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          // It fails at once, as the last build did: the status reads as before.
          building = false;
          return { queued: true };
        },
      },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...(fixtures["/bundles/block-common/status"] as object), ...failed, building }) },
    ]);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    await screen.findAllByText("Build failed", undefined, T);
    openSocket();
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    expect(await within(progress).findByText(/^Failed/, undefined, T)).toBeInTheDocument();
    expect(progress).toHaveTextContent(/the reason is under Delivery to edges/i);
  }, 20000);

  async function startMockedBuildNow(user: ReturnType<typeof userEvent.setup>) {
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    const { calls } = mockApi(b.routes);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    return { calls };
  }

  async function expectNoMoreStatusPolls(calls: { method: string; path: string }[]) {
    const reads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;
    await sleep(500);
    const before = reads();
    await sleep(3500);
    expect(reads()).toBe(before);
  }

  function setupDurableBuildNow(opts: { inc: string; building: boolean; firstDurationMs: number; requestId: string }) {
    const { fixtures } = mockApi();
    const st: Record<string, unknown> = {
      ...(fixtures["/bundles/block-common/status"] as object),
      building: opts.building,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: opts.inc,
      attempt: 1,
      request_outcomes: [{ incarnation: opts.inc, from_seq: 1, to_seq: 1, attempt: 1, outcome: "ok", duration_ms: opts.firstDurationMs }],
    };
    const { calls } = mockApi([
      { method: "POST", path: "/bundles/block-common/build", status: 202, body: () => ({ queued: true, request_id: opts.requestId }) },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...st }) },
    ]);
    return { st, calls };
  }

  it("stops polling once the build's end was reported", async () => {
    const user = userEvent.setup();
    const { calls } = await startMockedBuildNow(user);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
    // The socket drops before a status read showed the end (the build still holds the bundle busy).
    act(() => socket().onclose?.());
    await expectNoMoreStatusPolls(calls);
  }, 20000);

  it("doesn't poll while the event socket is open", async () => {
    const user = userEvent.setup();
    const { calls } = await startMockedBuildNow(user);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Building now", undefined, T)).toBeInTheDocument();
    await expectNoMoreStatusPolls(calls);
  }, 20000);

  it("doesn't take a status read made while the request is unanswered as the build's end", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    const { fetchMock } = mockApi(b.routes);
    // The request is held before core takes it: a read meanwhile shows no build (none was asked for yet).
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = false;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "POST" && !held) {
        held = true;
        await gate;
      }
      return fetchMock(req);
    });
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    await waitFor(() => expect(held).toBe(true), T);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    act(() => socket().emit(job("feed_ingest", "other", "end", { dropped: 1 })));
    await sleep(300);
    expect(within(progress).getByText("Waiting for its turn")).toBeInTheDocument();
    await act(async () => release());
    await sleep(300);
    expect(within(screen.getByLabelText("Build progress")).getByText("Waiting for its turn")).toBeInTheDocument();
    vi.stubGlobal("fetch", fetchMock);
  }, 20000);

  it("shows no progress for a request core refused", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "POST", path: "/bundles/block-common/build", status: 503, body: { error: { code: "busy", message: "the heavy lane is full" } } }]);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    expect(await screen.findByText(/the heavy lane is full/, undefined, T)).toBeInTheDocument();
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    await sleep(200);
    expect(screen.queryByLabelText("Build progress")).toBeNull();
  }, 20000);

  it("refetches status on scheduler end/ok and reports failure when the compiler failed", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const st: Record<string, unknown> = {
      ...(fixtures["/bundles/block-common/status"] as object),
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      attempt: 1,
    };
    const { fetchMock } = mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          st.building = true;
          return { queued: true };
        },
      },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...st }) },
    ]);
    let holdPostEnd = false;
    let postEndStarted = false;
    let releasePostEnd!: () => void;
    const postEndGate = new Promise<void>((r) => (releasePostEnd = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (holdPostEnd && req.method === "GET" && new URL(req.url).pathname.endsWith("/bundles/block-common/status")) {
        postEndStarted = true;
        await postEndGate;
      }
      return fetchMock(req);
    });
    try {
      renderApp("/bundles/block-common");
      const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
      openSocket();
      await user.click(buildNow);
      act(() => socket().emit(job("bundle_build", "block-common", "start")));
      const progress = await screen.findByLabelText("Build progress", undefined, T);
      expect(await within(progress).findByText("Building now", undefined, T)).toBeInTheDocument();

      // Core's BuildJob catches compiler errors, writes status="failed", and returns Ok(Step::Done),
      // so the scheduler emits `end` with outcome "ok". Wait for the status refetch instead of trusting "ok".
      st.building = false;
      st.status = "failed";
      st.error = "out of memory";
      st.failed_at = "2026-11-24T09:00:00.000000Z";
      st.attempt = 2;
      holdPostEnd = true;
      act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500, outcome: "ok" })));
      await waitFor(() => expect(postEndStarted).toBe(true), T);
      expect(within(progress).getByText("Building now")).toBeInTheDocument();
      expect(within(progress).queryByText(/Finished/)).toBeNull();

      await act(async () => releasePostEnd());
      expect(await within(progress).findByText(/Failed after 2 s/, undefined, T)).toBeInTheDocument();
      expect(within(progress).queryByText(/Finished/)).toBeNull();
      const chain = screen.getByRole("list", { name: "Delivery to edges" });
      await waitFor(() => expect(within(chain).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  }, 20000);

  it("binds Build now to its durable request_id so an older run's end cannot settle it and a later retry cannot rewrite its failure", async () => {
    const user = userEvent.setup();
    // Incarnation > Number.MAX_SAFE_INTEGER to exercise string-preserving parsing of 64-bit SQLite random().
    const inc = "9007199254740993";
    const { st, calls } = setupDurableBuildNow({ inc, building: true, firstDurationMs: 600, requestId: `${inc}:2` });
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    await waitFor(() => expect(within(progress).getByText("Building now")).toBeInTheDocument(), T);

    // An older run finishes and emits end/ok; status still only reflects :1, so :2 must NOT settle.
    st.attempt = 2;
    const statusReads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;
    const beforeOlderEnd = statusReads();
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 900, outcome: "ok" })));
    await waitFor(() => expect(statusReads()).toBeGreaterThan(beforeOlderEnd), T);
    expect(within(progress).queryByText(/Finished/)).toBeNull();
    expect(within(progress).queryByText(/Failed/)).toBeNull();
    expect(within(progress).getByText("Building now")).toBeInTheDocument();

    // The accepted request (:2) now runs and fails durably.
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    st.building = false;
    st.status = "failed";
    st.error = "out of memory";
    st.failed_at = "2026-11-24T09:00:00.000000Z";
    st.attempt = 3;
    st.request_outcomes = [
      { incarnation: inc, from_seq: 1, to_seq: 1, attempt: 1, outcome: "ok", duration_ms: 600 },
      { incarnation: inc, from_seq: 2, to_seq: 2, attempt: 3, outcome: "failed", duration_ms: 1500 },
    ];
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 900, outcome: "ok" })));
    expect(await within(progress).findByText(/Failed after 2 s/, undefined, T)).toBeInTheDocument();
    expect(within(progress).queryByText(/Finished/)).toBeNull();

    // A later automatic retry succeeds and emits end/ok while preserving request_outcomes (:2, "failed"):
    // Build now retains its own failed outcome instead of being rewritten to "Finished",
    // while the bundle's Delivery to edges panel reflects the retried build's ok status.
    st.building = false;
    st.status = "ok";
    st.error = null;
    st.failed_at = null;
    st.attempt = 4;
    st.head = "h-retried";
    const beforeRetryEnd = statusReads();
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 400, outcome: "ok" })));
    await waitFor(() => expect(statusReads()).toBeGreaterThan(beforeRetryEnd), T);
    expect(within(progress).getByText(/Failed after 2 s/)).toBeInTheDocument();
    expect(within(progress).queryByText(/the reason is under Delivery to edges/i)).toBeNull();
    expect(within(progress).queryByText(/Edges keep the previous version/)).toBeNull();
    expect(within(progress).queryByText(/Finished/)).toBeNull();
    const chain = screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  }, 20000);

  it("distinguishes coalesced vs separate attempts with opposite outcomes across two tabs and never borrows WebSocket end duration", () => {
    const inc = "9007199254740993";
    // Attempt 2 failed for Tab 1 (seq 1); separate Attempt 3 succeeded for Tab 2 (seq 2);
    // Attempt 4 coalesced seqs [3..=4] and succeeded without duration_ms.
    const status = {
      bundle: "block-common",
      purpose: "block",
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc,
      attempt: 4,
      request_outcomes: [
        { incarnation: inc, from_seq: 1, to_seq: 1, attempt: 2, outcome: "failed", duration_ms: 1800 },
        { incarnation: inc, from_seq: 2, to_seq: 2, attempt: 3, outcome: "ok", duration_ms: 3400 },
        { incarnation: inc, from_seq: 3, to_seq: 4, attempt: 4, outcome: "ok" },
      ],
      feed_runs: {},
      edges: {},
      shards: [],
      ip_shards: [],
      safety_checks: [],
      open_alerts: 0,
    } as never;

    expect(buildRequestResult(`${inc}:1`, status)).toEqual({ kind: "failed", attempt: 2, durationMs: 1800 });
    expect(buildRequestResult(`${inc}:2`, status)).toEqual({ kind: "ok", attempt: 3, durationMs: 3400 });
    expect(buildRequestResult(`${inc}:3`, status)).toEqual({ kind: "ok", attempt: 4, durationMs: null });
    expect(buildRequestResult(`${inc}:4`, status)).toEqual({ kind: "ok", attempt: 4, durationMs: null });

    // A delayed unrelated WebSocket `job end { ms: 900 }` must NEVER attach its duration to any
    // request-id-tracked outcome: exact `duration_ms` from core is used when present, else `null`.
    const delayedEnd = { job: "bundle_build:block-common", kind: "bundle_build", target: "block-common", phase: "end", outcome: "ok", ms: 900, seen: 0 } as never;
    expect(buildProgress({ at: 1000, answered: 1, requestId: `${inc}:1`, settled: null }, delayedEnd, status)).toEqual({
      state: "failed",
      ms: 1800,
    });
    expect(buildProgress({ at: 1100, answered: 1, requestId: `${inc}:2`, settled: null }, delayedEnd, status)).toEqual({
      state: "done",
      ms: 3400,
    });
    expect(buildProgress({ at: 1200, answered: 1, requestId: `${inc}:3`, settled: null }, delayedEnd, status)).toEqual({
      state: "done",
      ms: null,
    });
    expect(buildProgress({ at: 1200, answered: 1, requestId: `${inc}:4`, settled: null }, delayedEnd, status)).toEqual({
      state: "done",
      ms: null,
    });
  });

  it("never lets a stale cached incarnation or stale cached 404 supersede a newly accepted Build now request", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const inc1 = "9007199254740993";
    const inc2 = "9007199254740994";
    const st: Record<string, unknown> = {
      ...(fixtures["/bundles/block-common/status"] as object),
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc1,
      attempt: 1,
      request_outcomes: [],
    };
    let deletedAfterSuccess = false;
    const { fetchMock } = mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => ({ queued: true, request_id: `${inc2}:1` }),
      },
      {
        method: "GET",
        path: "/bundles/block-common/status",
        body: () => deletedAfterSuccess ? reply(404, { error: { code: "not_found", message: "no such bundle" } }) : { ...st },
      },
    ]);
    let holdPostAccept = false;
    let postAcceptStarted = false;
    let releasePostAccept!: () => void;
    let postAcceptGate = new Promise<void>((r) => (releasePostAccept = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (holdPostAccept && req.method === "GET" && new URL(req.url).pathname.endsWith("/bundles/block-common/status")) {
        postAcceptStarted = true;
        await postAcceptGate;
      }
      return fetchMock(req);
    });
    try {
      // Case A: page holds stale cached inc1 status; bundle is recreated as inc2 externally before Build now.
      const first = renderApp("/bundles/block-common");
      const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
      await screen.findByRole("list", { name: "Delivery to edges" }, T);
      openSocket();

      holdPostAccept = true;
      await user.click(buildNow);
      await waitFor(() => expect(postAcceptStarted).toBe(true), T);
      const progress = await screen.findByLabelText("Build progress", undefined, T);
      // Stale cached inc1 data MUST NOT replace or supersede the newly accepted inc2:1 request.
      expect(within(progress).queryByText("Bundle was recreated; the earlier build outcome is no longer available")).toBeNull();
      expect(within(progress).queryByText("Replaced by a newer build before it finished")).toBeNull();
      expect(within(progress).getByText("Waiting for its turn")).toBeInTheDocument();

      // Post-acceptance status arrives with inc2's completed outcome (plus a delayed unrelated WS end with ms: 900).
      st.incarnation = inc2;
      st.attempt = 1;
      st.request_outcomes = [{ incarnation: inc2, from_seq: 1, to_seq: 1, attempt: 1, outcome: "ok", duration_ms: 3400 }];
      act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 900, outcome: "ok" })));
      holdPostAccept = false;
      await act(async () => releasePostAccept());
      expect(await within(progress).findByText("Finished in 3 s", undefined, T)).toBeInTheDocument();
      expect(within(progress).queryByText("Bundle was recreated; the earlier build outcome is no longer available")).toBeNull();
      expect(within(progress).queryByText("Replaced by a newer build before it finished")).toBeNull();
      deletedAfterSuccess = true;
      const key = ["bundles", "block-common", "status"];
      await act(async () => {
        await first.queryClient.refetchQueries({ queryKey: key, exact: true });
        await sleep(0);
      });
      expect(first.queryClient.getQueryState(key)?.status).toBe("error");
      expect(within(progress).getByText("Finished in 3 s")).toBeInTheDocument();
      first.unmount();
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }

    // Case B: page holds a stale cached 404 status error from a prior deletion; bundle is recreated
    // as inc2 and Build now is accepted before a post-acceptance status read completes.
    let status404 = true;
    const stRecreated: Record<string, unknown> = {
      ...(fixtures["/bundles/block-common/status"] as object),
      building: false,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc2,
      attempt: 1,
      request_outcomes: [{ incarnation: inc2, from_seq: 1, to_seq: 1, attempt: 1, outcome: "ok" }],
    };
    const { fetchMock: fetchMock2 } = mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          status404 = false;
          return { queued: true, request_id: `${inc2}:1` };
        },
      },
      {
        method: "GET",
        path: "/bundles/block-common/status",
        body: () => (status404 ? reply(404, { error: { code: "not_found", message: "no such bundle" } }) : { ...stRecreated }),
      },
    ]);
    holdPostAccept = false;
    postAcceptStarted = false;
    postAcceptGate = new Promise<void>((r) => (releasePostAccept = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (holdPostAccept && req.method === "GET" && new URL(req.url).pathname.endsWith("/bundles/block-common/status")) {
        postAcceptStarted = true;
        await postAcceptGate;
      }
      return fetchMock2(req);
    });
    try {
      renderApp("/bundles/block-common");
      const buildNow2 = await screen.findByRole("button", { name: /Build now/ }, T);
      await screen.findByText(/no such bundle/i, undefined, T);
      openSocket();

      holdPostAccept = true;
      await user.click(buildNow2);
      await waitFor(() => expect(postAcceptStarted).toBe(true), T);
      const progress2 = await screen.findByLabelText("Build progress", undefined, T);
      // Stale cached 404 MUST NOT mark newly accepted inc2:1 removed or superseded.
      expect(within(progress2).queryByText("Bundle was removed; its build outcome is no longer available")).toBeNull();
      expect(within(progress2).queryByText("Replaced by a newer build before it finished")).toBeNull();
      expect(within(progress2).getByText("Waiting for its turn")).toBeInTheDocument();

      // Release post-acceptance status (omitting duration_ms, even with a delayed WS end carrying ms: 900).
      act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 900, outcome: "ok" })));
      holdPostAccept = false;
      await act(async () => releasePostAccept());
      expect(await within(progress2).findByText("Finished", undefined, T)).toBeInTheDocument();
      expect(within(progress2).queryByText(/Finished in/)).toBeNull();
    } finally {
      vi.stubGlobal("fetch", fetchMock2);
    }
  }, 20000);

  it("distinguishes incarnation replacement, 404 deletion, and actual scheduler supersession in Build now", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const inc1 = "9007199254740993";
    const inc2 = "9007199254740994";
    let deleted = false;
    const st: Record<string, unknown> = {
      ...(fixtures["/bundles/block-common/status"] as object),
      building: true,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc1,
      attempt: 1,
      request_outcomes: [],
    };
    mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => ({ queued: true, request_id: `${inc1}:1` }),
      },
      {
        method: "GET",
        path: "/bundles/block-common/status",
        body: () => (deleted ? reply(404, { error: { code: "not_found", message: "no such bundle" } }) : { ...st }),
      },
    ]);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    await waitFor(() => expect(within(progress).getByText("Building now")).toBeInTheDocument(), T);

    // Bundle is deleted and recreated with a new incarnation: observing a different incarnation
    // reports recreation honestly without claiming a newer build interrupted the prior request.
    st.incarnation = inc2;
    st.building = false;
    st.status = "never";
    st.attempt = 0;
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 200, outcome: "ok" })));
    expect(
      await within(progress).findByText("Bundle was recreated; the earlier build outcome is no longer available", undefined, T),
    ).toBeInTheDocument();
    expect(within(progress).queryByText("Replaced by a newer build before it finished")).toBeNull();
    expect(within(progress).getByRole("button", { name: "Dismiss" })).toBeInTheDocument();

    // Dismiss and verify 404 deletion settles an in-flight ask with neutral removal wording
    // (NOT "Replaced by a newer build", which requires actual scheduler supersession evidence).
    await user.click(within(progress).getByRole("button", { name: "Dismiss" }));
    st.incarnation = inc1;
    st.building = true;
    await user.click(buildNow);
    const progress2 = await screen.findByLabelText("Build progress", undefined, T);
    deleted = true;
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 100, outcome: "ok" })));
    expect(
      await within(progress2).findByText("Bundle was removed; its build outcome is no longer available", undefined, T),
    ).toBeInTheDocument();
    expect(within(progress2).queryByText("Replaced by a newer build before it finished")).toBeNull();
    expect(within(progress2).getByRole("button", { name: "Dismiss" })).toBeInTheDocument();

    // Actual scheduler supersession (`outcome: "superseded"`) reports supersession directly.
    expect(
      buildProgress(
        { at: 1000, answered: 1, requestId: null, settled: null },
        { job: "bundle_build:block-common", kind: "bundle_build", target: "block-common", phase: "end", outcome: "superseded", ms: 50, seen: 2 } as never,
        undefined,
      ),
    ).toEqual({ state: "superseded" });
  }, 20000);

  it("does not let a late unrelated WebSocket end/failed settle a durable Build now waiting in backoff, and settles once its own outcome arrives", async () => {
    const user = userEvent.setup();
    const inc = "9007199254740993";
    const { st, calls } = setupDurableBuildNow({ inc, building: false, firstDurationMs: 400, requestId: `${inc}:2` });
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    expect(await within(progress).findByText("Waiting for its turn", undefined, T)).toBeInTheDocument();

    // While `inc:2` is waiting in retry backoff (`building: false`, not yet in `request_outcomes`),
    // a late unrelated WebSocket `job end` with `outcome: "failed"` arrives and triggers a post-answer refetch.
    // It MUST NOT settle `inc:2` as failed.
    const statusReads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;
    const beforeLateFail = statusReads();
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 750, outcome: "failed" })));
    await waitFor(() => expect(statusReads()).toBeGreaterThan(beforeLateFail), T);
    expect(within(progress).queryByText(/^Failed/)).toBeNull();
    expect(within(progress).queryByText(/Finished/)).toBeNull();
    expect(within(progress).getByText("Waiting for its turn")).toBeInTheDocument();

    // After a retry (or core restart + reconnect) durably completes `inc:2`, its exact outcome settles cleanly.
    await reconnect(() => {
      st.attempt = 2;
      st.request_outcomes = [
        { incarnation: inc, from_seq: 1, to_seq: 1, attempt: 1, outcome: "ok", duration_ms: 400 },
        { incarnation: inc, from_seq: 2, to_seq: 2, attempt: 2, outcome: "ok", duration_ms: 2100 },
      ];
    });
    expect(await within(progress).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
  }, 20000);

  it("distinguishes an outcome evicted outside the 64-attempt retention window from a superseded incarnation, latches it, and allows dismissal", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const inc = "9007199254740993";
    const incOther = "9007199254740994";

    // Unit-level distinction: same incarnation with minFromSeq > want.seq is "evicted",
    // whereas changed incarnation is "replaced" (not scheduler "superseded").
    const evictedStatus = {
      ...(fixtures["/bundles/block-common/status"] as object),
      incarnation: inc,
      building: true,
      request_outcomes: Array.from({ length: 64 }, (_, i) => ({
        incarnation: inc,
        from_seq: i + 2,
        to_seq: i + 2,
        attempt: i + 2,
        outcome: "ok",
        duration_ms: 100,
      })),
    } as never;
    expect(buildRequestResult(`${inc}:1`, evictedStatus)).toEqual({ kind: "evicted" });
    expect(
      buildRequestResult(`${inc}:1`, { ...(evictedStatus as object), incarnation: incOther, request_outcomes: [] } as never),
    ).toEqual({ kind: "replaced" });

    // Routed UI test: click Build now (seq 1), then 64 newer attempts age seq 1 out of retention.
    let deletedLater = false;
    const st: Record<string, unknown> = {
      ...(fixtures["/bundles/block-common/status"] as object),
      building: true,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc,
      attempt: 1,
      request_outcomes: [],
    };
    mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => ({ queued: true, request_id: `${inc}:1` }),
      },
      {
        method: "GET",
        path: "/bundles/block-common/status",
        body: () => (deletedLater ? reply(404, { error: { code: "not_found", message: "no such bundle" } }) : { ...st }),
      },
    ]);
    const view = renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    await waitFor(() => expect(within(progress).getByText("Building now")).toBeInTheDocument(), T);

    // 64 newer attempts push seq 1 outside core's bounded retention window (even while build #66 runs).
    st.attempt = 65;
    st.building = true;
    st.request_outcomes = Array.from({ length: 64 }, (_, i) => ({
      incarnation: inc,
      from_seq: i + 2,
      to_seq: i + 2,
      attempt: i + 2,
      outcome: "ok",
      duration_ms: 120,
    }));
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 120, outcome: "ok" })));
    expect(
      await within(progress).findByText("Completed earlier; its outcome is no longer retained", undefined, T),
    ).toBeInTheDocument();
    expect(within(progress).queryByText("Replaced by a newer build before it finished")).toBeNull();
    const dismiss = within(progress).getByRole("button", { name: "Dismiss" });
    expect(dismiss).toBeInTheDocument();

    // Latched: a later 404 deletion does not rewrite the retained-window message to "superseded".
    deletedLater = true;
    const key = ["bundles", "block-common", "status"];
    await act(async () => {
      await view.queryClient.refetchQueries({ queryKey: key, exact: true });
      await sleep(0);
    });
    expect(within(progress).getByText("Completed earlier; its outcome is no longer retained")).toBeInTheDocument();

    // Dismissing clears the banner cleanly.
    await user.click(dismiss);
    expect(screen.queryByLabelText("Build progress")).toBeNull();
  }, 20000);

  it("keeps a latched Build now failure in the banner while showing current Built done after replacement or retention eviction", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const inc1 = "9007199254740993";
    const inc2 = "9007199254740994";
    const st: Record<string, unknown> = {
      ...(fixtures["/bundles/block-common/status"] as object),
      head: null,
      built_at: null,
      building: true,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc1,
      attempt: 1,
      request_outcomes: [],
    };
    const { calls } = mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => ({ queued: true, request_id: `${inc1}:1` }),
      },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...st }) },
    ]);
    const statusReads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;

    const { queryClient } = renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);

    // 1. Build now fails and latches in the banner while Built reflects the failure; because
    //    Delivery currently shows attempt 2's failure, the Delivery hint is present.
    st.building = false;
    st.status = "failed";
    st.error = "feed read failed";
    st.attempt = 2;
    st.request_outcomes = [{ incarnation: inc1, from_seq: 1, to_seq: 1, attempt: 2, outcome: "failed", duration_ms: 1900 }];
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1900, outcome: "ok" })));
    expect(await within(progress).findByText(/Failed after 2 s/, undefined, T)).toBeInTheDocument();
    expect(progress).toHaveTextContent(/the reason is under Delivery to edges/i);
    expect(progress).not.toHaveTextContent(/previous version/i);
    const chain = screen.getByRole("list", { name: "Delivery to edges" });
    expect(chain).not.toHaveTextContent(/previous version/i);
    await waitFor(() => expect(within(chain).getByText("Built").closest("li")).toHaveAttribute("data-state", "failed"), T);

    // 2. 64 newer successful builds evict seq 1 from retention: banner keeps historical failure
    //    WITHOUT promising details under current Delivery, while Delivery shows `Built: done`.
    st.status = "ok";
    st.built_at = new Date().toISOString();
    st.error = null;
    st.attempt = 66;
    st.head = "h-evicted-ok";
    st.request_outcomes = Array.from({ length: 64 }, (_, i) => ({
      incarnation: inc1,
      from_seq: i + 2,
      to_seq: i + 2,
      attempt: i + 3,
      outcome: "ok",
      duration_ms: 100,
    }));
    const beforeEvict = statusReads();
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 100, outcome: "ok" })));
    await waitFor(() => expect(statusReads()).toBeGreaterThan(beforeEvict), T);
    expect(within(progress).getByText("Failed after 2 s")).toBeInTheDocument();
    expect(within(progress).queryByText(/the reason is under Delivery to edges/i)).toBeNull();
    expect(within(progress).queryByText(/Edges keep the previous version/)).toBeNull();
    await waitFor(() => expect(within(chain).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);

    // 3. Bundle is deleted & recreated (`inc2`) and succeeds: wait for `inc2` to reach query cache,
    //    then verify banner keeps the factual historical request failure until dismissed while Delivery shows `Built: done`.
    st.incarnation = inc2;
    st.status = "ok";
    st.error = null;
    st.attempt = 1;
    st.head = "h-replacement-ok";
    st.request_outcomes = [];
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 150, outcome: "ok" })));
    await waitFor(
      () => expect(queryClient.getQueryData<BundleDetail>(qk.bundle("block-common", "status"))?.incarnation).toBe(inc2),
      T,
    );
    expect(within(progress).getByText("Failed after 2 s")).toBeInTheDocument();
    expect(within(progress).queryByText(/the reason is under Delivery to edges/i)).toBeNull();
    await waitFor(() => expect(within(chain).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  }, 20000);

  it("keeps fallback polling active when a later start event replaces end while status reads are failing", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup();
      const inc = "9007199254740993";
      const { fixtures } = mockApi();
      const st: Record<string, unknown> = {
        ...(fixtures["/bundles/block-common/status"] as Record<string, unknown>),
        building: false,
        status: "ok",
        incarnation: inc,
        attempt: 1,
        request_outcomes: [],
      };
      let failStatus = false;
      mockApi([
        {
          method: "GET",
          path: "/bundles/block-common/status",
          refuses: true,
          body: () => (failStatus ? reply(503, { error: { code: "unavailable", message: "status down" } }) : { ...st }),
        },
        { method: "POST", path: "/bundles/block-common/build", status: 202, body: () => ({ queued: true, request_id: `${inc}:1` }) },
      ]);
      renderApp("/bundles/block-common");
      const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
      openSocket();
      failStatus = true;
      await user.click(buildNow);
      const progress = await screen.findByLabelText("Build progress", undefined, T);
      // Original build finishes while status reads fail, then a newer build's `start` replaces `end`.
      act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 500, outcome: "ok" })));
      act(() => socket().emit(job("bundle_build", "block-common", "start")));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(100);
      });
      // Status recovers without any further WebSocket event: fallback polling fetches the durable outcome.
      st.attempt = 2;
      st.request_outcomes = [{ incarnation: inc, from_seq: 1, to_seq: 1, attempt: 2, outcome: "ok", duration_ms: 1400 }];
      failStatus = false;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3200);
      });
      expect(await within(progress).findByText("Finished in 1 s", undefined, T)).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  }, 20000);
});
