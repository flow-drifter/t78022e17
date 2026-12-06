// Build now follows a build whose events come before its request's answer.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { buildProgress, buildRequestResult } from "./data";
import { mockApi, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { jobFrame } from "@/test/events";
import { socket, openSocket, sleep } from "@/test/sockets";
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
    expect(progress).toHaveTextContent(/the reason is under Delivery to edges/);
  }, 20000);

  it("stops polling once the build's end was reported", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    const { calls } = mockApi(b.routes);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
    // The socket drops before a status read showed the end (the build still holds the bundle busy).
    act(() => socket().onclose?.());
    const reads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;
    await sleep(500);
    const before = reads();
    await sleep(3500);
    expect(reads()).toBe(before);
  }, 20000);

  it("doesn't poll while the event socket is open", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    const { calls } = mockApi(b.routes);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Building now", undefined, T)).toBeInTheDocument();
    const reads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;
    await sleep(500);
    const before = reads();
    await sleep(3500);
    expect(reads()).toBe(before);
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
    const { fixtures } = mockApi();
    // Incarnation > Number.MAX_SAFE_INTEGER to exercise string-preserving parsing of 64-bit SQLite random().
    const inc = "9007199254740993";
    const st: Record<string, unknown> = {
      ...(fixtures["/bundles/block-common/status"] as object),
      building: true,
      status: "ok",
      error: null,
      failed_at: null,
      incarnation: inc,
      attempt: 1,
      request_outcomes: [{ incarnation: inc, seqs: [1], attempt: 1, outcome: "ok" }],
    };
    const { calls } = mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => ({ queued: true, request_id: `${inc}:2` }),
      },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...st }) },
    ]);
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
      { incarnation: inc, seqs: [1], attempt: 1, outcome: "ok" },
      { incarnation: inc, seqs: [2], attempt: 3, outcome: "failed" },
    ];
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500, outcome: "ok" })));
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
    expect(within(progress).queryByText(/Finished/)).toBeNull();
    const chain = screen.getByRole("list", { name: "Delivery to edges" });
    await waitFor(() => expect(within(chain).getByText("Built").closest("li")).toHaveAttribute("data-state", "done"), T);
  }, 20000);

  it("distinguishes coalesced vs separate attempts with opposite outcomes across two tabs", () => {
    const inc = "9007199254740993";
    // Attempt 2 failed for Tab 1 (seq 1); separate Attempt 3 succeeded for Tab 2 (seq 2);
    // Attempt 4 coalesced seqs [3, 4] and succeeded.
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
        { incarnation: inc, seqs: [1], attempt: 2, outcome: "failed" },
        { incarnation: inc, seqs: [2], attempt: 3, outcome: "ok" },
        { incarnation: inc, seqs: [3, 4], attempt: 4, outcome: "ok" },
      ],
      feed_runs: {},
      edges: {},
      shards: [],
      ip_shards: [],
      safety_checks: [],
      open_alerts: 0,
    } as never;

    expect(buildRequestResult(`${inc}:1`, status)).toEqual({ kind: "failed", attempt: 2 });
    expect(buildRequestResult(`${inc}:2`, status)).toEqual({ kind: "ok", attempt: 3 });
    expect(buildRequestResult(`${inc}:3`, status)).toEqual({ kind: "ok", attempt: 4 });
    expect(buildRequestResult(`${inc}:4`, status)).toEqual({ kind: "ok", attempt: 4 });

    // Tab 1 reading status only after Attempt 4 ended still sees its own failed outcome (and does
    // not attach Attempt 4's duration to Attempt 2's failure).
    const laterEnd = { job: "bundle_build:block-common", kind: "bundle_build", target: "block-common", phase: "end", outcome: "ok", ms: 400, seen: 0 } as never;
    expect(buildProgress({ at: 1000, answered: 1, requestId: `${inc}:1`, settled: null }, laterEnd, status)).toEqual({
      state: "failed",
      ms: null,
    });
    // Tab 2 sees its separate "ok" outcome.
    expect(buildProgress({ at: 1100, answered: 1, requestId: `${inc}:2`, settled: null }, laterEnd, status)).toEqual({
      state: "done",
      ms: null,
    });
    // Both coalesced tabs (3 and 4) see "done".
    expect(buildProgress({ at: 1200, answered: 1, requestId: `${inc}:3`, settled: null }, undefined, status)).toEqual({
      state: "done",
      ms: null,
    });
    expect(buildProgress({ at: 1200, answered: 1, requestId: `${inc}:4`, settled: null }, undefined, status)).toEqual({
      state: "done",
      ms: null,
    });
  });

  it("gives an obsolete Build now ask a terminal superseded result when the bundle incarnation changes or is deleted", async () => {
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

    // Bundle is deleted and recreated with a new incarnation: the obsolete ask settles terminally.
    st.incarnation = inc2;
    st.building = false;
    st.status = "never";
    st.attempt = 0;
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 200, outcome: "ok" })));
    expect(await within(progress).findByText("Replaced by a newer build before it finished", undefined, T)).toBeInTheDocument();
    expect(within(progress).getByRole("button", { name: "Dismiss" })).toBeInTheDocument();

    // Dismiss and verify 404 deletion also settles an in-flight ask terminally instead of hanging.
    await user.click(within(progress).getByRole("button", { name: "Dismiss" }));
    st.incarnation = inc1;
    st.building = true;
    await user.click(buildNow);
    const progress2 = await screen.findByLabelText("Build progress", undefined, T);
    deleted = true;
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 100, outcome: "ok" })));
    expect(await within(progress2).findByText("Replaced by a newer build before it finished", undefined, T)).toBeInTheDocument();
  }, 20000);
});
