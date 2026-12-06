// Job events: progress, and Check now's fallback when they don't come.
import { describe, expect, it, vi } from "vitest";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { mockApi } from "@/test/mock-api";
import { jobFrame } from "@/test/events";
import { renderApp } from "@/test/render";
import { applyEvent, resync, useEventStream, useJobReports } from "@/api/events";
import { qk, useJobs } from "@/api/queries";
import type { JobsView } from "@/api/types";
import { jobState } from "@/components/common/job-progress";
import { socket, openSocket, reconnect, sleep } from "@/test/sockets";

const T = { timeout: 8000 };

/** Opens the page's event socket: call once the page shows (the app creates it as it mounts). */

/** A job event as core sends it (test/events.ts `jobFrame`: JobEvent with its `run` and `dropped`). */
const job = jobFrame;

// ---------------------------------------------------------------------------------------------

// F2: a plain list's rule policy and safety_check_against when importing a new manual feed (feeds.md §4):
// A plain list's rule handling and reference bundles at import: features/feeds/pages.test.tsx.
// What an export and a MISP list send at import: features/feeds/pages.test.tsx.

// F8: rule policy tooltips are core's descriptions:
// Rule handling is explained in place, not in a tooltip: features/feeds/pages.test.tsx.

describe("job events", () => {
  it("set the jobs view without a request, and a bundle build's refresh its status", () => {
    const qc = new QueryClient();
    const spy: unknown[] = [];
    const orig = qc.invalidateQueries.bind(qc);
    qc.invalidateQueries = (f?: { queryKey?: unknown }) => {
      spy.push(f?.queryKey);
      return orig(f as never);
    };
    applyEvent(qc, job("feed_ingest", "manual-block", "start"));
    expect(qc.getQueryData(qk.jobs)).toEqual({ light_depth: 0, light_dropped: 0, heavy_depth: 0, heavy_dropped: 0, heavy_completed: 30, heavy_failed: 0, heavy_running: "feed_ingest:manual-block" });
    expect(spy).toEqual([]);
    applyEvent(qc, job("bundle_build", "block-common", "end"));
    expect(spy).toEqual(expect.arrayContaining([qk.bundleStatus, qk.bundle("block-common", "status")]));
    expect((qc.getQueryData(qk.jobs) as { heavy_running: unknown }).heavy_running).toBeNull();
    expect(jobState({ phase: "end", outcome: "failed", ms: 3000 })).toBe("failed after 3 s");
    expect(jobState({ phase: "end", outcome: "superseded", ms: 10 })).toMatch(/superseded/);
  });

  it("are kept per job, at most 50, the job reported last at the end", () => {
    const qc = new QueryClient();
    const { result } = renderHook(
      () => {
        useEventStream();
        return useJobReports(0, (j) => j.kind === "feed_ingest");
      },
      { wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> },
    );
    act(() => socket().open());
    for (let i = 0; i < 60; i++) act(() => socket().emit(job("feed_ingest", `f${i}`, "end")));
    act(() => socket().emit(job("feed_ingest", "f59", "start")));
    act(() => socket().emit(job("bundle_build", "b", "start")));
    act(() => socket().emit(job("feed_ingest", "f30", "end", { outcome: "failed" })));
    expect(result.current).toHaveLength(50);
    expect(result.current.map((r) => r.job).slice(-3)).toEqual(["feed_ingest:f58", "feed_ingest:f59", "feed_ingest:f30"]);
    expect(result.current.at(-1)!.outcome).toBe("failed");
    expect(result.current.find((r) => r.job === "feed_ingest:f59")!.phase).toBe("start");
  });

  it("Build now follows its build: queued, running, then how it ended", async () => {
    const user = userEvent.setup();
    // core's status says `building` from the request to the build's end (compiler busy).
    let building = false;
    const { fixtures } = mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          building = true;
          return { queued: true };
        },
      },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...(fixtures["/bundles/block-common/status"] as object), building }) },
    ]);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    expect(within(progress).getByText("Waiting for its turn")).toBeInTheDocument();
    // Another bundle's build isn't this one's.
    act(() => socket().emit(job("bundle_build", "allow-common", "start")));
    await sleep(100);
    expect(within(progress).getByText("Waiting for its turn")).toBeInTheDocument();
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    expect(await within(progress).findByText("Building now", undefined, T)).toBeInTheDocument();
    building = false;
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    expect(await within(progress).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
    // Build now again: its own build is followed from the start.
    await user.click(screen.getByRole("button", { name: /Build now/ }));
    expect(await within(screen.getByLabelText("Build progress")).findByText("Waiting for its turn", undefined, T)).toBeInTheDocument();
  });

  it("Build now doesn't take a status read before it as its build's result", async () => {
    const user = userEvent.setup();
    let building = false;
    const { fetchMock, fixtures } = mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          building = true;
          return { queued: true };
        },
      },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...(fixtures["/bundles/block-common/status"] as object), building }) },
    ]);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    await screen.findAllByText("Built", undefined, T);
    // The status read before the click says no build runs; reads after it are held.
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/bundles/block-common/status")) await gate;
      return fetchMock(req);
    });
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    await sleep(200);
    expect(within(progress).getByText("Waiting for its turn")).toBeInTheDocument();
    release();
    vi.stubGlobal("fetch", fetchMock);
  });

  it("Build now polls the bundle's status while the event socket is down", async () => {
    const user = userEvent.setup();
    let building = false;
    const { fixtures } = mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          building = true;
          return { queued: true };
        },
      },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...(fixtures["/bundles/block-common/status"] as object), building, status: "failed", error: "out of memory" }) },
    ]);
    renderApp("/bundles/block-common");
    await user.click(await screen.findByRole("button", { name: /Build now/ }, T));
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    expect(within(progress).getByText("Waiting for its turn")).toBeInTheDocument();
    building = false;
    expect(await within(progress).findByText(/^Failed\./, undefined, { timeout: 6000 })).toBeInTheDocument();
  }, 15000);

  it("Check now shows the check until core's status says it ended, and its feeds' runs from job events", async () => {
    const user = userEvent.setup();
    let checking = true;
    const { fixtures } = mockApi([
      { method: "POST", path: "/feed-providers/hagezi/check", status: 202, body: { result: "started" } },
      { method: "GET", path: "/feed-providers/hagezi/status", body: () => ({ ...(fixtures["/feed-providers/hagezi/status"] as object), checking }) },
      {
        method: "GET",
        path: "/feeds",
        body: () => ({
          items: [...(fixtures["/feeds"] as { items: object[] }).items, { ...(fixtures["/feeds/manual-block"] as object), id: "hagezi-tif", name: "HaGeZi TIF", provider: "hagezi", file: "adblock/tif.txt", system: false }],
          next_cursor: null,
        }),
      },
    ]);
    renderApp("/feed-providers/hagezi");
    const checkNow = await screen.findByRole("button", { name: /Check now/ }, T);
    openSocket();
    await user.click(checkNow);
    const progress = await screen.findByLabelText("Check progress", undefined, T);
    expect(within(progress).getByText("Checking now")).toBeInTheDocument();
    // A run of another feed isn't the provider's.
    act(() => socket().emit(job("feed_ingest", "manual-block", "start")));
    act(() => socket().emit(job("feed_ingest", "hagezi-tif", "start")));
    expect(await within(progress).findByText("HaGeZi TIF", undefined, T)).toBeInTheDocument();
    expect(within(progress).queryByText("manual-block")).toBeNull();
    checking = false;
    act(() => socket().emit(job("feed_ingest", "hagezi-tif", "end", { ms: 800 })));
    expect(await within(progress).findByText("finished in 800 ms", undefined, T)).toBeInTheDocument();
    expect(await within(progress).findByText("Check finished", undefined, { timeout: 6000 })).toBeInTheDocument();
  }, 15000);
});

describe("Check now's fallback", () => {
  it("doesn't take a status read before the click as the check's end", async () => {
    const user = userEvent.setup();
    let checking = false;
    const { fetchMock, fixtures } = mockApi([
      {
        method: "POST",
        path: "/feed-providers/hagezi/check",
        status: 202,
        body: () => {
          checking = true;
          return { result: "started" };
        },
      },
      { method: "GET", path: "/feed-providers/hagezi/status", body: () => ({ ...(fixtures["/feed-providers/hagezi/status"] as object), checking }) },
    ]);
    renderApp("/feed-providers/hagezi");
    const checkNow = await screen.findByRole("button", { name: /Check now/ }, T);
    await screen.findByText("When it is checked", undefined, T);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/feed-providers/hagezi/status")) await gate;
      return fetchMock(req);
    });
    await user.click(checkNow);
    const progress = await screen.findByLabelText("Check progress", undefined, T);
    await sleep(200);
    expect(within(progress).getByText("Checking now")).toBeInTheDocument();
    release();
    vi.stubGlobal("fetch", fetchMock);
  });

  it("shows no progress for a check scheduled later", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "POST", path: "/feed-providers/hagezi/check", status: 202, body: { result: "scheduled", at: "2026-11-24T01:00:00Z" } }]);
    renderApp("/feed-providers/hagezi");
    await user.click(await screen.findByRole("button", { name: /Check now/ }, T));
    expect(await screen.findByText(/Scheduled for/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByLabelText("Check progress")).toBeNull();
  });
});

describe("delayed job snapshots vs newer GET /jobs (offline cache & transport)", () => {
  it("reconciles without rolling back when a delayed lower-counter job frame lands after reconnect, then applies live frames with zero extra reads", async () => {
    let jobsReply: JobsView = {
      light_depth: 0,
      light_dropped: 0,
      heavy_depth: 0,
      heavy_dropped: 0,
      heavy_completed: 30,
      heavy_failed: 0,
      heavy_running: null,
    };
    const { calls } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    qc.setQueryData(qk.bundleStatus, { seeded: true });
    qc.setQueryData(qk.bundle("block-common", "status"), { seeded: true });

    const { result } = renderHook(
      () => {
        useEventStream();
        const jobs = useJobs();
        const reports = useJobReports(0, (j) => j.kind === "bundle_build");
        return { jobs, reports };
      },
      { wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> },
    );

    openSocket();
    await waitFor(() => expect(result.current.jobs.data?.heavy_completed).toBe(30), T);

    // On reconnect, core's GET /jobs already reflects later completions/failures before a
    // delayed older `job` snapshot reaches the browser.
    jobsReply = {
      light_depth: 0,
      light_dropped: 1,
      heavy_depth: 0,
      heavy_dropped: 1,
      heavy_completed: 35,
      heavy_failed: 2,
      heavy_running: null,
    };
    await reconnect();
    await waitFor(() => expect(result.current.jobs.data?.heavy_completed).toBe(35), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    const readsAfterReconnect = calls.filter((c) => c.path === "/jobs").length;

    // Delayed older snapshot arrives after GET /jobs landed.
    act(() =>
      socket().emit(
        job("bundle_build", "block-common", "start", {
          light_depth: 4,
          light_dropped: 0,
          heavy_depth: 2,
          heavy_dropped: 0,
          heavy_completed: 30,
          heavy_failed: 0,
          heavy_running: "bundle_build:block-common",
        }),
      ),
    );

    // Cache never rolls back to the delayed snapshot, preserves lifecycle reports and bundle
    // invalidations, and reconciles with one bounded GET /jobs.
    expect(qc.getQueryData(qk.jobs)).toEqual(jobsReply);
    expect(result.current.reports).toHaveLength(1);
    expect(result.current.reports[0]?.job).toBe("bundle_build:block-common");
    expect(result.current.reports[0]?.phase).toBe("start");
    expect(qc.getQueryState(qk.bundleStatus)?.isInvalidated).toBe(true);
    expect(qc.getQueryState(qk.bundle("block-common", "status"))?.isInvalidated).toBe(true);
    await waitFor(() => expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReconnect + 1), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    expect(qc.getQueryData(qk.jobs)).toEqual(jobsReply);

    // Once reconciliation settled, steady-state live frames apply immediately with 0 extra reads.
    const readsAfterReconcile = calls.filter((c) => c.path === "/jobs").length;
    act(() =>
      socket().emit(
        job("bundle_build", "block-common", "start", {
          light_depth: 0,
          light_dropped: 1,
          heavy_depth: 0,
          heavy_dropped: 1,
          heavy_completed: 35,
          heavy_failed: 2,
          heavy_running: "bundle_build:block-common",
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBe("bundle_build:block-common");
    act(() =>
      socket().emit(
        job("bundle_build", "block-common", "end", {
          light_depth: 0,
          light_dropped: 1,
          heavy_depth: 0,
          heavy_dropped: 1,
          heavy_completed: 36,
          heavy_failed: 2,
          heavy_running: null,
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(36);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReconcile);
  });

  it("does not roll back a settled GET /jobs on delayed equal-counter running/depth differences, and converges for newer post-reconnect frames", async () => {
    let jobsReply: JobsView = {
      light_depth: 0,
      light_dropped: 0,
      heavy_depth: 0,
      heavy_dropped: 0,
      heavy_completed: 30,
      heavy_failed: 0,
      heavy_running: null,
    };
    const { calls } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { result } = renderHook(
      () => {
        useEventStream();
        return useJobs();
      },
      { wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> },
    );

    openSocket();
    await waitFor(() => expect(result.current.data?.heavy_completed).toBe(30), T);

    // 1. Settled reconnect GET /jobs says idle (depth 0, running null); a delayed equal-counter
    //    frame carrying stale running/depth values arrives afterwards.
    await reconnect();
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    const readsAfterReconnect1 = calls.filter((c) => c.path === "/jobs").length;

    act(() =>
      socket().emit(
        job("bundle_build", "block-common", "start", {
          light_depth: 3,
          light_dropped: 0,
          heavy_depth: 2,
          heavy_dropped: 0,
          heavy_completed: 30,
          heavy_failed: 0,
          heavy_running: "bundle_build:block-common",
        }),
      ),
    );
    // Must not roll back to the delayed equal-counter snapshot; reconciles via one bounded read.
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
    await waitFor(() => expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReconnect1 + 1), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);

    // 2. Settled reconnect GET /jobs followed by a genuinely newer equal-counter `start` frame
    //    (core is actually running the job now): bounded reconciliation converges to the live
    //    running state, and the following `end` frame applies directly with 0 extra reads.
    await reconnect();
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    const readsAfterReconnect2 = calls.filter((c) => c.path === "/jobs").length;

    jobsReply = {
      ...jobsReply,
      heavy_depth: 1,
      heavy_running: "bundle_build:allow-common",
    };
    act(() =>
      socket().emit(
        job("bundle_build", "allow-common", "start", {
          light_depth: 0,
          light_dropped: 0,
          heavy_depth: 1,
          heavy_dropped: 0,
          heavy_completed: 30,
          heavy_failed: 0,
          heavy_running: "bundle_build:allow-common",
        }),
      ),
    );
    await waitFor(() => expect(result.current.data?.heavy_running).toBe("bundle_build:allow-common"), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReconnect2 + 1);

    const readsBeforeEnd = calls.filter((c) => c.path === "/jobs").length;
    act(() =>
      socket().emit(
        job("bundle_build", "allow-common", "end", {
          light_depth: 0,
          light_dropped: 0,
          heavy_depth: 0,
          heavy_dropped: 0,
          heavy_completed: 31,
          heavy_failed: 0,
          heavy_running: null,
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(31);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsBeforeEnd);

    // 3. Unsolicited periodic/manual GET /jobs settles while socket is open; a delayed
    //    equal-counter frame with stale running/depth still reconciles instead of rolling back.
    jobsReply = {
      light_depth: 0,
      light_dropped: 0,
      heavy_depth: 0,
      heavy_dropped: 0,
      heavy_completed: 31,
      heavy_failed: 0,
      heavy_running: null,
    };
    await act(async () => {
      await qc.refetchQueries({ queryKey: qk.jobs, exact: true });
    });
    const readsAfterPoll = calls.filter((c) => c.path === "/jobs").length;
    act(() =>
      socket().emit(
        job("bundle_build", "stale-job", "start", {
          light_depth: 1,
          light_dropped: 0,
          heavy_depth: 1,
          heavy_dropped: 0,
          heavy_completed: 31,
          heavy_failed: 0,
          heavy_running: "bundle_build:stale-job",
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();
    await waitFor(() => expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterPoll + 1), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
  });

  it("recovers from counter rollover or reset without resync via bounded reconciliation instead of stalling", async () => {
    let jobsReply: JobsView = {
      light_depth: 0,
      light_dropped: 0,
      heavy_depth: 0,
      heavy_dropped: 0,
      heavy_completed: 100,
      heavy_failed: 3,
      heavy_running: null,
    };
    const { calls } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { result } = renderHook(
      () => {
        useEventStream();
        return useJobs();
      },
      { wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> },
    );

    openSocket();
    await waitFor(() => expect(result.current.data?.heavy_completed).toBe(100), T);
    const readsBeforeRollover = calls.filter((c) => c.path === "/jobs").length;

    // Counters wrap/reset to 0 WITHOUT a resync invalidating `qk.jobs`.
    jobsReply = {
      light_depth: 0,
      light_dropped: 0,
      heavy_depth: 0,
      heavy_dropped: 0,
      heavy_completed: 0,
      heavy_failed: 0,
      heavy_running: "bundle_build:after-reset",
    };
    act(() =>
      socket().emit(
        job("bundle_build", "after-reset", "start", {
          light_depth: 0,
          light_dropped: 0,
          heavy_depth: 0,
          heavy_dropped: 0,
          heavy_completed: 0,
          heavy_failed: 0,
          heavy_running: "bundle_build:after-reset",
        }),
      ),
    );
    // Bounded reconciliation adopts the reset counter from GET /jobs.
    await waitFor(() => expect(result.current.data?.heavy_completed).toBe(0), T);
    expect(result.current.data?.heavy_running).toBe("bundle_build:after-reset");
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsBeforeRollover + 1);

    // Subsequent live frames after rollover apply immediately with 0 extra reads.
    const readsAfterRollover = calls.filter((c) => c.path === "/jobs").length;
    act(() =>
      socket().emit(
        job("bundle_build", "after-reset", "end", {
          light_depth: 0,
          light_dropped: 0,
          heavy_depth: 0,
          heavy_dropped: 0,
          heavy_completed: 1,
          heavy_failed: 0,
          heavy_running: null,
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(1);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterRollover);

    // Explicit `resync(qc, true)` (instance recovery) also stays clean.
    jobsReply = { ...jobsReply, heavy_completed: 0, heavy_running: null };
    act(() => resync(qc, true));
    await waitFor(() => expect(result.current.data?.heavy_completed).toBe(0), T);
    act(() =>
      socket().emit(
        job("bundle_build", "block-common", "end", {
          heavy_completed: 1,
          heavy_failed: 0,
          heavy_running: null,
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(1);
  });

  it("coalesces successive delayed and newer job frames colliding with an in-flight GET /jobs without rolling back or flickering", async () => {
    let release!: () => void;
    let gate: Promise<void> | null = null;
    let jobsReply: JobsView = {
      light_depth: 0,
      light_dropped: 0,
      heavy_depth: 0,
      heavy_dropped: 0,
      heavy_completed: 30,
      heavy_failed: 0,
      heavy_running: null,
    };
    const { calls, fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs") && gate) {
        const pending = gate;
        gate = null;
        // Capture core's response before the later `job` frames arrive so the in-flight reconnect
        // read truly delivers the older snapshot while the coalesced follow-up delivers the newer.
        const resp = await fetchMock(req);
        await pending;
        return resp;
      }
      return fetchMock(req);
    });
    try {
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      const { result } = renderHook(
        () => {
          useEventStream();
          return useJobs();
        },
        { wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> },
      );
      openSocket();
      await waitFor(() => expect(result.current.data?.heavy_completed).toBe(30), T);

      // Hold the reconnect's GET /jobs while BOTH a delayed equal-counter `start` AND a newer
      // `end` arrive successively on the socket.
      gate = new Promise<void>((r) => {
        release = r;
      });
      jobsReply = { ...jobsReply, heavy_completed: 30, heavy_running: null, heavy_depth: 0 };
      const readsBeforeReconnect = calls.filter((c) => c.path === "/jobs").length;
      await reconnect();
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("fetching"), T);
      await waitFor(() => expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsBeforeReconnect + 1), T);

      act(() => {
        socket().emit(
          job("bundle_build", "stale-job", "start", {
            heavy_completed: 30,
            heavy_failed: 0,
            heavy_running: "bundle_build:stale-job",
            heavy_depth: 1,
          }),
        );
        socket().emit(
          job("bundle_build", "new-job", "end", {
            heavy_completed: 32,
            heavy_failed: 0,
            heavy_running: null,
            heavy_depth: 0,
          }),
        );
      });
      // Stale buffered `heavy_running` does not flicker over the in-flight read.
      expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();

      // When the in-flight reconnect read settles with 30, the coalesced follow-up read runs and
      // converges to core's latest state (32) with only 1 follow-up GET /jobs for both frames.
      jobsReply = {
        ...jobsReply,
        heavy_completed: 32,
        heavy_failed: 0,
        heavy_running: null,
        heavy_depth: 0,
      };
      await act(async () => release());
      await waitFor(() => expect(result.current.data?.heavy_completed).toBe(32), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
      expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsBeforeReconnect + 2);

      // Subsequent live frames apply immediately with 0 extra reads.
      const readsAfterConverge = calls.filter((c) => c.path === "/jobs").length;
      act(() =>
        socket().emit(
          job("bundle_build", "next-job", "start", {
            heavy_completed: 32,
            heavy_failed: 0,
            heavy_running: "bundle_build:next-job",
            heavy_depth: 1,
          }),
        ),
      );
      expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBe("bundle_build:next-job");
      expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterConverge);
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });
});
