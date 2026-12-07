// Job events: progress, and Check now's fallback when they don't come.
import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider, QueryObserver } from "@tanstack/react-query";
import { mockApi } from "@/test/mock-api";
import { jobFrame } from "@/test/events";
import { renderApp } from "@/test/render";
import { applyEvent, resync, useEventStream, useJobReports } from "@/api/events";
import { JOBS_CONFIRM_TIMEOUT_MS, qk, useJobs } from "@/api/queries";
import {
  acceptJobsHttpRead,
  advanceJobsResyncFence,
  applyJobsEvent,
  beginJobsHttpRead,
  endJobsHttpRead,
  isJobsConfirmationPending,
  reconcileJobsQuery,
} from "@/api/jobs-order";
import { nextOrder } from "@/api/order";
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
    const first = job("feed_ingest", "manual-block", "start");
    applyEvent(qc, first);
    expect(qc.getQueryData(qk.jobs)).toEqual({
      snapshot_epoch: first.data.snapshot_epoch,
      snapshot_seq: first.data.snapshot_seq,
      light_depth: 0,
      light_dropped: 0,
      heavy_depth: 0,
      heavy_dropped: 0,
      heavy_completed: 30,
      heavy_failed: 0,
      heavy_running: "feed_ingest:manual-block",
    });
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

describe("ordered JobsView snapshots across HTTP GET /jobs and WebSocket job frames", () => {
  const view = (epoch: string, seq: number, overrides: Partial<JobsView> = {}): JobsView => ({
    snapshot_epoch: epoch,
    snapshot_seq: seq,
    light_depth: 0,
    light_dropped: 0,
    heavy_depth: 0,
    heavy_dropped: 0,
    heavy_completed: 30,
    heavy_failed: 0,
    heavy_running: null,
    ...overrides,
  });

  it("settles one foreign epoch with a read sent after its first frame", () => {
    const qc = new QueryClient();
    const current = view("current", 1);
    qc.setQueryData(qk.jobs, acceptJobsHttpRead(qc, nextOrder(), current));
    expect(applyJobsEvent(qc, view("buffered", 1))).toBe("reconcile");
    const sent = nextOrder();
    for (let seq = 2; seq <= 5; ++seq) applyJobsEvent(qc, view("buffered", seq));
    qc.setQueryData(qk.jobs, acceptJobsHttpRead(qc, sent, current));
    expect(applyJobsEvent(qc, view("buffered", 6))).toBe("skipped");
    expect(qc.getQueryData(qk.jobs)).toEqual(current);
    qc.clear();
  });

  it("rejects multiple delayed equal-counter frames at first open and reconnect with zero extra reads while keeping lifecycle reports, invalidations and newer equal-counter frames live", async () => {
    let jobsReply = view("epoch-a", 20, { heavy_completed: 30, heavy_running: null });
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
    await waitFor(() => expect(result.current.jobs.data?.snapshot_seq).toBe(20), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    const readsAtFirstOpen = calls.filter((c) => c.path === "/jobs").length;

    // 1. Multiple delayed equal-counter buffered frames arrive at first open (seq 17, 18, 19 <= 20):
    //    NONE roll back `qk.jobs`, 0 extra GET /jobs reads fire, yet lifecycle reports & bundle
    //    status invalidations still run for every skipped snapshot.
    act(() => {
      socket().emit(job("bundle_build", "block-common", "start", { ...view("epoch-a", 17, { light_depth: 3, heavy_depth: 2, heavy_running: "bundle_build:block-common" }) }));
      socket().emit(job("bundle_build", "allow-common", "start", { ...view("epoch-a", 18, { light_depth: 1, heavy_depth: 1, heavy_running: "bundle_build:allow-common" }) }));
      socket().emit(job("bundle_build", "warn-common", "end", { ...view("epoch-a", 19, { light_depth: 2, heavy_depth: 1, heavy_running: "bundle_build:warn-common" }) }));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAtFirstOpen);
    expect(result.current.reports.map((r) => r.job)).toEqual([
      "bundle_build:block-common",
      "bundle_build:allow-common",
      "bundle_build:warn-common",
    ]);
    expect(qc.getQueryState(qk.bundleStatus)?.isInvalidated).toBe(true);
    expect(qc.getQueryState(qk.bundle("block-common", "status"))?.isInvalidated).toBe(true);

    // 2. Genuinely newer equal-counter frame (seq 21 > 20) applies immediately with 0 extra reads.
    act(() =>
      socket().emit(
        job("bundle_build", "live-one", "start", {
          ...view("epoch-a", 21, { heavy_depth: 1, heavy_running: "bundle_build:live-one" }),
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(21);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBe("bundle_build:live-one");
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAtFirstOpen);

    // 3. Reconnect settles at seq 40 -> multiple delayed frames (lower-counter seq 30 AND
    //    equal-counter seq 38, 39) are all skipped with 0 extra reads; newer equal-counter seq 41
    //    and completion seq 42 apply immediately with 0 extra reads.
    jobsReply = view("epoch-a", 40, { heavy_completed: 35, heavy_failed: 2, heavy_dropped: 1, light_dropped: 1, heavy_running: null });
    await reconnect();
    await waitFor(() => expect(result.current.jobs.data?.snapshot_seq).toBe(40), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    const readsAfterReconnect = calls.filter((c) => c.path === "/jobs").length;

    act(() => {
      socket().emit(job("bundle_build", "old-lower", "start", { ...view("epoch-a", 30, { heavy_completed: 30, heavy_running: "bundle_build:old-lower" }) }));
      socket().emit(job("bundle_build", "old-eq-1", "start", { ...view("epoch-a", 38, { heavy_completed: 35, heavy_failed: 2, heavy_dropped: 1, light_dropped: 1, heavy_depth: 2, heavy_running: "bundle_build:old-eq-1" }) }));
      socket().emit(job("bundle_build", "old-eq-2", "start", { ...view("epoch-a", 39, { heavy_completed: 35, heavy_failed: 2, heavy_dropped: 1, light_dropped: 1, light_depth: 4, heavy_running: "bundle_build:old-eq-2" }) }));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterReconnect);

    act(() => {
      socket().emit(job("bundle_build", "fresh", "start", { ...view("epoch-a", 41, { heavy_completed: 35, heavy_failed: 2, heavy_dropped: 1, light_dropped: 1, heavy_depth: 1, heavy_running: "bundle_build:fresh" }) }));
      socket().emit(job("bundle_build", "fresh", "end", { ...view("epoch-a", 42, { heavy_completed: 36, heavy_failed: 2, heavy_dropped: 1, light_dropped: 1, heavy_depth: 0, heavy_running: null }) }));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(42);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(36);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterReconnect);
  });

  it("prevents a slow in-flight passive poll GET /jobs from rolling back newer WS frames, and rejects delayed frames after a passive poll settles", async () => {
    let release!: () => void;
    let gate: Promise<void> | null = null;
    let jobsReply = view("epoch-a", 10, { heavy_completed: 30, heavy_running: null });
    const { calls, fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs") && gate) {
        const pending = gate;
        gate = null;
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
      await waitFor(() => expect(result.current.data?.snapshot_seq).toBe(10), T);

      // 1. Passive poll starts (captures seq 12 on core), while live WS frames advance cache to
      //    seq 15 and 16 before the slow poll resolves: slow poll must NOT roll back seq 16.
      jobsReply = view("epoch-a", 12, { heavy_completed: 30, heavy_running: "bundle_build:mid" });
      gate = new Promise<void>((r) => {
        release = r;
      });
      const refetchPromise = qc.refetchQueries({ queryKey: qk.jobs, exact: true });
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("fetching"), T);

      act(() => {
        socket().emit(job("bundle_build", "newer", "start", { ...view("epoch-a", 15, { heavy_completed: 31, heavy_running: "bundle_build:newer" }) }));
        socket().emit(job("bundle_build", "newer", "end", { ...view("epoch-a", 16, { heavy_completed: 32, heavy_running: null }) }));
      });
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(16);

      await act(async () => {
        release();
        await refetchPromise;
      });
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(16);
      expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(32);
      expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();

      // 2. Passive poll settles ahead at seq 20 -> multiple delayed equal-counter frames (seq 18,
      //    19) are skipped with 0 extra reads.
      jobsReply = view("epoch-a", 20, { heavy_completed: 32, heavy_depth: 0, heavy_running: null });
      await act(async () => {
        await qc.refetchQueries({ queryKey: qk.jobs, exact: true });
      });
      const readsAfterPoll = calls.filter((c) => c.path === "/jobs").length;
      act(() => {
        socket().emit(job("bundle_build", "stale-1", "start", { ...view("epoch-a", 18, { heavy_completed: 32, heavy_depth: 2, heavy_running: "bundle_build:stale-1" }) }));
        socket().emit(job("bundle_build", "stale-2", "start", { ...view("epoch-a", 19, { heavy_completed: 32, light_depth: 3, heavy_running: "bundle_build:stale-2" }) }));
      });
      expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
      expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterPoll);
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("handles inactive cache reactivation without letting delayed frames clear staleness or overwrite the reactivated read", async () => {
    let jobsReply = view("epoch-a", 10, { heavy_completed: 30, heavy_running: null });
    const { calls } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    renderHook(() => useEventStream(), { wrapper });
    const firstMount = renderHook(() => useJobs(), { wrapper });

    openSocket();
    await waitFor(() => expect(firstMount.result.current.data?.snapshot_seq).toBe(10), T);

    // Unmount `useJobs` so `qk.jobs` becomes inactive while the event stream stays open.
    firstMount.unmount();
    const readsWhileInactive = calls.filter((c) => c.path === "/jobs").length;

    // Reconnect marks the inactive `qk.jobs` invalidated without fetching while unmounted.
    jobsReply = view("epoch-a", 25, { heavy_completed: 30, heavy_running: null, heavy_depth: 0 });
    await reconnect();
    expect(qc.getQueryState(qk.jobs)?.isInvalidated).toBe(true);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsWhileInactive);

    // Delayed frames (seq 8, 12) arrive while inactive: must NOT clear `isInvalidated` or fetch.
    act(() => {
      socket().emit(job("bundle_build", "old-inactive-1", "start", { ...view("epoch-a", 8, { heavy_running: "bundle_build:old-inactive-1" }) }));
      socket().emit(job("bundle_build", "old-inactive-2", "start", { ...view("epoch-a", 12, { heavy_running: "bundle_build:old-inactive-2" }) }));
    });
    expect(qc.getQueryState(qk.jobs)?.isInvalidated).toBe(true);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsWhileInactive);

    // Reactivate `useJobs`: fetches fresh seq 25.
    const secondMount = renderHook(() => useJobs(), { wrapper });
    await waitFor(() => expect(secondMount.result.current.data?.snapshot_seq).toBe(25), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    const readsAfterReactivate = calls.filter((c) => c.path === "/jobs").length;
    expect(readsAfterReactivate).toBe(readsWhileInactive + 1);

    // Multiple delayed equal-counter frames after reactivation (seq 21, 22, 24 <= 25) are skipped
    // with 0 extra reads, and genuinely newer equal-counter seq 26 applies immediately.
    act(() => {
      socket().emit(job("bundle_build", "late-1", "start", { ...view("epoch-a", 21, { heavy_depth: 2, heavy_running: "bundle_build:late-1" }) }));
      socket().emit(job("bundle_build", "late-2", "start", { ...view("epoch-a", 22, { light_depth: 3, heavy_running: "bundle_build:late-2" }) }));
      socket().emit(job("bundle_build", "late-3", "start", { ...view("epoch-a", 24, { heavy_depth: 1, heavy_running: "bundle_build:late-3" }) }));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterReactivate);

    act(() =>
      socket().emit(
        job("bundle_build", "live-after-reactivate", "start", {
          ...view("epoch-a", 26, { heavy_depth: 1, heavy_running: "bundle_build:live-after-reactivate" }),
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(26);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBe("bundle_build:live-after-reactivate");
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterReactivate);
  });

  it("handles restart, rollover, and instance replacement without letting pre-rollover high counters overwrite post-rollover zero", async () => {
    let jobsReply = view("epoch-old", 500, { heavy_completed: 100, heavy_failed: 3, heavy_running: null });
    const { calls } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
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
    await waitFor(() => expect(result.current.jobs.data?.heavy_completed).toBe(100), T);

    // 1. Instance replacement (`resync(qc, true)`): core restarts on `epoch-new` at seq 0,
    //    heavy_completed 0. Late pre-rollover high-counter frames from `epoch-old` (seq 501, 505,
    //    heavy_completed 105) must NOT overwrite zero and trigger 0 extra reads, while lifecycle
    //    reports still arrive.
    jobsReply = view("epoch-new", 0, { heavy_completed: 0, heavy_failed: 0, heavy_running: null });
    act(() => resync(qc, true));
    await waitFor(() => expect(result.current.jobs.data?.snapshot_epoch).toBe("epoch-new"), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    const readsAfterReplace = calls.filter((c) => c.path === "/jobs").length;

    act(() => {
      socket().emit(job("bundle_build", "pre-restart-1", "end", { ...view("epoch-old", 501, { heavy_completed: 101, heavy_failed: 3 }) }));
      socket().emit(job("bundle_build", "pre-restart-2", "end", { ...view("epoch-old", 505, { heavy_completed: 105, heavy_failed: 3 }) }));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterReplace);
    expect(result.current.reports.map((r) => r.job)).toEqual([
      "bundle_build:pre-restart-1",
      "bundle_build:pre-restart-2",
    ]);

    // Live frame in `epoch-new` applies immediately with 0 extra reads.
    act(() =>
      socket().emit(
        job("bundle_build", "post-restart", "start", {
          ...view("epoch-new", 1, { heavy_completed: 0, heavy_failed: 0, heavy_running: "bundle_build:post-restart" }),
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBe("bundle_build:post-restart");
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterReplace);

    // 2. Restart / sequence rollover WITHOUT `resync`: core switches to `epoch-rollover` at seq 1,
    //    heavy_completed 0. A WS frame from `epoch-rollover` reconciles with 1 bounded GET /jobs,
    //    adopts `epoch-rollover`, retires `epoch-new`, rejects late `epoch-new` frames with 0
    //    reads, and applies subsequent `epoch-rollover` frames with 0 reads.
    const readsBeforeRollover = calls.filter((c) => c.path === "/jobs").length;
    jobsReply = view("epoch-rollover", 1, { heavy_completed: 0, heavy_failed: 0, heavy_running: "bundle_build:after-rollover" });
    act(() =>
      socket().emit(
        job("bundle_build", "after-rollover", "start", {
          ...view("epoch-rollover", 1, { heavy_completed: 0, heavy_failed: 0, heavy_running: "bundle_build:after-rollover" }),
        }),
      ),
    );
    await waitFor(() => expect(result.current.jobs.data?.snapshot_epoch).toBe("epoch-rollover"), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsBeforeRollover + 1);
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);

    const readsAfterRollover = calls.filter((c) => c.path === "/jobs").length;
    act(() => {
      // Stale `epoch-new` frame (now retired) is skipped with 0 extra reads.
      socket().emit(job("bundle_build", "stale-prev-epoch", "end", { ...view("epoch-new", 99, { heavy_completed: 99 }) }));
      // Subsequent live `epoch-rollover` frame applies immediately with 0 extra reads.
      socket().emit(job("bundle_build", "after-rollover", "end", { ...view("epoch-rollover", 2, { heavy_completed: 1, heavy_failed: 0, heavy_running: null }) }));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-rollover");
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(1);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterRollover);

    // 3. Unseen foreign old epoch (`epoch-ancient`, high counters 999) arriving when cache is on
    //    `epoch-rollover`: does NOT overwrite `epoch-rollover`, reconciles once via GET /jobs
    //    which confirms `epoch-rollover` and retires `epoch-ancient`, so a second `epoch-ancient`
    //    frame is skipped with 0 extra reads.
    jobsReply = view("epoch-rollover", 2, { heavy_completed: 1, heavy_failed: 0, heavy_running: null });
    const readsBeforeAncient = calls.filter((c) => c.path === "/jobs").length;
    act(() =>
      socket().emit(
        job("bundle_build", "ancient-1", "end", {
          ...view("epoch-ancient", 999, { heavy_completed: 999 }),
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-rollover");
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(1);
    await waitFor(() => expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsBeforeAncient + 1), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-rollover");

    // Second frame from now-retired `epoch-ancient` causes 0 extra reads.
    const readsAfterAncient = calls.filter((c) => c.path === "/jobs").length;
    act(() =>
      socket().emit(
        job("bundle_build", "ancient-2", "end", {
          ...view("epoch-ancient", 1000, { heavy_completed: 1000 }),
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-rollover");
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(1);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterAncient);
  });

  it("bounds mounted foreign-epoch bursts to one HTTP read across idle, in-flight GET, and error retry while preserving lifecycle reports and invalidations", async () => {
    let jobsReply = view("epoch-a", 10, { heavy_completed: 30, heavy_running: null });
    let failNext = false;
    let holdNext = false;
    let jobsRequests = 0;
    const holdGates: Array<() => void> = [];
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
        jobsRequests += 1;
        const shouldHold = holdNext;
        const shouldFail = failNext;
        holdNext = false;
        failNext = false;
        const gate = shouldHold ? new Promise<void>((r) => holdGates.push(r)) : null;
        if (shouldFail) {
          if (gate) await gate;
          return new Response(JSON.stringify({ code: "unavailable", message: "boom" }), {
            status: 500,
            headers: { "content-type": "application/json" },
          });
        }
        const resp = await fetchMock(req);
        if (gate) await gate;
        return resp;
      }
      return fetchMock(req);
    });

    try {
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      qc.setQueryData(qk.bundleStatus, { seeded: true });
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
      await waitFor(() => expect(result.current.jobs.data?.snapshot_seq).toBe(10), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      const readsAtSteady = jobsRequests;

      // 1. Idle mounted burst of 5 frames from stale foreign epoch `epoch-burst-old`:
      //    triggers EXACTLY 1 reconciliation GET /jobs (not 2, not 5), preserves all 5 lifecycle
      //    reports and bundle status invalidation, and retires `epoch-burst-old` on completion.
      holdNext = true;
      act(() => {
        for (let seq = 1; seq <= 5; seq++) {
          socket().emit(
            job("bundle_build", `stale-${seq}`, "end", {
              ...view("epoch-burst-old", seq, { heavy_completed: 90 + seq }),
            }),
          );
        }
      });
      await waitFor(() => expect(jobsRequests).toBe(readsAtSteady + 1), T);
      await waitFor(() => expect(holdGates).toHaveLength(1), T);
      expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
      expect(result.current.reports.map((r) => r.job)).toEqual([
        "bundle_build:stale-1",
        "bundle_build:stale-2",
        "bundle_build:stale-3",
        "bundle_build:stale-4",
        "bundle_build:stale-5",
      ]);
      expect(qc.getQueryState(qk.bundleStatus)?.isInvalidated).toBe(true);

      await act(async () => {
        holdGates.shift()?.();
      });
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      await sleep(30);
      expect(jobsRequests).toBe(readsAtSteady + 1);

      // Frame 6 of now-retired `epoch-burst-old`: 0 extra reads, lifecycle still delivered.
      act(() => {
        socket().emit(
          job("bundle_build", "stale-6", "end", {
            ...view("epoch-burst-old", 6, { heavy_completed: 96 }),
          }),
        );
      });
      expect(jobsRequests).toBe(readsAtSteady + 1);
      expect(result.current.reports.at(-1)?.job).toBe("bundle_build:stale-6");

      // 2. Burst arriving while an EARLIER GET /jobs (P0) is already in flight:
      //    P0 (sent before the burst) returns `epoch-a` and MUST NOT retire `epoch-b`; after P0
      //    settles, EXACTLY 1 follow-up GET /jobs (P1) runs, and frames 6..8 arriving while P1 is
      //    in flight trigger 0 extra reads beyond P1.
      const readsBeforeInFlight = jobsRequests;
      holdNext = true;
      const p0 = qc.refetchQueries({ queryKey: qk.jobs, exact: true });
      await waitFor(() => expect(jobsRequests).toBe(readsBeforeInFlight + 1), T);
      await waitFor(() => expect(holdGates).toHaveLength(1), T);

      act(() => {
        for (let seq = 1; seq <= 5; seq++) {
          socket().emit(
            job("bundle_build", `new-${seq}`, "start", {
              ...view("epoch-b", seq, { heavy_completed: 0, heavy_running: `bundle_build:new-${seq}` }),
            }),
          );
        }
      });

      // Prepare P1 (held in flight) returning the restarted `epoch-b` seq 8, then release P0.
      jobsReply = view("epoch-b", 8, { heavy_completed: 0, heavy_running: "bundle_build:new-8" });
      holdNext = true;
      await act(async () => {
        holdGates.shift()?.();
        await p0;
      });
      await waitFor(() => expect(jobsRequests).toBe(readsBeforeInFlight + 2), T);
      await waitFor(() => expect(holdGates).toHaveLength(1), T);

      // Frames 6..8 arrive while P1 is in flight -> coalesced into P1 (0 extra reads).
      act(() => {
        for (let seq = 6; seq <= 8; seq++) {
          socket().emit(
            job("bundle_build", `new-${seq}`, "start", {
              ...view("epoch-b", seq, { heavy_completed: 0, heavy_running: `bundle_build:new-${seq}` }),
            }),
          );
        }
      });
      await act(async () => {
        holdGates.shift()?.();
      });
      await waitFor(() => expect(result.current.jobs.data?.snapshot_epoch).toBe("epoch-b"), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      await sleep(30);
      expect(jobsRequests).toBe(readsBeforeInFlight + 2);
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(8);

      // Frame 9 in adopted `epoch-b` applies immediately with 0 extra reads.
      act(() => {
        socket().emit(
          job("bundle_build", "new-9", "end", {
            ...view("epoch-b", 9, { heavy_completed: 1, heavy_running: null }),
          }),
        );
      });
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(9);
      expect(jobsRequests).toBe(readsBeforeInFlight + 2);

      // 3. Error retry: reconciliation GET /jobs for `epoch-c` fails (HTTP 500) -> `epoch-c` is
      //    NOT retired and only 1 failed request ran for the 3-frame burst; next `epoch-c` frame
      //    retries with 1 GET /jobs and settles cleanly.
      const readsBeforeRetry = jobsRequests;
      holdNext = true;
      failNext = true;
      act(() => {
        for (let seq = 1; seq <= 3; seq++) {
          socket().emit(
            job("bundle_build", `retry-${seq}`, "start", {
              ...view("epoch-c", seq, { heavy_completed: 0, heavy_running: `bundle_build:retry-${seq}` }),
            }),
          );
        }
      });
      await waitFor(() => expect(jobsRequests).toBe(readsBeforeRetry + 1), T);
      await waitFor(() => expect(holdGates).toHaveLength(1), T);
      await act(async () => {
        holdGates.shift()?.();
      });
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      await sleep(30);
      expect(jobsRequests).toBe(readsBeforeRetry + 1);
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-b");

      // Next frame from `epoch-c` triggers 1 retry GET /jobs that succeeds and adopts `epoch-c`.
      jobsReply = view("epoch-c", 4, { heavy_completed: 0, heavy_running: "bundle_build:retry-4" });
      act(() => {
        socket().emit(
          job("bundle_build", "retry-4", "start", {
            ...view("epoch-c", 4, { heavy_completed: 0, heavy_running: "bundle_build:retry-4" }),
          }),
        );
      });
      await waitFor(() => expect(result.current.jobs.data?.snapshot_epoch).toBe("epoch-c"), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(jobsRequests).toBe(readsBeforeRetry + 2);
      expect(result.current.reports.at(-1)?.job).toBe("bundle_build:retry-4");
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("never lets a delayed previous-epoch GET override or falsely retire an empty-cache first frame, covering actually-new-first, buffered-old-first, and tie-breaker retry", async () => {
    // --- Case A: Actually-new-first (first ordered WS frame establishes live `epoch-new` seq 1
    //     on empty cache while an earlier GET /jobs from `epoch-old` is in flight) ---
    {
      let replyIndex = 0;
      const replies = [
        view("epoch-old", 500, { heavy_completed: 99, heavy_running: null }),
        view("epoch-new", 1, { heavy_completed: 0, heavy_running: "bundle_build:live-1" }),
      ];
      const gates: Array<() => void> = [];
      const { calls, fetchMock } = mockApi([
        { method: "GET", path: "/jobs", body: () => replies[Math.min(replyIndex++, replies.length - 1)] },
      ]);
      vi.stubGlobal("fetch", async (req: Request) => {
        if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
          const resp = await fetchMock(req);
          await new Promise<void>((r) => gates.push(r));
          return resp;
        }
        return fetchMock(req);
      });
      try {
        const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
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
        // R1 (previous-epoch GET) is now in flight.
        await waitFor(() => expect(gates).toHaveLength(1), T);

        // First ordered frame from brand-new live process establishes `epoch-new` seq 1 on empty cache.
        act(() => {
          socket().emit(
            job("bundle_build", "live-1", "start", {
              ...view("epoch-new", 1, { heavy_completed: 0, heavy_running: "bundle_build:live-1" }),
            }),
          );
        });
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(1);

        // Release delayed R1 (`epoch-old`, seq 500): must NOT override `epoch-new` or retire it,
        // and must trigger one properly timed authoritative GET /jobs (R2) sent after Frame 1.
        await act(async () => {
          gates.shift()?.();
        });
        await waitFor(() => expect(gates).toHaveLength(1), T);
        expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(2);
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(1);

        // Live process emits `epoch-new` seq 2 while R2 is in flight: MUST NOT be skipped!
        act(() => {
          socket().emit(
            job("bundle_build", "live-1", "end", {
              ...view("epoch-new", 2, { heavy_completed: 1, heavy_running: null }),
            }),
          );
        });
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2);
        expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(1);

        // Release authoritative R2 (`epoch-new`, seq 1): confirms `epoch-new`, keeps seq 2 (no
        // rollback), retires `epoch-old`, and triggers 0 further reads.
        await act(async () => {
          gates.shift()?.();
        });
        await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
        await sleep(30);
        expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(2);
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2);

        // Late `epoch-old` frame is skipped (0 reads), and `epoch-new` seq 3 applies (0 reads).
        act(() => {
          socket().emit(job("bundle_build", "late-old", "end", { ...view("epoch-old", 501, { heavy_completed: 100 }) }));
          socket().emit(job("bundle_build", "live-3", "start", { ...view("epoch-new", 3, { heavy_completed: 1, heavy_running: "bundle_build:live-3" }) }));
        });
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(3);
        expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(2);
        expect(result.current.reports.map((r) => r.job)).toEqual([
          "bundle_build:live-1",
          "bundle_build:late-old",
          "bundle_build:live-3",
        ]);
      } finally {
        vi.stubGlobal("fetch", fetchMock);
      }
    }

    // --- Case B: Buffered-old-first with GET sent BEFORE the buffered old frame, INCLUDING
    //     error retry on the authoritative tie-breaker (no permanent false retirement) ---
    {
      let attempt = 0;
      const gates: Array<() => void> = [];
      const liveZero = view("epoch-live", 0, { heavy_completed: 0, heavy_running: null });
      const liveOne = view("epoch-live", 1, { heavy_completed: 0, heavy_running: "bundle_build:fresh" });
      const { fetchMock } = mockApi([
        { method: "GET", path: "/jobs", body: () => (attempt <= 1 ? liveZero : liveOne) },
      ]);
      vi.stubGlobal("fetch", async (req: Request) => {
        if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
          attempt += 1;
          if (attempt === 2) {
            await new Promise<void>((r) => gates.push(r));
            return new Response(JSON.stringify({ code: "unavailable", message: "retry" }), {
              status: 500,
              headers: { "content-type": "application/json" },
            });
          }
          const resp = await fetchMock(req);
          await new Promise<void>((r) => gates.push(r));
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
        // R1 (live `epoch-live` seq 0) is in flight BEFORE buffered old WS frame arrives.
        await waitFor(() => expect(gates).toHaveLength(1), T);

        // Buffered old frame establishes `epoch-stale` seq 500 on empty cache.
        act(() => {
          socket().emit(
            job("bundle_build", "buffered-old", "end", {
              ...view("epoch-stale", 500, { heavy_completed: 99 }),
            }),
          );
        });
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-stale");

        // Release R1 (`epoch-live`, seq 0): concurrent -> neither epoch falsely retired; schedules
        // authoritative R2 (attempt 2, which fails with 500).
        await act(async () => {
          gates.shift()?.();
        });
        await waitFor(() => expect(gates).toHaveLength(1), T);
        expect(attempt).toBe(2);

        // Release failing R2 (500): neither `epoch-live` nor `epoch-stale` was falsely retired.
        await act(async () => {
          gates.shift()?.();
        });
        await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);

        // Live frame from `epoch-live` seq 1 arrives -> triggers authoritative R3 (`readAt` after
        // both observations) which succeeds, adopts `epoch-live`, and definitively retires `epoch-stale`.
        act(() => {
          socket().emit(job("bundle_build", "fresh", "start", liveOne));
        });
        await waitFor(() => expect(gates).toHaveLength(1), T);
        await act(async () => {
          gates.shift()?.();
        });
        await waitFor(() => expect(result.current.data?.snapshot_epoch).toBe("epoch-live"), T);
        await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
        expect(attempt).toBe(3);

        // Subsequent late `epoch-stale` frame is skipped with 0 extra reads.
        act(() => {
          socket().emit(job("bundle_build", "buffered-old-2", "end", { ...view("epoch-stale", 501, { heavy_completed: 100 }) }));
        });
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-live");
        expect(attempt).toBe(3);
      } finally {
        vi.stubGlobal("fetch", fetchMock);
      }
    }

    // --- Case C: Buffered-old-first with GET sent AFTER the buffered old frame -> settled in 1 read ---
    {
      const liveZero = view("epoch-live", 0, { heavy_completed: 0, heavy_running: null });
      const { calls } = mockApi([{ method: "GET", path: "/jobs", body: () => liveZero }]);
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      const wrapper = ({ children }: { children: React.ReactNode }) => (
        <QueryClientProvider client={qc}>{children}</QueryClientProvider>
      );
      renderHook(() => useEventStream(), { wrapper });
      openSocket();

      // Buffered old frame arrives BEFORE `useJobs` mounts and sends GET /jobs.
      act(() => {
        socket().emit(
          job("bundle_build", "buffered-first", "end", {
            ...view("epoch-old-first", 500, { heavy_completed: 99 }),
          }),
        );
      });
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-old-first");

      // Mounting `useJobs` sends GET /jobs AFTER the buffered frame -> immediately adopts
      // `epoch-live` and retires `epoch-old-first` in 1 single read.
      const jobsHook = renderHook(() => useJobs(), { wrapper });
      await waitFor(() => expect(jobsHook.result.current.data?.snapshot_epoch).toBe("epoch-live"), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(1);

      act(() => {
        socket().emit(
          job("bundle_build", "buffered-late", "end", {
            ...view("epoch-old-first", 501, { heavy_completed: 100 }),
          }),
        );
      });
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-live");
      expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(1);
    }
  });

  it("reconciles confirming GET /jobs with newest buffered foreign-epoch snapshot on routed StatusPage without reverting to running or duplicating GETs", async () => {
    let jobsReply = view("epoch-a", 10, { heavy_completed: 30, heavy_running: null });
    let holdNext = false;
    let jobsRequests = 0;
    const holdGates: Array<() => void> = [];
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
        jobsRequests += 1;
        const resp = await fetchMock(req);
        if (holdNext) {
          holdNext = false;
          await new Promise<void>((r) => holdGates.push(r));
        }
        return resp;
      }
      return fetchMock(req);
    });
    try {
      const { queryClient } = renderApp("/system");
      const figures = await screen.findByRole("group", { name: "Job queues now" }, T);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(10), T);
      openSocket();
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      const steadyReads = jobsRequests;

      // Confirming GET /jobs captures new epoch `epoch-b` seq 1 (still running `bundle_build:b1`)
      // and is held in flight while buffered events arrive. A superseded foreign epoch
      // `epoch-superseded` (higher counters) also appears before the confirming GET leaves so the
      // same single GET must adopt `epoch-b` (reconciled to seq 2) and retire `epoch-superseded`.
      jobsReply = view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:b1" });
      holdNext = true;

      act(() => {
        socket().emit(
          job("bundle_build", "b1", "start", {
            ...view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:b1" }),
          }),
        );
      });
      await waitFor(() => expect(holdGates).toHaveLength(1), T);
      expect(jobsRequests).toBe(steadyReads + 1);

      // While that single confirming GET is outstanding:
      // - seq 2 reports `bundle_build:b1` ended (`heavy_running: null`, `heavy_completed: 1`)
      // - equal seq 2 and descending seq 1 arrive in the same burst (must not regress buffered seq 2)
      act(() => {
        socket().emit(
          job("bundle_build", "b1", "end", {
            outcome: "ok",
            ms: 1200,
            ...view("epoch-b", 2, { heavy_completed: 1, heavy_running: null }),
          }),
        );
        socket().emit(
          job("bundle_build", "b1-dup", "end", {
            outcome: "ok",
            ms: 1200,
            ...view("epoch-b", 2, { heavy_completed: 1, heavy_running: "bundle_build:stale-dup" }),
          }),
        );
        socket().emit(
          job("bundle_build", "b1-desc", "start", {
            ...view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:b1" }),
          }),
        );
      });
      // Lifecycle history already displays the finished job; only ONE confirming GET is outstanding.
      const finishedTable = await screen.findByRole("table", { name: "Recently finished long jobs" }, T);
      expect(within(finishedTable).getByText("bundle_build:b1")).toBeInTheDocument();
      expect(jobsRequests).toBe(steadyReads + 1);

      // Release the confirming GET (which carried seq 1 running): Jobs must reconcile to buffered
      // seq 2 (ended, `None`) rather than reverting to `bundle_build:b1`, with 0 duplicate GETs.
      await act(async () => {
        holdGates.shift()?.();
      });
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-b"), T);
      await waitFor(() => expect(queryClient.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      await sleep(30);

      expect(jobsRequests).toBe(steadyReads + 1);
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2);
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(1);
      expect(within(figures).getByText("None")).toBeInTheDocument();
      expect(within(figures).queryByText("bundle_build:b1")).toBeNull();
      expect(within(finishedTable).getByText("bundle_build:b1")).toBeInTheDocument();

      // After confirmation settles, a superseded `epoch-a` frame is skipped with 0 reads, and a
      // newer `epoch-b` seq 3 frame applies immediately with 0 reads.
      act(() => {
        socket().emit(job("bundle_build", "old-a", "end", { ...view("epoch-a", 11, { heavy_completed: 31 }) }));
        socket().emit(job("bundle_build", "b2", "start", { ...view("epoch-b", 3, { heavy_completed: 1, heavy_running: "bundle_build:b2" }) }));
      });
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-b");
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(3);
      expect(within(figures).getByText("bundle_build:b2")).toBeInTheDocument();
      expect(jobsRequests).toBe(steadyReads + 1);
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("retains newest pending snapshot per foreign epoch across equal/descending bursts and bounded eviction without accepting superseded epochs", () => {
    const qc = new QueryClient();
    const cur = view("epoch-a", 10, { heavy_completed: 10, heavy_running: null });
    qc.setQueryData(qk.jobs, acceptJobsHttpRead(qc, nextOrder(), cur));

    // Burst with out-of-order, equal, and descending sequences: [1, 4, 2, 4, 3].
    expect(applyJobsEvent(qc, view("epoch-b", 1, { heavy_running: "bundle_build:s1" }))).toBe("reconcile");
    const sent = nextOrder();
    applyJobsEvent(qc, view("epoch-b", 4, { heavy_completed: 4, heavy_running: null }));
    applyJobsEvent(qc, view("epoch-b", 2, { heavy_completed: 2, heavy_running: "bundle_build:s2" }));
    applyJobsEvent(qc, view("epoch-b", 4, { heavy_completed: 4, heavy_running: "bundle_build:dup4" }));
    applyJobsEvent(qc, view("epoch-b", 3, { heavy_completed: 3, heavy_running: "bundle_build:s3" }));
    // Competing superseded epoch with higher counters must be retired and never accepted.
    applyJobsEvent(qc, view("epoch-sup", 99, { heavy_completed: 99 }));
    const sentAfterSup = nextOrder();

    // Confirming GET captures `epoch-b` seq 1 -> reconciles to retained highest seq 4 (`heavy_running: null`).
    const adopted = acceptJobsHttpRead(qc, sentAfterSup, view("epoch-b", 1, { heavy_running: "bundle_build:s1" }));
    qc.setQueryData(qk.jobs, adopted);
    expect(adopted.snapshot_epoch).toBe("epoch-b");
    expect(adopted.snapshot_seq).toBe(4);
    expect(adopted.heavy_running).toBeNull();
    expect(adopted.heavy_completed).toBe(4);
    expect(applyJobsEvent(qc, view("epoch-sup", 100, { heavy_completed: 100 }))).toBe("skipped");

    // When confirming GET has a HIGHER seq than buffered pending frames (seq 5 > buffered seq 3),
    // GET wins. Also verify > 16 distinct foreign epochs remain bounded.
    for (let i = 0; i < 20; i++) {
      applyJobsEvent(qc, view(`epoch-noise-${i}`, 10 + i));
    }
    expect(applyJobsEvent(qc, view("epoch-c", 3, { heavy_completed: 3, heavy_running: "bundle_build:c3" }))).toBe("reconcile");
    const sentC = nextOrder();
    const adoptedC = acceptJobsHttpRead(qc, sentC, view("epoch-c", 5, { heavy_completed: 5, heavy_running: null }));
    qc.setQueryData(qk.jobs, adoptedC);
    expect(adoptedC.snapshot_epoch).toBe("epoch-c");
    expect(adoptedC.snapshot_seq).toBe(5);
    expect(adoptedC.heavy_running).toBeNull();
    // Stale read `sent` from before `epoch-c` was observed cannot roll back or retire `epoch-c`.
    expect(acceptJobsHttpRead(qc, sent, view("epoch-b", 9))).toEqual(adoptedC);
    qc.clear();
  });

  it("keeps live replacement epoch progressing on routed StatusPage when late GET /identity triggers resync(qc, true) after GET /jobs learned it", async () => {
    let dataset = "d-1111111111111111";
    let jobsReply = view("epoch-old", 10, { heavy_completed: 10, heavy_running: null });
    let holdIdentity = false;
    let holdJobs = false;
    let jobsRequests = 0;
    const identityGates: Array<() => void> = [];
    const jobsGates: Array<() => void> = [];
    const { fetchMock, fixtures } = mockApi([
      { method: "GET", path: "/identity", body: () => ({ ...(fixtures["/identity"] as Record<string, unknown>), dataset }) },
      { method: "GET", path: "/jobs", body: () => jobsReply },
    ]);
    vi.stubGlobal("fetch", async (req: Request) => {
      const path = new URL(req.url).pathname;
      if (req.method === "GET" && path.endsWith("/identity")) {
        const resp = await fetchMock(req);
        if (holdIdentity) {
          holdIdentity = false;
          await new Promise<void>((r) => identityGates.push(r));
        }
        return resp;
      }
      if (req.method === "GET" && path.endsWith("/jobs")) {
        jobsRequests += 1;
        const resp = await fetchMock(req);
        if (holdJobs) {
          holdJobs = false;
          await new Promise<void>((r) => jobsGates.push(r));
        }
        return resp;
      }
      return fetchMock(req);
    });
    try {
      const { queryClient } = renderApp("/system");
      const figures = await screen.findByRole("group", { name: "Job queues now" }, T);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-old"), T);
      openSocket();
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);

      // Core recovers to new dataset `d-2222...` and new scheduler epoch `epoch-new`.
      // On reconnect, hold GET /identity so GET /jobs #1 lands FIRST with `epoch-new` seq 1.
      dataset = "d-2222222222222222";
      jobsReply = view("epoch-new", 1, { heavy_completed: 0, heavy_running: "bundle_build:post-1" });
      holdIdentity = true;

      await reconnect();
      await waitFor(() => expect(identityGates).toHaveLength(1), T);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new"), T);
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(1);
      expect(within(figures).getByText("bundle_build:post-1")).toBeInTheDocument();

      // Now prepare GET /jobs #2 (triggered by `resync(qc, true)` when late GET /identity lands):
      // release late GET /identity -> recovery banner shows AND GET /jobs #2 starts with `seq 2`.
      jobsReply = view("epoch-new", 2, { heavy_completed: 1, heavy_running: null });
      holdJobs = true;
      await act(async () => {
        identityGates.shift()?.();
      });
      await screen.findByText(/This instance was recovered from a backup/, undefined, T);
      await waitFor(() => expect(jobsGates).toHaveLength(1), T);

      // Release GET /jobs #2 (`epoch-new`, seq 2): MUST NOT stay stuck at seq 1!
      await act(async () => {
        jobsGates.shift()?.();
      });
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2), T);
      await waitFor(() => expect(queryClient.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(within(figures).getByText("None")).toBeInTheDocument();
      const readsAfterResync = jobsRequests;

      // WS frame 3 in `epoch-new` MUST progress immediately (0 extra reads), while late
      // `epoch-old` frame is skipped (0 extra reads).
      act(() => {
        socket().emit(job("bundle_build", "pre-recover-late", "end", { ...view("epoch-old", 501, { heavy_completed: 99 }) }));
        socket().emit(job("bundle_build", "post-3", "start", { ...view("epoch-new", 3, { heavy_completed: 1, heavy_running: "bundle_build:post-3" }) }));
      });
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(3);
      expect(within(figures).getByText("bundle_build:post-3")).toBeInTheDocument();
      expect(jobsRequests).toBe(readsAfterResync);

      // Also verify a second recovery (`d-3333...`) where GET /jobs #2 captures seq 1 while WS
      // frame 2 arrives during GET /jobs #2: lands at seq 2 without reverting.
      dataset = "d-3333333333333333";
      jobsReply = view("epoch-third", 1, { heavy_completed: 0, heavy_running: "bundle_build:third-1" });
      holdIdentity = true;
      await reconnect();
      await waitFor(() => expect(identityGates).toHaveLength(1), T);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-third"), T);

      holdJobs = true;
      await act(async () => {
        identityGates.shift()?.();
      });
      await waitFor(() => expect(jobsGates).toHaveLength(1), T);
      // Frame 2 (`epoch-third`, seq 2 ended) arrives while GET /jobs #2 (carrying seq 1) is in flight.
      act(() => {
        socket().emit(
          job("bundle_build", "third-1", "end", {
            outcome: "ok",
            ms: 200,
            ...view("epoch-third", 2, { heavy_completed: 1, heavy_running: null }),
          }),
        );
      });
      await act(async () => {
        jobsGates.shift()?.();
      });
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2), T);
      await waitFor(() => expect(queryClient.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();
      expect(within(figures).getByText("None")).toBeInTheDocument();
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("fences pre-replacement and pre-reconnect GET /jobs reads on routed StatusPage when GET /identity arrives first or reconnect interrupts a slow read", async () => {
    let dataset = "d-aaaa111111111111";
    let jobsReply = view("epoch-old", 10, { heavy_completed: 10, heavy_running: null });
    let holdIdentity = false;
    let holdJobsCount = 0;
    let jobsRequests = 0;
    const identityGates: Array<() => void> = [];
    const jobsGates: Array<() => void> = [];
    const { fetchMock, fixtures } = mockApi([
      { method: "GET", path: "/identity", body: () => ({ ...(fixtures["/identity"] as Record<string, unknown>), dataset }) },
      { method: "GET", path: "/jobs", body: () => jobsReply },
    ]);
    vi.stubGlobal("fetch", async (req: Request) => {
      const path = new URL(req.url).pathname;
      if (req.method === "GET" && path.endsWith("/identity")) {
        const resp = await fetchMock(req);
        if (holdIdentity) {
          holdIdentity = false;
          await new Promise<void>((r) => identityGates.push(r));
        }
        return resp;
      }
      if (req.method === "GET" && path.endsWith("/jobs")) {
        jobsRequests += 1;
        // Capture current `jobsReply` before awaiting the hold gate (simulating a pre-replacement
        // response already generated by the previous core instance that ignores AbortSignal).
        const resp = await fetchMock(req);
        if (holdJobsCount > 0) {
          holdJobsCount -= 1;
          await new Promise<void>((r) => jobsGates.push(r));
        }
        return resp;
      }
      return fetchMock(req);
    });
    try {
      const { queryClient } = renderApp("/system");
      const figures = await screen.findByRole("group", { name: "Job queues now" }, T);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-old"), T);
      openSocket();
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);

      // 1. Response order B: on reconnect, GET /jobs #1 captured stale previous-instance
      //    `epoch-old` seq 15 and stays in flight while GET /identity lands FIRST with new dataset
      //    `d-bbbb...`, triggering `resync(qc, true)` and starting GET /jobs #2 (`epoch-new` seq 1).
      dataset = "d-bbbb222222222222";
      jobsReply = view("epoch-old", 15, { heavy_completed: 15, heavy_running: "bundle_build:prev-inst" });
      holdIdentity = true;
      holdJobsCount = 2;
      await reconnect();
      await waitFor(() => expect(jobsGates).toHaveLength(1), T);
      await waitFor(() => expect(identityGates).toHaveLength(1), T);

      // Switch `/jobs` to the recovered instance `epoch-new` seq 1, then release GET /identity FIRST.
      jobsReply = view("epoch-new", 1, { heavy_completed: 0, heavy_running: "bundle_build:fresh-1" });
      await act(async () => {
        identityGates.shift()?.();
      });
      await screen.findByText(/This instance was recovered from a backup/, undefined, T);
      await waitFor(() => expect(jobsGates).toHaveLength(2), T);

      // Release cancelled pre-replacement GET #1 (`epoch-old` seq 15) and emit a late `epoch-old`
      // WS frame while GET #2 (`epoch-new` seq 1) is in flight -> neither overwrites cache.
      await act(async () => {
        jobsGates.shift()?.();
        socket().emit(job("bundle_build", "old-16", "end", { ...view("epoch-old", 16, { heavy_completed: 16 }) }));
      });
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(10);

      // Release GET #2 (`epoch-new` seq 1) -> adopts `epoch-new` and definitively retires `epoch-old`.
      await act(async () => {
        jobsGates.shift()?.();
      });
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new"), T);
      await waitFor(() => expect(queryClient.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(within(figures).getByText("bundle_build:fresh-1")).toBeInTheDocument();

      const readsAfterNew = jobsRequests;
      // Late `epoch-old` frame is skipped (0 reads); live `epoch-new` frame 2 progresses (0 reads).
      act(() => {
        socket().emit(job("bundle_build", "old-17", "end", { ...view("epoch-old", 17, { heavy_completed: 17 }) }));
        socket().emit(job("bundle_build", "fresh-1", "end", { outcome: "ok", ms: 100, ...view("epoch-new", 2, { heavy_completed: 1, heavy_running: null }) }));
      });
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2);
      expect(within(figures).getByText("None")).toBeInTheDocument();
      expect(jobsRequests).toBe(readsAfterNew);

      // 2. Normal reconnect fence (`resync(qc)` without replacement): a slow pre-reconnect GET
      //    resolving late after reconnect cannot roll back or corrupt post-reconnect state.
      jobsReply = view("epoch-new", 2, { heavy_completed: 1, heavy_running: "bundle_build:pre-reconn" });
      holdJobsCount = 1;
      const slowPoll = queryClient.refetchQueries({ queryKey: qk.jobs, exact: true });
      await waitFor(() => expect(jobsGates).toHaveLength(1), T);

      jobsReply = view("epoch-new", 5, { heavy_completed: 2, heavy_running: null });
      await reconnect();
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(5), T);

      // Release the pre-reconnect slow GET (`seq 2`, non-aborting fetch): fenced and ignored!
      await act(async () => {
        jobsGates.shift()?.();
        await slowPoll.catch(() => {});
      });
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(5);
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(2);
      expect(within(figures).getByText("None")).toBeInTheDocument();
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("enforces resyncFence directly without cancellation and excludes fenced reads from coverage", () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const initial = view("epoch-a", 10, { heavy_completed: 10, heavy_running: null });
    const firstRead = beginJobsHttpRead(qc);
    qc.setQueryData<JobsView>(qk.jobs, acceptJobsHttpRead(qc, firstRead, initial));
    endJobsHttpRead(qc, firstRead);

    // 1. Observe `epoch-b` BEFORE starting `preFenceRead`, so `preFenceRead` genuinely covers
    //    `epoch-b` by observation order until the resync fence advances.
    const foreign1 = view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:b1" });
    expect(applyJobsEvent(qc, foreign1)).toBe("reconcile");
    const preFenceRead = beginJobsHttpRead(qc);
    const foreign2 = view("epoch-b", 2, { heavy_completed: 0, heavy_running: "bundle_build:b2" });
    expect(applyJobsEvent(qc, foreign2)).toBe("skipped");

    // 2. Advance the resync fence BEFORE `preFenceRead` settles (without AbortSignal):
    //    - `preFenceRead` with a higher same-epoch sequence leaves the cached view unchanged;
    //    - while `preFenceRead` stays in `inFlightReads`, a subsequent `epoch-b` frame now asks
    //      for reconciliation because the fence excludes `preFenceRead` from coverage.
    advanceJobsResyncFence(qc);
    const staleHigher = view("epoch-a", 25, { heavy_completed: 25, heavy_running: "bundle_build:stale" });
    expect(acceptJobsHttpRead(qc, preFenceRead, staleHigher)).toEqual(initial);
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(initial);

    const foreign3 = view("epoch-b", 3, { heavy_completed: 0, heavy_running: "bundle_build:b3" });
    expect(applyJobsEvent(qc, foreign3)).toBe("reconcile");

    // 3. Starting a post-fence read coalesces subsequent foreign frames, advances the cache, and
    //    retires `epoch-b`.
    const postFenceRead = beginJobsHttpRead(qc);
    const foreign4 = view("epoch-b", 4, { heavy_completed: 0, heavy_running: "bundle_build:b4" });
    expect(applyJobsEvent(qc, foreign4)).toBe("skipped");

    const postFenceView = view("epoch-a", 15, { heavy_completed: 15, heavy_running: null });
    const accepted = acceptJobsHttpRead(qc, postFenceRead, postFenceView);
    qc.setQueryData<JobsView>(qk.jobs, accepted);
    endJobsHttpRead(qc, postFenceRead);
    endJobsHttpRead(qc, preFenceRead);
    expect(accepted).toEqual(postFenceView);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(15);
    expect(applyJobsEvent(qc, view("epoch-b", 5, { heavy_completed: 1 }))).toBe("skipped");
  });

  it("skips queued follow-up GET when a 503 retry already reconciled the epoch, and retains it when retries fail", async () => {
    let jobsReply = view("epoch-a", 10, { heavy_completed: 10, heavy_running: null });
    let jobsRequests = 0;
    const plannedStatuses: number[] = [];
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
        jobsRequests += 1;
        const status = plannedStatuses.shift() ?? 200;
        if (status !== 200) {
          return new Response(
            JSON.stringify({ error: { code: "unavailable", message: "try again" } }),
            { status, headers: { "content-type": "application/json" } },
          );
        }
      }
      return fetchMock(req);
    });
    let onRetryDelay: (() => void) | null = null;
    const waitForRetryDelay = () =>
      new Promise<void>((resolve) => {
        onRetryDelay = resolve;
      });
    try {
      const qc = new QueryClient({
        defaultOptions: {
          queries: {
            retry: 1,
            retryDelay: () => {
              onRetryDelay?.();
              onRetryDelay = null;
              return 500;
            },
          },
        },
      });
      const { result } = renderHook(
        () => {
          useEventStream();
          return useJobs();
        },
        { wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> },
      );
      openSocket();
      await waitFor(() => expect(result.current.data?.snapshot_seq).toBe(10), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      const readsAtSteady = jobsRequests;

      // 1. Attempt 1 returns 503; hold the retry in a deterministic fake-timer delay so Frame 2
      //    arrives strictly AFTER Attempt 1 cleared its in-flight marker and BEFORE Attempt 2 starts.
      //    Attempt 2 succeeds with `epoch-b` seq 1 -> adopts buffered seq 2 and MUST NOT fire a 3rd GET.
      vi.useFakeTimers();
      jobsReply = view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:b1" });
      plannedStatuses.push(503, 200);
      const retryDelay1 = waitForRetryDelay();
      act(() => {
        socket().emit(job("bundle_build", "b1", "start", jobsReply));
      });
      await retryDelay1;
      expect(jobsRequests).toBe(readsAtSteady + 1);

      act(() => {
        socket().emit(
          job("bundle_build", "b1", "end", {
            outcome: "ok",
            ms: 50,
            ...view("epoch-b", 2, { heavy_completed: 1, heavy_running: null }),
          }),
        );
      });
      expect(jobsRequests).toBe(readsAtSteady + 1);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(500);
        await vi.advanceTimersByTimeAsync(50);
      });
      expect(result.current.data?.snapshot_epoch).toBe("epoch-b");
      expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle");
      expect(jobsRequests).toBe(readsAtSteady + 2);
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2);

      // 2. When BOTH Attempt 1 and Attempt 2 fail (503) while a frame queued a follow-up during
      //    the controlled retry delay, the deferred follow-up DOES fire after the retryer settles
      //    and adopts `epoch-c` once core answers 200.
      const readsBeforeExhausted = jobsRequests;
      jobsReply = view("epoch-c", 1, { heavy_completed: 0, heavy_running: "bundle_build:c1" });
      plannedStatuses.push(503, 503, 200);
      const retryDelay2 = waitForRetryDelay();
      act(() => {
        socket().emit(job("bundle_build", "c1", "start", jobsReply));
      });
      await retryDelay2;
      expect(jobsRequests).toBe(readsBeforeExhausted + 1);

      act(() => {
        socket().emit(
          job("bundle_build", "c1", "end", {
            outcome: "ok",
            ms: 25,
            ...view("epoch-c", 2, { heavy_completed: 1, heavy_running: null }),
          }),
        );
      });
      expect(jobsRequests).toBe(readsBeforeExhausted + 1);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(500);
        await vi.advanceTimersByTimeAsync(50);
      });
      vi.useRealTimers();
      await waitFor(() => expect(result.current.data?.snapshot_epoch).toBe("epoch-c"), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(jobsRequests).toBe(readsBeforeExhausted + 3);
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2);
    } finally {
      vi.useRealTimers();
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("shows pending recovery state on StatusPage and lets Retry replace a stalled post-replacement confirmation GET", async () => {
    let jobsReply = view("epoch-old", 10, { heavy_completed: 10, heavy_running: null });
    let holdJobs = false;
    const jobsGates: Array<() => void> = [];
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs") && holdJobs) {
        holdJobs = false;
        const resp = await fetchMock(req);
        await new Promise<void>((r) => jobsGates.push(r));
        return resp;
      }
      return fetchMock(req);
    });
    try {
      const user = userEvent.setup();
      const { queryClient } = renderApp("/system");
      const figures = await screen.findByRole("group", { name: "Job queues now" }, T);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-old"), T);
      openSocket();
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);

      // Dataset replacement starts a confirming GET /jobs that stalls indefinitely.
      holdJobs = true;
      act(() => resync(queryClient, true));
      await waitFor(() => expect(jobsGates).toHaveLength(1), T);

      const noticeText = await screen.findByText(/Confirming job queues with core/i, undefined, T);
      const banner = noticeText.closest<HTMLElement>('[data-slot="jobs-confirming"]');
      expect(banner).not.toBeNull();
      expect(banner?.tagName).toBe("OUTPUT");

      // Clicking Retry fences off the stalled GET and starts a fresh confirming GET.
      jobsReply = view("epoch-new", 1, { heavy_completed: 0, heavy_running: "bundle_build:recovered" });
      await user.click(within(banner!).getByRole("button", { name: "Retry" }));

      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new"), T);
      expect(within(figures).getByText("bundle_build:recovered")).toBeInTheDocument();
      await waitFor(() => expect(document.querySelector('[data-slot="jobs-confirming"]')).toBeNull(), T);

      // Even if the stalled old transport finally resolves, the fence ignores it.
      await act(async () => {
        jobsGates.shift()?.();
      });
      expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("bounds an already-in-flight GET /jobs when an ordinary foreign-epoch frame arrives and surfaces Retry on timeout", async () => {
    let jobsReply = view("epoch-a", 10, { heavy_completed: 10, heavy_running: null });
    let stallJobs = false;
    let jobsFetchCount = 0;
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
        jobsFetchCount += 1;
        if (stallJobs) {
          return new Promise<Response>(() => {});
        }
      }
      return fetchMock(req);
    });
    const abortSpy = vi.spyOn(AbortController.prototype, "abort");
    try {
      const user = userEvent.setup();
      const { queryClient } = renderApp("/system");
      const figures = await screen.findByRole("group", { name: "Job queues now" }, T);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-a"), T);
      openSocket();
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      const readsAtSteady = jobsFetchCount;

      // Start an ordinary poll while NO confirmation is pending; it stalls (and so does the
      // automatic follow-up GET so the timeout error remains visible for manual Retry).
      stallJobs = true;
      const poll = queryClient.refetchQueries({ queryKey: qk.jobs, exact: true });
      await waitFor(() => expect(jobsFetchCount).toBe(readsAtSteady + 1), T);
      expect(document.querySelector('[data-slot="jobs-confirming"]')).toBeNull();

      // Ordinary Core restart emits a foreign-epoch frame while the poll is already in flight:
      // visible confirmation notice appears immediately and arms the confirmation deadline.
      abortSpy.mockClear();
      vi.useFakeTimers();
      act(() => {
        socket().emit(
          job("bundle_build", "after-restart", "start", {
            ...view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:after-restart" }),
          }),
        );
      });
      const confirmingNotice = screen.getByText(/Confirming job queues with core/i);
      expect(confirmingNotice.closest('[data-slot="jobs-confirming"]')?.tagName).toBe("OUTPUT");

      // Advancing past JOBS_CONFIRM_TIMEOUT_MS aborts the already-in-flight poll (1st abort) and
      // starts the automatic confirming follow-up GET; advancing once more aborts that stalled
      // follow-up (2nd abort) and surfaces Retry.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(JOBS_CONFIRM_TIMEOUT_MS);
        await poll.catch(() => undefined);
      });
      expect(abortSpy).toHaveBeenCalledTimes(1);
      expect(jobsFetchCount).toBe(readsAtSteady + 2);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(JOBS_CONFIRM_TIMEOUT_MS);
      });
      vi.useRealTimers();
      expect(abortSpy).toHaveBeenCalledTimes(2);

      const timeoutAlert = await screen.findByText(/Timed out confirming job queues with core/i, undefined, T);
      const retryBtn = within(timeoutAlert.closest("div")!.parentElement!).getByRole("button", { name: "Retry" });

      stallJobs = false;
      jobsReply = view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:after-restart" });
      await user.click(retryBtn);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-b"), T);
      expect(within(figures).getByText("bundle_build:after-restart")).toBeInTheDocument();
      await waitFor(() => expect(document.querySelector('[data-slot="jobs-confirming"]')).toBeNull(), T);
    } finally {
      vi.useRealTimers();
      abortSpy.mockRestore();
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("settles into unordered mode on a post-observation unstamped GET /jobs, retires the prior epoch, keeps held-updates visible on read failure, and bounds unordered follow-ups", async () => {
    const legacyView = (over: Partial<JobsView> = {}): JobsView =>
      ({
        light_depth: 0,
        light_dropped: 0,
        heavy_depth: 0,
        heavy_dropped: 0,
        heavy_completed: 4,
        heavy_failed: 0,
        heavy_running: null,
        ...over,
      }) as JobsView;
    const legacyWsFrame = (target: string, over: Partial<JobsView> = {}) =>
      JSON.stringify({
        type: "job",
        data: {
          kind: "bundle_build",
          target,
          job: `bundle_build:${target}`,
          run: `run-${target}`,
          phase: "start",
          ...legacyView(over),
        },
      });

    let jobsReply: JobsView = view("epoch-a", 10, { heavy_completed: 10, heavy_running: "bundle_build:old" });
    let jobsMode: "ok" | "hold" | "500" | "stall" = "ok";
    let stalledCount = 0;
    const jobsGates: Array<() => void> = [];
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
        if (jobsMode === "500") {
          return new Response(JSON.stringify({ error: { code: "internal", message: "core down" } }), {
            status: 500,
            headers: { "content-type": "application/json" },
          });
        }
        if (jobsMode === "stall") {
          stalledCount += 1;
          return new Promise<Response>(() => {});
        }
        if (jobsMode === "hold") {
          const snapshot = jobsReply;
          await new Promise<void>((r) => jobsGates.push(r));
          return new Response(JSON.stringify(snapshot), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
      }
      return fetchMock(req);
    });
    try {
      const user = userEvent.setup();
      const { queryClient } = renderApp("/system");
      const figures = await screen.findByRole("group", { name: "Job queues now" }, T);
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-a"), T);
      openSocket();
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);

      // 1. Retire epoch-a by advancing cleanly to epoch-b via a post-observation GET /jobs.
      jobsReply = view("epoch-b", 2, { heavy_completed: 2, heavy_running: "bundle_build:epoch-b" });
      await act(async () => {
        await queryClient.refetchQueries({ queryKey: qk.jobs, exact: true });
      });
      await waitFor(() => expect(queryClient.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-b"), T);
      expect(document.querySelector('[data-slot="jobs-confirming"]')).toBeNull();

      // 2. An unstamped GET that started BEFORE epoch-b was observed must NOT overwrite epoch-b.
      const preBRead = 1;
      const retained = acceptJobsHttpRead(
        queryClient,
        preBRead,
        legacyView({ heavy_completed: 1, heavy_running: "bundle_build:ancient-legacy" }),
      );
      expect(retained.snapshot_epoch).toBe("epoch-b");
      // Settle the pending confirmation scheduled by the pre-observation read with epoch-b.
      await act(async () => {
        await queryClient.refetchQueries({ queryKey: qk.jobs, exact: true });
      });
      await waitFor(() => expect(document.querySelector('[data-slot="jobs-confirming"]')).toBeNull(), T);

      // 3. When an unstamped frame arrives during an already-in-flight ordered GET (returning
      //    epoch-b) and the queued unordered follow-up hangs, confirmation stays pending and the
      //    15s deadline bounds the follow-up to the Retry error path.
      jobsMode = "hold";
      jobsReply = view("epoch-b", 3, { heavy_completed: 3, heavy_running: "bundle_build:epoch-b-3" });
      const orderedPoll = queryClient.refetchQueries({ queryKey: qk.jobs, exact: true });
      await waitFor(() => expect(jobsGates).toHaveLength(1), T);

      vi.useFakeTimers();
      act(() => {
        socket().emit(legacyWsFrame("during-ordered", { heavy_completed: 3, heavy_running: "bundle_build:legacy-waiting" }));
      });
      expect(document.querySelector('[data-slot="jobs-confirming"]')).not.toBeNull();

      // Release the ordered GET while making the queued unordered follow-up stall.
      jobsMode = "stall";
      await act(async () => {
        jobsGates.shift()?.();
        await orderedPoll;
        await vi.advanceTimersByTimeAsync(0);
      });
      // Confirmation must remain pending for the queued unordered follow-up so the 15s deadline runs.
      expect(stalledCount).toBe(1);
      expect(document.querySelector('[data-slot="jobs-confirming"]')).not.toBeNull();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(JOBS_CONFIRM_TIMEOUT_MS);
        await vi.advanceTimersByTimeAsync(10);
      });
      vi.useRealTimers();
      expect((queryClient.getQueryState(qk.jobs)?.error as Error | null)?.message).toMatch(/Timed out confirming job queues with core/i);
      // On confirmation failure, BOTH the error state AND the held-live-updates explanation stay visible.
      const timeoutAlert = await screen.findByText(/Timed out confirming job queues with core/i, undefined, T);
      const heldNotice = document.querySelector('[data-slot="jobs-confirming"]');
      expect(heldNotice).not.toBeNull();
      expect(heldNotice).toHaveTextContent(/live updates are held until a read succeeds/i);

      // 4. Retry fails once with 500 -> held-live-updates notice STILL stays visible alongside ErrorState;
      //    then Retry succeeds with a post-observation unstamped GET -> clears confirmation and retires epoch-b.
      jobsMode = "500";
      const retryBtn1 = within(timeoutAlert.closest("div")!.parentElement!).getByRole("button", { name: "Retry" });
      await user.click(retryBtn1);
      await screen.findByText(/core down/i, undefined, T);
      expect(document.querySelector('[data-slot="jobs-confirming"]')).toHaveTextContent(/live updates are held until a read succeeds/i);

      jobsMode = "ok";
      jobsReply = legacyView({ heavy_completed: 4, heavy_running: "bundle_build:legacy-after-rollback" });
      await user.click(screen.getByRole("button", { name: "Retry" }));
      await waitFor(
        () => expect(within(figures).getByText("bundle_build:legacy-after-rollback")).toBeInTheDocument(),
        T,
      );
      await waitFor(() => expect(document.querySelector('[data-slot="jobs-confirming"]')).toBeNull(), T);

      // 5. BOTH previously retired epoch-a AND rolled-back epoch-b remain excluded, while unstamped
      //    legacy WS frames and genuinely new stamped epochs (epoch-c) apply cleanly.
      act(() => {
        expect(
          applyJobsEvent(queryClient, view("epoch-a", 99, { heavy_completed: 99, heavy_running: "bundle_build:zombie-a" })),
        ).toBe("skipped");
        expect(
          applyJobsEvent(queryClient, view("epoch-b", 99, { heavy_completed: 99, heavy_running: "bundle_build:zombie-b" })),
        ).toBe("skipped");
      });
      expect(within(figures).getByText("bundle_build:legacy-after-rollback")).toBeInTheDocument();

      act(() => {
        socket().emit(legacyWsFrame("legacy-live", { heavy_completed: 5, heavy_running: "bundle_build:legacy-live" }));
      });
      await waitFor(() => expect(within(figures).getByText("bundle_build:legacy-live")).toBeInTheDocument(), T);

      act(() => {
        socket().emit(
          job("bundle_build", "upgraded-c", "start", {
            ...view("epoch-c", 1, { heavy_completed: 1, heavy_running: "bundle_build:upgraded-c" }),
          }),
        );
      });
      await waitFor(() => expect(within(figures).getByText("bundle_build:upgraded-c")).toBeInTheDocument(), T);
    } finally {
      vi.useRealTimers();
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("still runs the queued follow-up GET when a foreign epoch arrives during a retry after an unstamped frame", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: 1, retryDelay: 0 } },
    });
    const gates: Array<() => void> = [];
    let attempt = 0;

    const fetchJobs = async (): Promise<JobsView> => {
      const readAt = beginJobsHttpRead(qc);
      attempt += 1;
      const curAttempt = attempt;
      try {
        if (curAttempt === 1) {
          await new Promise<void>((r) => gates.push(r));
          throw new Error("attempt 1 failed");
        }
        if (curAttempt === 2) {
          await new Promise<void>((r) => gates.push(r));
          return acceptJobsHttpRead(qc, readAt, view("epoch-a", 2, { heavy_completed: 2 }));
        }
        return acceptJobsHttpRead(qc, readAt, view("epoch-b", 2, { heavy_completed: 5 }));
      } finally {
        endJobsHttpRead(qc, readAt);
      }
    };

    const initial = acceptJobsHttpRead(qc, nextOrder(), view("epoch-a", 1, { heavy_completed: 1 }));
    qc.setQueryData(qk.jobs, initial);
    const observer = new QueryObserver<JobsView>(qc, {
      queryKey: qk.jobs,
      queryFn: fetchJobs,
      retry: 1,
      retryDelay: 0,
      staleTime: Infinity,
    });
    const stopObserver = observer.subscribe(() => {});
    try {
      const fetchPromise = qc.refetchQueries({ queryKey: qk.jobs, exact: true });
      await waitFor(() => expect(gates).toHaveLength(1), T);

      // 1. Unstamped frame arrives during attempt 1 -> queues follow-up on `q.promise`.
      const unstamped = {
        light_depth: 0,
        light_dropped: 0,
        heavy_depth: 0,
        heavy_dropped: 0,
        heavy_completed: 2,
        heavy_failed: 0,
        heavy_running: null,
      } as unknown as JobsView;
      expect(applyJobsEvent(qc, unstamped)).toBe("reconcile");
      reconcileJobsQuery(qc);

      // 2. Attempt 1 fails; retry attempt 2 starts within the same query promise.
      gates.shift()?.();
      await waitFor(() => expect(attempt).toBe(2), T);
      await waitFor(() => expect(gates).toHaveLength(1), T);

      // 3. Stamped foreign epoch-b arrives during attempt 2 -> merges into the same follow-up.
      expect(applyJobsEvent(qc, view("epoch-b", 1, { heavy_completed: 4 }))).toBe("reconcile");
      reconcileJobsQuery(qc);

      // 4. Attempt 2 succeeds with epoch-a (clearing unordered observation, leaving epoch-b pending).
      //    Settling must still trigger attempt 3 via invalidateQueries to resolve epoch-b.
      gates.shift()?.();
      await fetchPromise;
      await waitFor(() => expect(attempt).toBe(3), T);
      await waitFor(() => expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-b"), T);
      expect(isJobsConfirmationPending(qc)).toBe(false);
    } finally {
      stopObserver();
      qc.clear();
    }
  });
});
