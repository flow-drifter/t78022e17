// Job events: progress, and Check now's fallback when they don't come.
import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { mockApi } from "@/test/mock-api";
import { jobFrame } from "@/test/events";
import { renderApp } from "@/test/render";
import { applyEvent, resync, useEventStream, useJobReports } from "@/api/events";
import { qk, useJobs } from "@/api/queries";
import { acceptJobsHttpRead, applyJobsEvent } from "@/api/jobs-order";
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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAtFirstOpen);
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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAtFirstOpen);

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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReconnect);

    act(() => {
      socket().emit(job("bundle_build", "fresh", "start", { ...view("epoch-a", 41, { heavy_completed: 35, heavy_failed: 2, heavy_dropped: 1, light_dropped: 1, heavy_depth: 1, heavy_running: "bundle_build:fresh" }) }));
      socket().emit(job("bundle_build", "fresh", "end", { ...view("epoch-a", 42, { heavy_completed: 36, heavy_failed: 2, heavy_dropped: 1, light_dropped: 1, heavy_depth: 0, heavy_running: null }) }));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(42);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(36);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBeNull();
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReconnect);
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
      expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterPoll);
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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsWhileInactive);

    // Delayed frames (seq 8, 12) arrive while inactive: must NOT clear `isInvalidated` or fetch.
    act(() => {
      socket().emit(job("bundle_build", "old-inactive-1", "start", { ...view("epoch-a", 8, { heavy_running: "bundle_build:old-inactive-1" }) }));
      socket().emit(job("bundle_build", "old-inactive-2", "start", { ...view("epoch-a", 12, { heavy_running: "bundle_build:old-inactive-2" }) }));
    });
    expect(qc.getQueryState(qk.jobs)?.isInvalidated).toBe(true);
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsWhileInactive);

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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReactivate);

    act(() =>
      socket().emit(
        job("bundle_build", "live-after-reactivate", "start", {
          ...view("epoch-a", 26, { heavy_depth: 1, heavy_running: "bundle_build:live-after-reactivate" }),
        }),
      ),
    );
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(26);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBe("bundle_build:live-after-reactivate");
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReactivate);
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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReplace);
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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterReplace);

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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsBeforeRollover + 1);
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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterRollover);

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
    await waitFor(() => expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsBeforeAncient + 1), T);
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
    expect(calls.filter((c) => c.path === "/jobs").length).toBe(readsAfterAncient);
  });
});
