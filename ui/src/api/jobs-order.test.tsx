// Ordered JobsView reconciliation across HTTP GET /jobs and WebSocket job frames, job report retention,
// and dropped-event invalidation.
import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider, QueryObserver } from "@tanstack/react-query";
import { applyEvent, reportOver, useEventStream, useJobReports } from "@/api/events";
import {
  acceptJobsHttpRead,
  advanceJobsResyncFence,
  applyJobsEvent,
  beginJobsHttpRead,
  endJobsHttpRead,
  isJobsConfirmationPending,
  prepareJobsReplacement,
  reconcileJobsQuery,
  subscribeJobsConfirmation,
} from "@/api/jobs-order";
import { nextOrder } from "@/api/order";
import { JOBS_CONFIRM_TIMEOUT_MS, qk, useJobs, useJobsConfirmationPending } from "@/api/queries";
import type { JobsView } from "@/api/types";
import { jobFrame } from "@/test/events";
import { mockApi } from "@/test/mock-api";
import { openSocket, reconnect, socket } from "@/test/sockets";

const T = { timeout: 8000 };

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

describe("job event invalidation and report retention", () => {
  it("applies job snapshots without a read, invalidates targeted bundle status, and refreshes all statuses on dropped > 0", () => {
    const qcBuild = new QueryClient();
    qcBuild.setQueryData(qk.bundle("block-common", "status"), { x: 1 });
    qcBuild.setQueryData(qk.bundle("other", "status"), { x: 1 });
    applyEvent(qcBuild, jobFrame("bundle_build", "block-common", "end", { heavy_completed: 7 }));
    expect(qcBuild.getQueryData<JobsView>(qk.jobs)?.heavy_completed).toBe(7);
    expect(qcBuild.getQueryState(qk.bundle("block-common", "status"))?.isInvalidated).toBe(true);
    expect(qcBuild.getQueryState(qk.bundle("other", "status"))?.isInvalidated).toBe(false);

    const qcDrop = new QueryClient();
    const keys = [
      qk.bundle("other", "status"),
      qk.bundleStatus,
      qk.feedStatus,
      qk.feed("f", "status"),
      qk.feed("f", "runs"),
      qk.providerStatus,
      qk.provider("p", "status"),
    ];
    const untouched = [qk.bundle("other", "versions"), qk.edgeStatus("e1")];
    for (const k of [...keys, ...untouched]) qcDrop.setQueryData(k, { x: 1 });

    applyEvent(qcDrop, jobFrame("feed_ingest", "x", "end"));
    expect(keys.some((k) => qcDrop.getQueryState(k)?.isInvalidated)).toBe(false);

    applyEvent(qcDrop, jobFrame("feed_ingest", "x", "end", { dropped: 1 }));
    for (const k of keys) expect(qcDrop.getQueryState(k)?.isInvalidated, JSON.stringify(k)).toBe(true);
    for (const k of untouched) expect(qcDrop.getQueryState(k)?.isInvalidated, JSON.stringify(k)).toBe(false);
  });

  it("retains at most 50 job reports per job key, keeping the latest report at the end", () => {
    mockApi();
    const qc = new QueryClient();
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    const since = nextOrder();
    const { result, unmount } = renderHook(
      () => {
        useEventStream(true);
        return useJobReports(since, (j) => j.kind === "bundle_build");
      },
      { wrapper },
    );
    openSocket();

    act(() => {
      for (let i = 0; i < 60; i++) {
        socket().emit(jobFrame("bundle_build", `b-${i}`, "start"));
      }
      // Update an already-retained job (b-30) and verify it moves to the end without duplicating.
      socket().emit(jobFrame("bundle_build", "b-30", "end"));
    });

    const jobIds = result.current.map((r) => r.job);
    expect(result.current).toHaveLength(50);
    expect(new Set(jobIds).size).toBe(50);
    expect(jobIds).not.toContain("bundle_build:b-5");
    expect(jobIds.filter((j) => j === "bundle_build:b-30")).toHaveLength(1);
    expect(result.current.at(-1)?.job).toBe("bundle_build:b-30");
    expect(result.current.at(-1)?.phase).toBe("end");
    unmount();
  });

  it("reportOver ends a running report only after a subsequent non-busy status read", () => {
    mockApi();
    const qc = new QueryClient();
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    const since = nextOrder();
    const { result, unmount } = renderHook(
      () => {
        useEventStream(true);
        return useJobReports(since, (j) => j.target === "b1");
      },
      { wrapper },
    );
    openSocket();

    const beforeStart = nextOrder();
    act(() => {
      socket().emit(jobFrame("bundle_build", "b1", "start"));
    });
    const running = result.current[0]!;
    const afterStart = nextOrder();
    expect(reportOver(running, beforeStart, false)).toBe(false);
    expect(reportOver(running, afterStart, true)).toBe(false);
    expect(reportOver(running, afterStart, false)).toBe(true);

    act(() => {
      socket().emit(jobFrame("bundle_build", "b1", "end"));
    });
    // End reports are already final and not flagged as stale running reports.
    expect(reportOver(result.current[0]!, afterStart, false)).toBe(false);
    unmount();
  });
});

describe("ordered JobsView snapshots across HTTP GET /jobs and WebSocket job frames", () => {
  it.each([
    ["no snapshot_epoch", { snapshot_epoch: undefined }],
    ["an empty snapshot_epoch", { snapshot_epoch: "" }],
    ["no snapshot_seq", { snapshot_seq: undefined }],
    ["a fractional snapshot_seq", { snapshot_seq: 1.5 }],
    ["a negative snapshot_seq", { snapshot_seq: -1 }],
    ["no light_depth", { light_depth: undefined }],
  ])("ignores a malformed job frame and rejects GET /jobs with %s", (_, broken) => {
    const qc = new QueryClient();
    const malformed = { ...view("epoch-a", 9, { heavy_completed: 99 }), ...broken } as JobsView;
    const assertRejected = () => {
      expect(applyJobsEvent(qc, malformed)).toBe("skipped");
      expect(() => acceptJobsHttpRead(qc, nextOrder(), malformed)).toThrow("Core's answer didn't carry the job queues.");
      expect(isJobsConfirmationPending(qc)).toBe(false);
    };
    assertRejected();
    expect(qc.getQueryData(qk.jobs)).toBeUndefined();

    const current = view("epoch-a", 1);
    qc.setQueryData(qk.jobs, acceptJobsHttpRead(qc, nextOrder(), current));
    assertRejected();
    expect(qc.getQueryData(qk.jobs)).toEqual(current);
    expect(applyJobsEvent(qc, view("epoch-a", 2))).toBe("applied");
    qc.clear();
  });

  it("rejects delayed equal-or-lower sequence frames within the same epoch without extra reads", () => {
    const qc = new QueryClient();
    const cur = view("epoch-a", 20, { heavy_completed: 30, heavy_running: null });
    qc.setQueryData(qk.jobs, acceptJobsHttpRead(qc, nextOrder(), cur));

    expect(applyJobsEvent(qc, view("epoch-a", 20, { heavy_completed: 30, heavy_running: "bundle_build:old" }))).toBe("skipped");
    expect(applyJobsEvent(qc, view("epoch-a", 19, { heavy_completed: 29, heavy_running: "bundle_build:older" }))).toBe("skipped");
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(cur);

    const newer = view("epoch-a", 21, { heavy_completed: 30, heavy_running: "bundle_build:next" });
    expect(applyJobsEvent(qc, newer)).toBe("applied");
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(newer);
    qc.clear();
  });

  it("prevents a slow passive HTTP read from rolling back a newer WebSocket frame", () => {
    const qc = new QueryClient();
    const base = view("epoch-a", 10, { heavy_completed: 10 });
    qc.setQueryData(qk.jobs, acceptJobsHttpRead(qc, nextOrder(), base));

    const slowReadAt = beginJobsHttpRead(qc);
    const newerFrame = view("epoch-a", 14, { heavy_completed: 14, heavy_running: "bundle_build:live" });
    expect(applyJobsEvent(qc, newerFrame)).toBe("applied");

    const returned = acceptJobsHttpRead(qc, slowReadAt, view("epoch-a", 11, { heavy_completed: 11, heavy_running: null }));
    endJobsHttpRead(qc, slowReadAt);
    expect(returned).toEqual(newerFrame);
    expect(applyJobsEvent(qc, view("epoch-a", 12, { heavy_completed: 12 }))).toBe("skipped");
    qc.clear();
  });

  it("settles a foreign epoch with one read sent after its first frame and retires the foreign epoch", () => {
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

  it("retains the highest sequence per pending foreign epoch across bursts and bounded eviction", () => {
    const qc = new QueryClient();
    const cur = view("epoch-a", 10, { heavy_completed: 10, heavy_running: null });
    qc.setQueryData(qk.jobs, acceptJobsHttpRead(qc, nextOrder(), cur));

    expect(applyJobsEvent(qc, view("epoch-b", 1, { heavy_running: "bundle_build:s1" }))).toBe("reconcile");
    const sentBeforeSup = nextOrder();
    applyJobsEvent(qc, view("epoch-b", 4, { heavy_completed: 4, heavy_running: null }));
    applyJobsEvent(qc, view("epoch-b", 2, { heavy_completed: 2, heavy_running: "bundle_build:s2" }));
    applyJobsEvent(qc, view("epoch-b", 4, { heavy_completed: 4, heavy_running: "bundle_build:dup4" }));
    applyJobsEvent(qc, view("epoch-b", 3, { heavy_completed: 3, heavy_running: "bundle_build:s3" }));
    applyJobsEvent(qc, view("epoch-sup", 99, { heavy_completed: 99 }));
    const sentAfterSup = nextOrder();

    const adopted = acceptJobsHttpRead(qc, sentAfterSup, view("epoch-b", 1, { heavy_running: "bundle_build:s1" }));
    qc.setQueryData(qk.jobs, adopted);
    expect(adopted.snapshot_epoch).toBe("epoch-b");
    expect(adopted.snapshot_seq).toBe(4);
    expect(adopted.heavy_running).toBeNull();
    expect(adopted.heavy_completed).toBe(4);
    expect(applyJobsEvent(qc, view("epoch-sup", 100, { heavy_completed: 100 }))).toBe("skipped");

    for (let i = 0; i < 20; i++) {
      applyJobsEvent(qc, view(`epoch-noise-${i}`, 10 + i));
    }
    expect(applyJobsEvent(qc, view("epoch-c", 3, { heavy_completed: 3, heavy_running: "bundle_build:c3" }))).toBe("reconcile");
    const sentC = nextOrder();
    const adoptedC = acceptJobsHttpRead(qc, sentC, view("epoch-c", 5, { heavy_completed: 5, heavy_running: null }));
    qc.setQueryData(qk.jobs, adoptedC);
    expect(adoptedC.snapshot_seq).toBe(5);
    expect(adoptedC.heavy_running).toBeNull();
    expect(acceptJobsHttpRead(qc, sentBeforeSup, view("epoch-b", 9))).toEqual(adoptedC);
    qc.clear();
  });

  it("enforces resyncFence directly without cancellation and excludes fenced reads from coverage", () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const initial = view("epoch-a", 10, { heavy_completed: 10, heavy_running: null });
    const firstRead = beginJobsHttpRead(qc);
    qc.setQueryData<JobsView>(qk.jobs, acceptJobsHttpRead(qc, firstRead, initial));
    endJobsHttpRead(qc, firstRead);

    const foreign1 = view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:b1" });
    expect(applyJobsEvent(qc, foreign1)).toBe("reconcile");
    const preFenceRead = beginJobsHttpRead(qc);
    const foreign2 = view("epoch-b", 2, { heavy_completed: 0, heavy_running: "bundle_build:b2" });
    expect(applyJobsEvent(qc, foreign2)).toBe("skipped");

    advanceJobsResyncFence(qc);
    const staleHigher = view("epoch-a", 25, { heavy_completed: 25, heavy_running: "bundle_build:stale" });
    expect(acceptJobsHttpRead(qc, preFenceRead, staleHigher)).toEqual(initial);
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(initial);

    const foreign3 = view("epoch-b", 3, { heavy_completed: 0, heavy_running: "bundle_build:b3" });
    expect(applyJobsEvent(qc, foreign3)).toBe("reconcile");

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

  it("holds replaced epoch unverified until post-replacement GET confirms or retires it, notifying confirmation subscribers", () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    let notifications = 0;
    const unsub = subscribeJobsConfirmation(qc, () => {
      notifications += 1;
    });

    const oldEpoch = view("epoch-old", 50, { heavy_completed: 50 });
    qc.setQueryData(qk.jobs, acceptJobsHttpRead(qc, nextOrder(), oldEpoch));
    expect(isJobsConfirmationPending(qc)).toBe(false);

    prepareJobsReplacement(qc);
    expect(isJobsConfirmationPending(qc)).toBe(true);
    expect(notifications).toBeGreaterThan(0);

    // Late frames from the unverified epoch request confirmation rather than overwriting the cache.
    expect(applyJobsEvent(qc, view("epoch-old", 51, { heavy_completed: 51 }))).toBe("reconcile");
    expect(qc.getQueryData(qk.jobs)).toEqual(oldEpoch);

    const readAt = beginJobsHttpRead(qc);
    const replacement = view("epoch-new", 0, { heavy_completed: 0 });
    const confirmed = acceptJobsHttpRead(qc, readAt, replacement);
    endJobsHttpRead(qc, readAt);
    qc.setQueryData(qk.jobs, confirmed);

    expect(confirmed).toEqual(replacement);
    expect(isJobsConfirmationPending(qc)).toBe(false);
    expect(applyJobsEvent(qc, view("epoch-old", 99, { heavy_completed: 99 }))).toBe("skipped");
    unsub();

    // Confirming the unverified replaced epoch as still live reconciles the higher buffered frame.
    const qcSame = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const base = view("epoch-same", 10, { heavy_completed: 10 });
    qcSame.setQueryData(qk.jobs, acceptJobsHttpRead(qcSame, nextOrder(), base));
    prepareJobsReplacement(qcSame);
    expect(isJobsConfirmationPending(qcSame)).toBe(true);
    const newerDuringConfirm = view("epoch-same", 14, { heavy_completed: 14, heavy_running: "bundle_build:post" });
    expect(applyJobsEvent(qcSame, newerDuringConfirm)).toBe("reconcile");
    expect(qcSame.getQueryData(qk.jobs)).toEqual(base);

    const confirmRead = beginJobsHttpRead(qcSame);
    const reconciled = acceptJobsHttpRead(qcSame, confirmRead, view("epoch-same", 12, { heavy_completed: 12 }));
    endJobsHttpRead(qcSame, confirmRead);
    qcSame.setQueryData(qk.jobs, reconciled);
    expect(reconciled).toEqual(newerDuringConfirm);
    expect(isJobsConfirmationPending(qcSame)).toBe(false);
  });

  it("queues a follow-up GET when a new foreign epoch arrives while an earlier reconciliation is settling", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    let fetchCount = 0;
    let resolveFirst!: (v: JobsView) => void;
    let firstReadAt = 0;

    const queryFn = () => {
      fetchCount += 1;
      const readAt = beginJobsHttpRead(qc);
      if (fetchCount === 1) {
        firstReadAt = readAt;
        return new Promise<JobsView>((resolve) => {
          resolveFirst = (v) => {
            const out = acceptJobsHttpRead(qc, firstReadAt, v);
            endJobsHttpRead(qc, firstReadAt);
            resolve(out);
          };
        });
      }
      const out = acceptJobsHttpRead(qc, readAt, view("epoch-c", 2, { heavy_completed: 5 }));
      endJobsHttpRead(qc, readAt);
      return Promise.resolve(out);
    };

    const initial = acceptJobsHttpRead(qc, nextOrder(), view("epoch-a", 1, { heavy_completed: 1 }));
    qc.setQueryData(qk.jobs, initial);
    const observer = new QueryObserver(qc, { queryKey: qk.jobs, queryFn, staleTime: 0 });
    const stop = observer.subscribe(() => {});
    await waitFor(() => expect(fetchCount).toBe(1));

    expect(applyJobsEvent(qc, view("epoch-b", 1, { heavy_completed: 4 }))).toBe("reconcile");
    reconcileJobsQuery(qc);
    expect(applyJobsEvent(qc, view("epoch-c", 1, { heavy_completed: 4 }))).toBe("reconcile");
    reconcileJobsQuery(qc);

    resolveFirst(view("epoch-a", 2, { heavy_completed: 2 }));
    await waitFor(() => expect(fetchCount).toBe(2));
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-c");
    stop();
  });
});

describe("production useJobs and fetchJobsWithDeadline reconciliation", () => {
  it("bounds an already-in-flight GET /jobs with JOBS_CONFIRM_TIMEOUT_MS on foreign epoch, surfaces 408 timeout, and settles on retry", async () => {
    let jobsReply = view("epoch-a", 10, { heavy_completed: 10, heavy_running: null });
    let stallJobs = false;
    let jobsRequests = 0;
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
        jobsRequests += 1;
        if (stallJobs) return new Promise<Response>(() => {});
      }
      return fetchMock(req);
    });
    const abortSpy = vi.spyOn(AbortController.prototype, "abort");
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    try {
      const { result, unmount } = renderHook(
        () => {
          useEventStream(true);
          const jobs = useJobs();
          const pending = useJobsConfirmationPending();
          return { data: jobs.data, error: jobs.error, refetch: jobs.refetch, pending };
        },
        { wrapper },
      );
      openSocket();
      await waitFor(() => expect(result.current.data?.snapshot_epoch).toBe("epoch-a"), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      const readsAtSteady = jobsRequests;

      // Start an ordinary poll while no confirmation is pending; it stalls.
      stallJobs = true;
      const poll = qc.refetchQueries({ queryKey: qk.jobs, exact: true });
      await waitFor(() => expect(jobsRequests).toBe(readsAtSteady + 1), T);
      expect(result.current.pending).toBe(false);

      // Foreign-epoch frame arms the confirmation deadline for the already-in-flight poll.
      abortSpy.mockClear();
      vi.useFakeTimers();
      act(() => {
        socket().emit(
          jobFrame("bundle_build", "after-restart", "start", {
            ...view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:after-restart" }),
          }),
        );
      });
      expect(result.current.pending).toBe(true);

      // First timeout aborts the hung poll and triggers the confirming follow-up GET; second aborts it with 408.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(JOBS_CONFIRM_TIMEOUT_MS);
        await poll.catch(() => undefined);
      });
      expect(abortSpy).toHaveBeenCalledTimes(1);
      expect(jobsRequests).toBe(readsAtSteady + 2);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(JOBS_CONFIRM_TIMEOUT_MS);
      });
      vi.useRealTimers();
      expect(abortSpy).toHaveBeenCalledTimes(2);
      await waitFor(() => expect(result.current.error?.message).toMatch(/Timed out confirming job queues/i), T);
      expect(result.current.pending).toBe(true);

      // Once Core answers again, retrying confirms epoch-b and clears confirmation-pending.
      stallJobs = false;
      jobsReply = view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:after-restart" });
      await act(() => result.current.refetch());
      await waitFor(() => expect(result.current.data?.snapshot_epoch).toBe("epoch-b"), T);
      expect(result.current.data?.heavy_running).toBe("bundle_build:after-restart");
      expect(result.current.pending).toBe(false);
      unmount();
    } finally {
      vi.useRealTimers();
      abortSpy.mockRestore();
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("skips a queued follow-up GET when a 503 retry already reconciles the epoch, and retains it when retries fail", async () => {
    let jobsReply = view("epoch-a", 10, { heavy_completed: 10, heavy_running: null });
    let jobsRequests = 0;
    const plannedStatuses: number[] = [];
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
        jobsRequests += 1;
        const status = plannedStatuses.shift() ?? 200;
        if (status !== 200) {
          return new Response(JSON.stringify({ error: { code: "unavailable", message: "try again" } }), {
            status,
            headers: { "content-type": "application/json" },
          });
        }
      }
      return fetchMock(req);
    });
    let onRetryDelay: (() => void) | null = null;
    const waitForRetryDelay = () =>
      new Promise<void>((resolve) => {
        onRetryDelay = resolve;
      });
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
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    try {
      const { result, unmount } = renderHook(
        () => {
          useEventStream(true);
          return useJobs();
        },
        { wrapper },
      );
      openSocket();
      await waitFor(() => expect(result.current.data?.snapshot_seq).toBe(10), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      const readsAtSteady = jobsRequests;

      // 1. Attempt 1 returns 503; seq 2 arrives during retry delay; attempt 2 (200) adopts seq 2 with no 3rd GET.
      vi.useFakeTimers();
      jobsReply = view("epoch-b", 1, { heavy_completed: 0, heavy_running: "bundle_build:b1" });
      plannedStatuses.push(503, 200);
      const retryDelay1 = waitForRetryDelay();
      act(() => {
        socket().emit(jobFrame("bundle_build", "b1", "start", jobsReply));
      });
      await retryDelay1;
      expect(jobsRequests).toBe(readsAtSteady + 1);

      act(() => {
        socket().emit(
          jobFrame("bundle_build", "b1", "end", {
            outcome: "ok",
            ms: 50,
            ...view("epoch-b", 2, { heavy_completed: 1, heavy_running: null }),
          }),
        );
      });
      expect(jobsRequests).toBe(readsAtSteady + 1);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(550);
      });
      expect(result.current.data?.snapshot_epoch).toBe("epoch-b");
      expect(result.current.data?.snapshot_seq).toBe(2);
      expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle");
      expect(jobsRequests).toBe(readsAtSteady + 2);

      // 2. Both retry attempts return 503; the deferred follow-up GET runs after exhaustion and adopts epoch-c seq 2.
      const readsBeforeExhausted = jobsRequests;
      jobsReply = view("epoch-c", 1, { heavy_completed: 0, heavy_running: "bundle_build:c1" });
      plannedStatuses.push(503, 503, 200);
      const retryDelay2 = waitForRetryDelay();
      act(() => {
        socket().emit(jobFrame("bundle_build", "c1", "start", jobsReply));
      });
      await retryDelay2;
      expect(jobsRequests).toBe(readsBeforeExhausted + 1);

      act(() => {
        socket().emit(
          jobFrame("bundle_build", "c1", "end", {
            outcome: "ok",
            ms: 25,
            ...view("epoch-c", 2, { heavy_completed: 1, heavy_running: null }),
          }),
        );
      });

      await act(async () => {
        await vi.advanceTimersByTimeAsync(550);
      });
      vi.useRealTimers();
      await waitFor(() => expect(result.current.data?.snapshot_epoch).toBe("epoch-c"), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(jobsRequests).toBe(readsBeforeExhausted + 3);
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2);
      unmount();
    } finally {
      vi.useRealTimers();
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("never lets a delayed previous-epoch GET override an empty-cache first frame from a newer epoch", async () => {
    let releaseFirst!: () => void;
    let jobsRequests = 0;
    let jobsReply = view("epoch-old", 500, { heavy_completed: 100, heavy_running: null });
    const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
        jobsRequests += 1;
        if (jobsRequests === 1) {
          await new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
          return new Response(JSON.stringify(view("epoch-old", 500, { heavy_completed: 100 })), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
      }
      return fetchMock(req);
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const observedEpochs: string[] = [];
    const unsubCache = qc.getQueryCache().subscribe(() => {
      const epoch = qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch;
      if (epoch) observedEpochs.push(epoch);
    });
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    try {
      const { result, unmount } = renderHook(
        () => {
          useEventStream(true);
          return useJobs();
        },
        { wrapper },
      );
      await waitFor(() => expect(jobsRequests).toBe(1), T);
      openSocket();

      // A live frame from the restarted epoch arrives before the delayed initial GET finishes.
      jobsReply = view("epoch-new", 2, { heavy_completed: 1, heavy_running: "bundle_build:live" });
      act(() => {
        socket().emit(jobFrame("bundle_build", "live", "start", view("epoch-new", 1, { heavy_completed: 0, heavy_running: "bundle_build:live" })));
      });
      await waitFor(() => expect(result.current.data?.snapshot_epoch).toBe("epoch-new"), T);

      // Releasing the delayed previous-epoch GET triggers confirmation instead of rolling back to epoch-old.
      act(() => releaseFirst());
      await waitFor(() => expect(jobsRequests).toBeGreaterThanOrEqual(2), T);
      await waitFor(() => expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(2), T);
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-new");
      expect(observedEpochs).not.toContain("epoch-old");
      unmount();
    } finally {
      unsubCache();
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("handles buffered-old-first on empty cache in one read, and resolves tie-breaker retry without false retirement", async () => {
    // Case A: Buffered old frame arrives before useJobs mounts; GET /jobs settles epoch-live in 1 read.
    {
      const liveZero = view("epoch-live", 0, { heavy_completed: 0, heavy_running: null });
      const { calls } = mockApi([{ method: "GET", path: "/jobs", body: () => liveZero }]);
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
      const stream = renderHook(() => useEventStream(true), { wrapper });
      openSocket();

      act(() => {
        socket().emit(jobFrame("bundle_build", "buffered-first", "end", view("epoch-old-first", 500, { heavy_completed: 99 })));
      });
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-old-first");

      const jobsHook = renderHook(() => useJobs(), { wrapper });
      await waitFor(() => expect(jobsHook.result.current.data?.snapshot_epoch).toBe("epoch-live"), T);
      await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
      expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(1);

      act(() => {
        socket().emit(jobFrame("bundle_build", "buffered-late", "end", view("epoch-old-first", 501, { heavy_completed: 100 })));
      });
      expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-live");
      expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(1);
      jobsHook.unmount();
      stream.unmount();
    }

    // Case B: Concurrent empty-cache GET (epoch-live) and buffered frame (epoch-stale), with failing tie-breaker R2 (500).
    {
      const liveZero = view("epoch-live", 0, { heavy_completed: 0, heavy_running: null });
      const liveOne = view("epoch-live", 1, { heavy_completed: 0, heavy_running: "bundle_build:fresh" });
      let attempt = 0;
      const gates: Array<() => void> = [];
      const { fetchMock } = mockApi([{ method: "GET", path: "/jobs", body: () => (attempt <= 1 ? liveZero : liveOne) }]);
      vi.stubGlobal("fetch", async (req: Request) => {
        if (req.method === "GET" && new URL(req.url).pathname.endsWith("/jobs")) {
          attempt += 1;
          if (attempt === 2) {
            await new Promise<void>((r) => gates.push(r));
            return new Response(JSON.stringify({ error: { code: "unavailable", message: "retry" } }), {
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
        const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
        const { result, unmount } = renderHook(
          () => {
            useEventStream(true);
            return useJobs();
          },
          { wrapper },
        );
        openSocket();
        await waitFor(() => expect(gates).toHaveLength(1), T);

        act(() => {
          socket().emit(jobFrame("bundle_build", "buffered-old", "end", view("epoch-stale", 500, { heavy_completed: 99 })));
        });
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-stale");

        await act(async () => {
          gates.shift()?.();
        });
        await waitFor(() => expect(gates).toHaveLength(1), T);
        expect(attempt).toBe(2);

        await act(async () => {
          gates.shift()?.();
        });
        await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);

        act(() => {
          socket().emit(jobFrame("bundle_build", "fresh", "start", liveOne));
        });
        await waitFor(() => expect(gates).toHaveLength(1), T);
        await act(async () => {
          gates.shift()?.();
        });
        await waitFor(() => expect(result.current.data?.snapshot_epoch).toBe("epoch-live"), T);
        await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
        expect(attempt).toBe(3);

        act(() => {
          socket().emit(jobFrame("bundle_build", "buffered-old-2", "end", view("epoch-stale", 501, { heavy_completed: 100 })));
        });
        expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-live");
        expect(attempt).toBe(3);
        unmount();
      } finally {
        vi.stubGlobal("fetch", fetchMock);
      }
    }
  });

  it("still runs the queued follow-up GET when a new foreign epoch arrives during a retry that settles an earlier one", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: 1, retryDelay: 0 } } });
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
        return acceptJobsHttpRead(qc, readAt, view("epoch-c", 2, { heavy_completed: 5 }));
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

      expect(applyJobsEvent(qc, view("epoch-b", 1, { heavy_completed: 4 }))).toBe("reconcile");
      reconcileJobsQuery(qc);

      gates.shift()?.();
      await waitFor(() => expect(attempt).toBe(2), T);
      await waitFor(() => expect(gates).toHaveLength(1), T);

      expect(applyJobsEvent(qc, view("epoch-c", 1, { heavy_completed: 4 }))).toBe("reconcile");
      reconcileJobsQuery(qc);

      gates.shift()?.();
      await fetchPromise;
      await waitFor(() => expect(attempt).toBe(3), T);
      await waitFor(() => expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_epoch).toBe("epoch-c"), T);
      expect(isJobsConfirmationPending(qc)).toBe(false);
    } finally {
      stopObserver();
      qc.clear();
    }
  });

  it("handles inactive cache reactivation without letting delayed frames clear staleness or overwrite the reactivated read", async () => {
    let jobsReply = view("epoch-a", 10, { heavy_completed: 30, heavy_running: null });
    const { calls } = mockApi([{ method: "GET", path: "/jobs", body: () => jobsReply }]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    const stream = renderHook(() => useEventStream(true), { wrapper });
    const firstMount = renderHook(() => useJobs(), { wrapper });

    openSocket();
    await waitFor(() => expect(firstMount.result.current.data?.snapshot_seq).toBe(10), T);

    firstMount.unmount();
    const readsWhileInactive = calls.filter((c) => c.path === "/jobs").length;

    // Reconnect marks the inactive qk.jobs invalidated without fetching while unmounted.
    jobsReply = view("epoch-a", 25, { heavy_completed: 30, heavy_running: null, heavy_depth: 0 });
    await reconnect();
    expect(qc.getQueryState(qk.jobs)?.isInvalidated).toBe(true);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsWhileInactive);

    // Delayed frames arriving while inactive must not clear isInvalidated or trigger fetches.
    act(() => {
      socket().emit(jobFrame("bundle_build", "old-inactive-1", "start", view("epoch-a", 8, { heavy_running: "bundle_build:old-inactive-1" })));
      socket().emit(jobFrame("bundle_build", "old-inactive-2", "start", view("epoch-a", 12, { heavy_running: "bundle_build:old-inactive-2" })));
    });
    expect(qc.getQueryState(qk.jobs)?.isInvalidated).toBe(true);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsWhileInactive);

    // Remounting fetches fresh seq 25; delayed frames <= 25 are skipped and seq 26 applies immediately.
    const secondMount = renderHook(() => useJobs(), { wrapper });
    await waitFor(() => expect(secondMount.result.current.data?.snapshot_seq).toBe(25), T);
    await waitFor(() => expect(qc.getQueryState(qk.jobs)?.fetchStatus).toBe("idle"), T);
    const readsAfterReactivate = calls.filter((c) => c.path === "/jobs").length;
    expect(readsAfterReactivate).toBe(readsWhileInactive + 1);

    act(() => {
      socket().emit(jobFrame("bundle_build", "late-1", "start", view("epoch-a", 21, { heavy_depth: 2, heavy_running: "bundle_build:late-1" })));
      socket().emit(jobFrame("bundle_build", "late-2", "start", view("epoch-a", 24, { heavy_depth: 1, heavy_running: "bundle_build:late-2" })));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)).toEqual(jobsReply);
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterReactivate);

    act(() => {
      socket().emit(jobFrame("bundle_build", "live-after-reactivate", "start", view("epoch-a", 26, { heavy_depth: 1, heavy_running: "bundle_build:live-after-reactivate" })));
    });
    expect(qc.getQueryData<JobsView>(qk.jobs)?.snapshot_seq).toBe(26);
    expect(qc.getQueryData<JobsView>(qk.jobs)?.heavy_running).toBe("bundle_build:live-after-reactivate");
    expect(calls.filter((c) => c.path === "/jobs")).toHaveLength(readsAfterReactivate);
    secondMount.unmount();
    stream.unmount();
  });
});
