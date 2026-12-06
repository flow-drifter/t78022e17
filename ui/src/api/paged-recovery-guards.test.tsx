// Durable verification of duplicate row ID validation, immediate replacement-row discarding
// (Decision 0240), superseded ordinary resync auto-completion, and capped reconnect continuations.
import { describe, expect, it, vi } from "vitest";
import type * as React from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { PAGED_EVENT_GAP_MS, usePagedList } from "@/api/queries/paged";

type Item = { id: string; score: number };
type Page = { items: Item[]; next_cursor: string | null };

const makeItems = (...pairs: [string, number][]): Item[] => pairs.map(([id, score]) => ({ id, score }));
const makePage = (ids: string[], next_cursor: string | null): Page => ({
  items: ids.map((id, i) => ({ id, score: 100 - i })),
  next_cursor,
});
const idsOf = (d: InfiniteData<Page> | undefined) => d?.pages.flatMap((p) => p.items.map((r) => r.id)) ?? [];

function makeClient() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  );
  return { qc, wrapper };
}

function createScoredSource(initial: Item[], pageSize = 2) {
  let store = initial;
  let minScore = -Infinity;
  let failCursor: string | null = null;
  let failAll: string | null = null;
  const holds = new Map<string, { promise: Promise<void>; release: () => void; signal?: AbortSignal }>();
  const cursors: (string | undefined)[] = [];

  const hold = (cursor: string) => {
    let release!: () => void;
    const promise = new Promise<void>((r) => {
      release = r;
    });
    const gate = { promise, release, signal: undefined as AbortSignal | undefined };
    holds.set(cursor, gate);
    return gate;
  };

  const fetchPage = async (cursor: string | undefined, signal: AbortSignal): Promise<Page> => {
    cursors.push(cursor);
    const gateKey = cursor ?? "HEAD";
    const gate = holds.get(gateKey);
    if (gate) {
      holds.delete(gateKey);
      gate.signal = signal;
      await gate.promise;
    }
    if (failAll) throw new Error(failAll);
    if (failCursor !== null && cursor === failCursor) throw new Error(`cursor ${cursor} failed`);
    const valid = store.filter((r) => r.score >= minScore);
    const start = cursor ? valid.findIndex((r) => r.id === cursor) + 1 : 0;
    const slice = valid.slice(start, start + pageSize);
    const hasMore = start + pageSize < valid.length;
    return { items: slice, next_cursor: hasMore ? slice.at(-1)!.id : null };
  };

  const opts = (queryKey: readonly unknown[], bounded = true) => ({
    queryKey,
    fetchPage,
    rowKey: (r: Item) => r.id,
    ...(bounded ? { snapshot: () => minScore, keep: (m: number) => (r: Item) => r.score >= m } : {}),
  });

  return {
    cursors,
    hold,
    opts,
    setStore: (next: Item[]) => {
      store = next;
    },
    setMinScore: (n: number) => {
      minScore = n;
    },
    setFailCursor: (c: string | null) => {
      failCursor = c;
    },
    setFailAll: (msg: string | null) => {
      failAll = msg;
    },
  };
}

describe("duplicate row ID validation with advancing cursors", () => {
  it("rejects intra-page and cross-page duplicates in fetchNextPage incrementally without polluting retry state", async () => {
    const { qc, wrapper } = makeClient();
    const key = ["dup-next-advancing"];
    let rowKeyCalls = 0;
    let c1Attempt = 0;
    let c2Attempt = 0;
    const responses = async (cursor: string | undefined): Promise<Page> => {
      if (cursor === undefined) return makePage(["10", "9"], "c1");
      if (cursor === "c1") {
        c1Attempt++;
        // Attempt 1: intra-page duplicate row ID even though next_cursor advances to c2.
        if (c1Attempt === 1) return makePage(["8", "8"], "c2");
        return makePage(["8", "7"], "c2");
      }
      if (cursor === "c2") {
        c2Attempt++;
        // Attempt 1: repeats row "9" from page 0 even though next_cursor advances to c3.
        if (c2Attempt === 1) return makePage(["9", "6"], "c3");
        return makePage(["6", "5"], "c3");
      }
      return makePage(["4", "3"], null);
    };

    const m = renderHook(
      () =>
        usePagedList({
          queryKey: key,
          fetchPage: responses,
          rowKey: (r) => {
            rowKeyCalls++;
            return r.id;
          },
          keep: () => () => true,
        }),
      { wrapper },
    );
    await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9"]));

    // 1. Intra-page duplicate on c1 is rejected without polluting retry state.
    await act(() => m.result.current.fetchNextPage());
    await waitFor(() => expect(m.result.current.isFetchNextPageError).toBe(true));
    expect(idsOf(m.result.current.data)).toEqual(["10", "9"]);
    await act(() => m.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7"]));

    // 2. Cross-page duplicate on c2 with advancing cursor is rejected; retry succeeds.
    await act(() => m.result.current.fetchNextPage());
    await waitFor(() => expect(m.result.current.isFetchNextPageError).toBe(true));
    expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7"]);
    await act(() => m.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7", "6", "5"]));

    // 3. Subsequent Load older indexes only the newly committed page incrementally (not all earlier pages).
    const beforeC3 = rowKeyCalls;
    await act(() => m.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7", "6", "5", "4", "3"]));
    // 2 rows indexed from newly committed c2 + 2 rows validated in c3 = 4 calls (far below full rescan of 8).
    expect(rowKeyCalls - beforeC3).toBe(4);
    m.unmount();
    qc.clear();
  });

  it("rejects intra-page and cross-page duplicates during multi-page refetch without polluting retry cycle", async () => {
    const { qc, wrapper } = makeClient();
    const key = ["dup-refetch-retry"];
    qc.setQueryDefaults(key, { retry: 1, retryDelay: 0 });
    let phase: "init" | "refetch-bad-older" | "refetch-bad-head" = "init";
    let olderAttempt = 0;

    const m = renderHook(
      () =>
        usePagedList<Page>({
          queryKey: key,
          rowKey: (r) => r.id,
          fetchPage: async (cursor): Promise<Page> => {
            if (cursor === undefined) {
              if (phase === "refetch-bad-head") return makePage(["10", "10"], "c1");
              return makePage(["10", "9"], "c1");
            }
            if (phase === "refetch-bad-older") {
              olderAttempt++;
              // Attempt 1 repeats "9" with an advancing cursor; retry attempt 2 must succeed cleanly.
              if (olderAttempt === 1) return makePage(["9", "8"], "c2");
              return makePage(["8", "7"], null);
            }
            return makePage(["8", "7"], null);
          },
        }),
      { wrapper },
    );
    await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9"]));
    await act(() => m.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7"]));

    phase = "refetch-bad-older";
    await act(() => qc.refetchQueries({ queryKey: key, exact: true }));
    expect(olderAttempt).toBe(2);
    expect(m.result.current.error).toBeNull();
    expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7"]);

    // Page-0 intra-page duplicate is rejected cleanly.
    phase = "refetch-bad-head";
    qc.setQueryDefaults(key, { retry: false });
    await act(() => qc.refetchQueries({ queryKey: key, exact: true }));
    await waitFor(() => expect(m.result.current.error).not.toBeNull());
    expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7"]);
    m.unmount();
    qc.clear();
  });

  it("rejects prefix and intra-page duplicates in bridgeHeadGap and revalidateBoundary while accepting legitimate tail overlap", async () => {
    const { qc, wrapper } = makeClient();

    // 1. bridgeHeadGap: reject repeating fresh head/prefix rows and intra-page dups; accept old-tail overlap.
    const bridgeKey = ["dup-bridge"];
    let bridgeMode: "init" | "dup-prefix" | "dup-intra" | "valid" = "init";
    const mBridge = renderHook(
      () =>
        usePagedList<Page>({
          queryKey: bridgeKey,
          rowKey: (r) => r.id,
          keep: () => () => true,
          fetchPage: async (cursor): Promise<Page> => {
            if (bridgeMode === "init") {
              if (cursor === undefined) return makePage(["4", "3"], "c3");
              return makePage(["2", "1"], null);
            }
            if (cursor === undefined) return makePage(["10", "9"], "c9");
            if (cursor === "c9") return makePage(["8", "7"], "c7");
            if (cursor === "c7") {
              if (bridgeMode === "dup-prefix") return makePage(["9", "6"], "c6");
              if (bridgeMode === "dup-intra") return makePage(["6", "6"], "c6");
              // Legitimate overlap with oldData ("4") must be accepted and bridged.
              return makePage(["6", "4"], "c4");
            }
            return makePage(["3", "2"], null);
          },
        }),
      { wrapper },
    );
    await waitFor(() => expect(idsOf(mBridge.result.current.data)).toEqual(["4", "3"]));
    await act(() => mBridge.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(mBridge.result.current.data)).toEqual(["4", "3", "2", "1"]));

    bridgeMode = "dup-prefix";
    await act(() => mBridge.result.current.refetch());
    await waitFor(() => expect(mBridge.result.current.error).not.toBeNull());
    expect(idsOf(mBridge.result.current.data)).toEqual(["4", "3", "2", "1"]);

    bridgeMode = "dup-intra";
    await act(() => mBridge.result.current.refetch());
    await waitFor(() => expect(mBridge.result.current.error).not.toBeNull());
    expect(idsOf(mBridge.result.current.data)).toEqual(["4", "3", "2", "1"]);

    bridgeMode = "valid";
    await act(() => mBridge.result.current.refetch());
    await waitFor(() => expect(mBridge.result.current.error).toBeNull());
    expect(idsOf(mBridge.result.current.data)).toEqual(["10", "9", "8", "7", "6", "4", "3", "2", "1"]);
    mBridge.unmount();

    // 2. revalidateBoundary (authoritative resync): reject repeating retained fresh prefix row; accept old-tail overlap.
    const resyncKey = ["dup-revalidate"];
    let resyncMode: "init" | "dup-prefix" | "valid" = "init";
    const mResync = renderHook(
      () =>
        usePagedList<Page>({
          queryKey: resyncKey,
          rowKey: (r) => r.id,
          keep: () => () => true,
          fetchPage: async (cursor): Promise<Page> => {
            if (resyncMode === "init") {
              if (cursor === undefined) return makePage(["10", "9"], "c9");
              return makePage(["8", "7"], null);
            }
            if (cursor === undefined) return makePage(["11", "10"], "c10");
            if (cursor === "c10") {
              if (resyncMode === "dup-prefix") return makePage(["10", "8"], "c8");
              return makePage(["9", "8"], "c8");
            }
            return makePage(["7"], null);
          },
        }),
      { wrapper },
    );
    await waitFor(() => expect(idsOf(mResync.result.current.data)).toEqual(["10", "9"]));
    await act(() => mResync.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(mResync.result.current.data)).toEqual(["10", "9", "8", "7"]));

    resyncMode = "dup-prefix";
    act(() => resync(qc));
    await waitFor(() => expect(mResync.result.current.error).not.toBeNull());
    expect(idsOf(mResync.result.current.data)).toEqual(["10", "9", "8", "7"]);

    resyncMode = "valid";
    await act(() => mResync.result.current.refetch());
    await waitFor(() => expect(mResync.result.current.error).toBeNull());
    expect(idsOf(mResync.result.current.data)).toEqual(["11", "10", "9", "8", "7"]);
    mResync.unmount();
    qc.clear();
  });
});

describe("replacement row discarding (Decision 0240)", () => {
  it("immediately discards old-dataset rows across pending, failure, unmount/remount, and retry while keeping ordinary errors intact", async () => {
    const { qc, wrapper } = makeClient();
    const key = ["replace-discard"];
    const src = createScoredSource(makeItems(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6]), 2);
    const m1 = renderHook(() => usePagedList(src.opts(key)), { wrapper });
    await waitFor(() => expect(idsOf(m1.result.current.data)).toEqual(["10", "9"]));
    await act(() => m1.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m1.result.current.data)).toEqual(["10", "9", "8", "7"]));

    // Ordinary (non-replacement) error keeps loaded rows visible.
    src.setFailAll("temporary outage");
    await act(() => m1.result.current.refetch());
    await waitFor(() => expect(m1.result.current.error?.message).toBe("temporary outage"));
    expect(idsOf(m1.result.current.data)).toEqual(["10", "9", "8", "7"]);
    src.setFailAll(null);
    await act(() => m1.result.current.refetch());
    await waitFor(() => expect(m1.result.current.error).toBeNull());

    // Dataset replacement: immediately discards old rows while first replacement read is pending.
    src.setStore(makeItems(["10", 10], ["9", 9], ["2", 2], ["1", 1]));
    const held = src.hold("HEAD");
    src.setFailAll("backup still restoring");
    act(() => resync(qc, true));
    expect(qc.getQueryData(key)).toBeUndefined();
    await waitFor(() => expect(m1.result.current.data).toBeUndefined());
    expect(m1.result.current.isPending).toBe(true);
    expect(m1.result.current.hasNextPage).toBe(false);

    // First replacement read fails: old rows stay absent, Retry error is surfaced.
    await act(async () => held.release());
    await waitFor(() => expect(m1.result.current.error?.message).toBe("backup still restoring"));
    expect(m1.result.current.data).toBeUndefined();
    expect(qc.getQueryData(key)).toBeUndefined();
    expect(m1.result.current.isError).toBe(true);
    expect(m1.result.current.hasNextPage).toBe(false);

    // Unmount and remount while replacement is still failing never flashes previous-dataset rows.
    m1.unmount();
    const m2 = renderHook(() => usePagedList(src.opts(key)), { wrapper });
    expect(m2.result.current.data).toBeUndefined();
    await waitFor(() => expect(m2.result.current.error?.message).toBe("backup still restoring"));
    expect(m2.result.current.data).toBeUndefined();

    // Retry succeeds: commits replacement page 0 only, then Load older loads fresh replacement rows.
    src.setFailAll(null);
    await act(() => m2.result.current.refetch());
    await waitFor(() => expect(m2.result.current.error).toBeNull());
    expect(idsOf(m2.result.current.data)).toEqual(["10", "9"]);
    expect(m2.result.current.hasNextPage).toBe(true);
    await act(() => m2.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m2.result.current.data)).toEqual(["10", "9", "2", "1"]));
    m2.unmount();
    qc.clear();
  });
});

describe("superseded ordinary resync auto-completion on non-polling lists", () => {
  it("automatically finishes pending resync once idle after colliding Load older commits, both completed and in-flight, without retrying genuine errors", async () => {
    const { qc, wrapper } = makeClient();
    const base = Array.from({ length: 10 }, (_, i) => [String(10 - i), 10 - i] as [string, number]);

    // 1. Load older commits while resync head is held -> releasing head auto-completes resync without poll/refetch.
    const s1 = createScoredSource(makeItems(...base), 2);
    const m1 = renderHook(() => usePagedList(s1.opts(["auto-resync-committed"])), { wrapper });
    await waitFor(() => expect(idsOf(m1.result.current.data)).toEqual(["10", "9"]));
    await act(() => m1.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m1.result.current.data)).toEqual(["10", "9", "8", "7"]));

    s1.setStore(makeItems(["11", 11], ...base.slice(0, 2), ["8.5", 8.5], ...base.slice(2)));
    const h1 = s1.hold("HEAD");
    act(() => resync(qc));
    await waitFor(() => expect(h1.signal).toBeDefined());
    await act(() => m1.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m1.result.current.data)).toContain("5"));
    await act(async () => h1.release());
    await waitFor(() => expect(idsOf(m1.result.current.data)).toContain("8.5"));
    expect(qc.getQueryCache().find({ queryKey: ["auto-resync-committed"] })?.isStale()).toBe(false);
    m1.unmount();

    // 2. Load older is STILL in flight when resync head settles -> resync waits until Load older commits, then auto-completes.
    const s2 = createScoredSource(makeItems(...base), 2);
    const m2 = renderHook(() => usePagedList(s2.opts(["auto-resync-inflight"])), { wrapper });
    await waitFor(() => expect(idsOf(m2.result.current.data)).toEqual(["10", "9"]));
    await act(() => m2.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m2.result.current.data)).toEqual(["10", "9", "8", "7"]));

    s2.setStore(makeItems(["11", 11], ...base.slice(0, 2), ["8.5", 8.5], ...base.slice(2)));
    const h2 = s2.hold("HEAD");
    const nextGate = s2.hold("7");
    act(() => resync(qc));
    await waitFor(() => expect(h2.signal).toBeDefined());
    act(() => {
      void m2.result.current.fetchNextPage();
    });
    await waitFor(() => expect(nextGate.signal).toBeDefined());
    await act(async () => h2.release());
    expect(idsOf(m2.result.current.data)).not.toContain("8.5");
    await act(async () => nextGate.release());
    await waitFor(() => expect(idsOf(m2.result.current.data)).toContain("8.5"));
    m2.unmount();

    // 3. Colliding Load older FAILS with a genuine error -> keeps error for user Retry, no auto-retry loop.
    const s3 = createScoredSource(makeItems(...base), 2);
    const m3 = renderHook(() => usePagedList(s3.opts(["auto-resync-error"])), { wrapper });
    await waitFor(() => expect(idsOf(m3.result.current.data)).toEqual(["10", "9"]));
    await act(() => m3.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m3.result.current.data)).toEqual(["10", "9", "8", "7"]));

    s3.setStore(makeItems(["11", 11], ...base.slice(0, 2), ["8.5", 8.5], ...base.slice(2)));
    const h3 = s3.hold("HEAD");
    s3.setFailCursor("7");
    act(() => resync(qc));
    await waitFor(() => expect(h3.signal).toBeDefined());
    await act(() => m3.result.current.fetchNextPage());
    await waitFor(() => expect(m3.result.current.isFetchNextPageError).toBe(true));
    const callsBeforeRelease = s3.cursors.length;
    await act(async () => h3.release());
    await new Promise((r) => setTimeout(r, 30));
    expect(s3.cursors.length).toBe(callsBeforeRelease);
    expect(m3.result.current.isFetchNextPageError).toBe(true);
    expect(m3.result.current.error?.message).toBe("cursor 7 failed");
    m3.unmount();
    qc.clear();
  });
});

describe("capped authoritative reconnect continuations without polling", () => {
  it("progresses across delayed multi-pass continuations without polling or prefix rewalks, distinguishes real gap vs completion, and recovers on Retry after failure", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    try {
      const { qc, wrapper } = makeClient();
      const key = ["capped-no-poll"];
      const base = Array.from({ length: 44 }, (_, i) => [String(60 - i), 60 - i] as [string, number]);
      const src = createScoredSource(makeItems(...base), 2);
      const m = renderHook(() => usePagedList(src.opts(key)), { wrapper });

      await act(async () => {
        await vi.advanceTimersByTimeAsync(10);
      });
      expect(m.result.current.data?.pages).toHaveLength(1);
      for (let i = 1; i < 20; i++) {
        await act(async () => {
          await m.result.current.fetchNextPage();
          await vi.advanceTimersByTimeAsync(10);
        });
      }
      expect(m.result.current.data?.pages).toHaveLength(20);
      expect(idsOf(m.result.current.data).at(-1)).toBe("21");

      // Inject 3 missed interior rows across 3 capped passes (pass 1, pass 2, pass 3).
      const withMissed = [...base];
      withMissed.splice(4, 0, ["56.5", 56.5]);
      withMissed.splice(22, 0, ["38.5", 38.5]);
      withMissed.splice(38, 0, ["23.5", 23.5]);
      src.setStore(makeItems(...withMissed));

      // Pass 1: capped at 1 head + 8 boundary calls (9 total), real gap stays visible and stale.
      const beforePass1 = src.cursors.length;
      await act(async () => {
        resync(qc);
        await vi.advanceTimersByTimeAsync(10);
      });
      const pass1Cursors = src.cursors.slice(beforePass1);
      expect(pass1Cursors).toHaveLength(9);
      const pass1InteriorCursors = pass1Cursors.slice(1, -1);
      const pass1ResumeCursor = pass1Cursors.at(-1)!;
      expect(idsOf(m.result.current.data)).toContain("56.5");
      expect(idsOf(m.result.current.data)).not.toContain("38.5");
      expect(idsOf(m.result.current.data)).not.toContain("23.5");
      expect(idsOf(m.result.current.data)).toContain("21");
      expect(m.result.current.isResyncing).toBe(true);
      expect(qc.getQueryCache().find({ queryKey: key })?.isStale()).toBe(true);

      // Delayed Pass 2 fires automatically after PAGED_EVENT_GAP_MS without polling; fail at the resume cursor!
      const resumeCursor = idsOf(m.result.current.data)[17] ?? ""; // last verified row of pass 1 (9 pages * 2 = 18 rows -> index 17)
      expect(resumeCursor).not.toBe("");
      src.setFailCursor(resumeCursor);
      const beforePass2Fail = src.cursors.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(PAGED_EVENT_GAP_MS + 10);
      });
      const pass2FailCursors = src.cursors.slice(beforePass2Fail);
      expect(pass2FailCursors).toEqual([undefined, resumeCursor]);
      expect(m.result.current.error?.message).toBe(`cursor ${resumeCursor} failed`);
      expect(m.result.current.isResyncing).toBe(true);

      // While in error state, delayed timers must NOT spin in a retry loop — waits for user Retry.
      const callsAfterFail = src.cursors.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(PAGED_EVENT_GAP_MS * 3);
      });
      expect(src.cursors.length).toBe(callsAfterFail);

      // User Retry resumes directly from resumeCursor (NO rewalk of Pass 1's verified prefix!), caps at <= 9 calls.
      src.setFailCursor(null);
      const beforeRetry = src.cursors.length;
      await act(async () => {
        await m.result.current.refetch();
        await vi.advanceTimersByTimeAsync(10);
      });
      const pass2Cursors = src.cursors.slice(beforeRetry);
      expect(pass2Cursors).toHaveLength(9);
      expect(pass2Cursors[0]).toBeUndefined();
      expect(pass2Cursors[1]).toBe(resumeCursor);
      for (const oldCursor of pass1InteriorCursors) {
        expect(pass2Cursors).not.toContain(oldCursor);
      }
      expect(pass2Cursors).not.toContain(pass1ResumeCursor);
      expect(m.result.current.error).toBeNull();
      expect(idsOf(m.result.current.data)).toContain("38.5");
      expect(idsOf(m.result.current.data)).not.toContain("23.5");
      expect(m.result.current.isResyncing).toBe(true);
      expect(qc.getQueryCache().find({ queryKey: key })?.isStale()).toBe(true);

      // Delayed Pass 3 fires automatically after PAGED_EVENT_GAP_MS without polling, completes reconciliation!
      const beforePass3 = src.cursors.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(PAGED_EVENT_GAP_MS + 10);
      });
      const pass3Cursors = src.cursors.slice(beforePass3);
      expect(pass3Cursors.length).toBeGreaterThan(1);
      expect(pass3Cursors.length).toBeLessThanOrEqual(9);
      for (const oldCursor of pass1InteriorCursors) {
        expect(pass3Cursors).not.toContain(oldCursor);
      }
      expect(idsOf(m.result.current.data)).toContain("23.5");
      expect(idsOf(m.result.current.data)).toContain("21");
      // Completed reconciliation clears both isResyncing and stale flag, and stops scheduling further passes.
      expect(m.result.current.isResyncing).toBe(false);
      expect(qc.getQueryCache().find({ queryKey: key })?.isStale()).toBe(false);

      const callsAfterDone = src.cursors.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(PAGED_EVENT_GAP_MS * 3);
      });
      expect(src.cursors.length).toBe(callsAfterDone);

      m.unmount();
      qc.clear();
    } finally {
      vi.useRealTimers();
    }
  });
});
