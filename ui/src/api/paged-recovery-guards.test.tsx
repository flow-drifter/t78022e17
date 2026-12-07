// Durable verification of duplicate row ID validation, immediate replacement-row discarding
// (Decision 0240), superseded ordinary resync auto-completion, and capped reconnect continuations.
import { describe, expect, it, vi } from "vitest";
import type * as React from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { PAGED_EVENT_GAP_MS, RESYNC_CONTINUE_GAP_MS, usePagedList } from "@/api/queries/paged";
import { getHeadMeta, spliceVerifiedTail } from "@/api/queries/paged-plan";
import { getQueryFailedHead } from "@/api/queries/paged-state";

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
  const holds = new Map<string, { promise: Promise<void>; release: () => void; signal?: AbortSignal; capture?: boolean }>();
  const cursors: (string | undefined)[] = [];

  const hold = (cursor: string, opts?: { capture?: boolean }) => {
    let release!: () => void;
    const promise = new Promise<void>((r) => {
      release = r;
    });
    const gate = { promise, release, signal: undefined as AbortSignal | undefined, capture: opts?.capture };
    holds.set(cursor, gate);
    return gate;
  };

  const buildPage = (cursor: string | undefined): Page => {
    const valid = store.filter((r) => r.score >= minScore);
    const start = cursor ? valid.findIndex((r) => r.id === cursor) + 1 : 0;
    const slice = valid.slice(start, start + pageSize);
    const hasMore = start + pageSize < valid.length;
    return { items: slice, next_cursor: hasMore ? slice.at(-1)!.id : null };
  };

  const fetchPage = async (cursor: string | undefined, signal: AbortSignal): Promise<Page> => {
    cursors.push(cursor);
    const gateKey = cursor ?? "HEAD";
    const gate = holds.get(gateKey);
    let captured: Page | undefined;
    if (gate) {
      holds.delete(gateKey);
      gate.signal = signal;
      if (gate.capture) captured = buildPage(cursor);
      await gate.promise;
    }
    if (captured) return captured;
    if (failAll) throw new Error(failAll);
    if (failCursor !== null && cursor === failCursor) throw new Error(`cursor ${cursor} failed`);
    return buildPage(cursor);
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

  it("does not restore old data or old errors via cancel rollback when replacement interrupts Load older or Retry", async () => {
    const { qc, wrapper } = makeClient();

    // 1. Replacement interrupting an in-flight Load older keeps raw cache & view empty across failure, unmount, and late resolution.
    const k1 = ["replace-interrupt-older"];
    const s1 = createScoredSource(makeItems(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6], ["5", 5]), 2);
    const m1 = renderHook(() => usePagedList(s1.opts(k1)), { wrapper });
    await waitFor(() => expect(idsOf(m1.result.current.data)).toEqual(["10", "9"]));
    await act(() => m1.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m1.result.current.data)).toEqual(["10", "9", "8", "7"]));

    const oldNext = s1.hold("7", { capture: true });
    act(() => {
      void m1.result.current.fetchNextPage();
    });
    await waitFor(() => expect(oldNext.signal).toBeDefined());

    s1.setStore(makeItems(["10", 10], ["9", 9], ["2", 2], ["1", 1]));
    const replHead = s1.hold("HEAD");
    s1.setFailAll("replacement unavailable");
    act(() => resync(qc, true));
    await waitFor(() => expect(replHead.signal).toBeDefined());
    expect(qc.getQueryData(k1)).toBeUndefined();
    expect(m1.result.current.data).toBeUndefined();
    expect(m1.result.current.isPending).toBe(true);
    expect(m1.result.current.error).toBeNull();

    // Late resolution of the cancelled old Load older must not re-populate old rows.
    await act(async () => oldNext.release());
    expect(qc.getQueryData(k1)).toBeUndefined();
    expect(m1.result.current.data).toBeUndefined();

    // Failing replacement read surfaces the new error with raw cache still empty across unmount/remount.
    await act(async () => replHead.release());
    await waitFor(() => expect(m1.result.current.error?.message).toBe("replacement unavailable"));
    expect(qc.getQueryData(k1)).toBeUndefined();
    expect(m1.result.current.data).toBeUndefined();
    m1.unmount();
    expect(qc.getQueryData(k1)).toBeUndefined();

    const m1b = renderHook(() => usePagedList(s1.opts(k1)), { wrapper });
    expect(m1b.result.current.data).toBeUndefined();
    await waitFor(() => expect(m1b.result.current.error?.message).toBe("replacement unavailable"));
    expect(m1b.result.current.data).toBeUndefined();
    expect(qc.getQueryData(k1)).toBeUndefined();
    s1.setFailAll(null);
    await act(() => m1b.result.current.refetch());
    await waitFor(() => expect(idsOf(m1b.result.current.data)).toEqual(["10", "9"]));
    m1b.unmount();

    // 2. Replacement interrupting Retry of a failed old-dataset Load older clears the old error while pending.
    const k2 = ["replace-interrupt-retry"];
    const s2 = createScoredSource(makeItems(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6]), 2);
    const m2 = renderHook(() => usePagedList(s2.opts(k2)), { wrapper });
    await waitFor(() => expect(idsOf(m2.result.current.data)).toEqual(["10", "9"]));
    await act(() => m2.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m2.result.current.data)).toEqual(["10", "9", "8", "7"]));

    s2.setFailCursor("7");
    await act(() => m2.result.current.fetchNextPage());
    await waitFor(() => expect(m2.result.current.isFetchNextPageError).toBe(true));
    expect(m2.result.current.error?.message).toBe("cursor 7 failed");

    const retryGate = s2.hold("7");
    act(() => {
      void m2.result.current.fetchNextPage();
    });
    await waitFor(() => expect(retryGate.signal).toBeDefined());

    s2.setFailCursor(null);
    s2.setStore(makeItems(["10", 10], ["9", 9], ["2", 2], ["1", 1]));
    const replHead2 = s2.hold("HEAD");
    act(() => resync(qc, true));
    await waitFor(() => expect(replHead2.signal).toBeDefined());
    expect(qc.getQueryData(k2)).toBeUndefined();
    expect(m2.result.current.data).toBeUndefined();
    expect(m2.result.current.isPending).toBe(true);
    expect(m2.result.current.isError).toBe(false);
    expect(m2.result.current.error).toBeNull();

    await act(async () => retryGate.release());
    expect(qc.getQueryData(k2)).toBeUndefined();
    expect(m2.result.current.isPending).toBe(true);
    expect(m2.result.current.error).toBeNull();

    await act(async () => replHead2.release());
    await waitFor(() => expect(idsOf(m2.result.current.data)).toEqual(["10", "9"]));
    expect(m2.result.current.error).toBeNull();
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
    vi.useFakeTimers();
    try {
      await act(async () => {
        h3.release();
        await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS * 2);
      });
      expect(s3.cursors).toHaveLength(callsBeforeRelease);
      expect(m3.result.current.isFetchNextPageError).toBe(true);
      expect(m3.result.current.error?.message).toBe("cursor 7 failed");
    } finally {
      vi.useRealTimers();
    }

    // Once the user retries Load older and it succeeds, the pending authoritative reconnect resumes
    // automatically once idle and closes the interior gap without any error loop.
    s3.setFailCursor(null);
    await act(() => m3.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m3.result.current.data)).toContain("8.5"));
    expect(idsOf(m3.result.current.data)).toEqual(["11", "10", "9", "8.5", "8", "7", "6", "5"]);
    expect(m3.result.current.error).toBeNull();
    expect(m3.result.current.isResyncing).toBe(false);
    expect(qc.getQueryCache().find({ queryKey: ["auto-resync-error"] })?.isStale()).toBe(false);
    const settledCalls = s3.cursors.length;
    vi.useFakeTimers();
    try {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS * 2);
      });
      expect(s3.cursors).toHaveLength(settledCalls);
    } finally {
      vi.useRealTimers();
    }
    m3.unmount();

    // 4. Same pagination failure + successful Retry finishing BEFORE the held resync head settles
    // must still resume the authoritative pass once idle and close the interior gap.
    const s4 = createScoredSource(makeItems(...base), 2);
    const m4 = renderHook(() => usePagedList(s4.opts(["auto-resync-retry-before-head"])), { wrapper });
    await waitFor(() => expect(idsOf(m4.result.current.data)).toEqual(["10", "9"]));
    await act(() => m4.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m4.result.current.data)).toEqual(["10", "9", "8", "7"]));

    s4.setStore(makeItems(["11", 11], ...base.slice(0, 2), ["8.5", 8.5], ...base.slice(2)));
    const h4 = s4.hold("HEAD");
    s4.setFailCursor("7");
    act(() => resync(qc));
    await waitFor(() => expect(h4.signal).toBeDefined());
    await act(() => m4.result.current.fetchNextPage());
    await waitFor(() => expect(m4.result.current.isFetchNextPageError).toBe(true));
    s4.setFailCursor(null);
    await act(() => m4.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m4.result.current.data)).toContain("5"));
    await act(async () => h4.release());
    await waitFor(() => expect(idsOf(m4.result.current.data)).toContain("8.5"));
    expect(idsOf(m4.result.current.data)).toEqual(["11", "10", "9", "8.5", "8", "7", "6", "5"]);
    expect(m4.result.current.error).toBeNull();
    m4.unmount();

    // 5. Paused/pinned list (keep: () => undefined): 4 consecutive successful Load older collisions
    // followed by 1 pagination failure and 1 successful manual Retry must NOT strand reconnect;
    // identical repeated manual superseding without user progress still stops at the retry cap.
    const longBase = Array.from({ length: 24 }, (_, i): [string, number] => [String(24 - i), 24 - i]);
    const s5 = createScoredSource(makeItems(...longBase), 2);
    const k5 = ["paused-4-collisions-fail-retry"];
    const m5 = renderHook(
      () =>
        usePagedList<Page>({
          queryKey: k5,
          fetchPage: s5.opts(k5).fetchPage,
          rowKey: (r) => r.id,
          keep: () => undefined,
        }),
      { wrapper },
    );
    await waitFor(() => expect(idsOf(m5.result.current.data)).toEqual(["24", "23"]));
    await act(() => m5.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m5.result.current.data)).toEqual(["24", "23", "22", "21"]));

    s5.setStore(makeItems(["25", 25], ...longBase.slice(0, 2), ["22.5", 22.5], ...longBase.slice(2)));
    let headGate = s5.hold("HEAD");
    act(() => resync(qc));
    for (let collision = 0; collision < 4; collision++) {
      await waitFor(() => expect(headGate.signal).toBeDefined());
      const prevGate = headGate;
      headGate = s5.hold("HEAD");
      await act(() => m5.result.current.fetchNextPage());
      await act(async () => prevGate.release());
    }
    // 5th collision: Load older fails at cursor "13" while the 5th resync head is in flight.
    await waitFor(() => expect(headGate.signal).toBeDefined());
    const failCursor = idsOf(m5.result.current.data).at(-1)!;
    s5.setFailCursor(failCursor);
    await act(() => m5.result.current.fetchNextPage());
    await waitFor(() => expect(m5.result.current.isFetchNextPageError).toBe(true));
    const callsBeforeFailedHead = s5.cursors.length;
    vi.useFakeTimers();
    try {
      await act(async () => {
        headGate.release();
        await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS * 2);
      });
      expect(s5.cursors).toHaveLength(callsBeforeFailedHead);
      expect(m5.result.current.isFetchNextPageError).toBe(true);
    } finally {
      vi.useRealTimers();
    }

    // Manual Retry succeeds -> authoritative reconnect resumes once idle and recovers "22.5".
    s5.setFailCursor(null);
    await act(() => m5.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m5.result.current.data)).toContain("22.5"));
    expect(idsOf(m5.result.current.data)).toContain("25");
    expect(m5.result.current.error).toBeNull();
    expect(m5.result.current.isResyncing).toBe(false);
    expect(qc.getQueryCache().find({ queryKey: k5 })?.isStale()).toBe(false);
    const settledAfterRetry = s5.cursors.length;
    vi.useFakeTimers();
    try {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS * 2);
      });
      expect(s5.cursors).toHaveLength(settledAfterRetry);
    } finally {
      vi.useRealTimers();
    }
    m5.unmount();

    // 6. Repeated manual cache mutations without user pagination progress still cap superseded retries.
    const s6 = createScoredSource(makeItems(...base), 2);
    const k6 = ["manual-supersede-cap"];
    const m6 = renderHook(() => usePagedList(s6.opts(k6)), { wrapper });
    await waitFor(() => expect(idsOf(m6.result.current.data)).toEqual(["10", "9"]));
    await act(() => m6.result.current.fetchNextPage());
    await waitFor(() => expect(idsOf(m6.result.current.data)).toEqual(["10", "9", "8", "7"]));
    let g6 = s6.hold("HEAD");
    act(() => resync(qc));
    for (let i = 0; i < 4; i++) {
      await waitFor(() => expect(g6.signal).toBeDefined());
      const cur = g6;
      g6 = s6.hold("HEAD");
      act(() => {
        const d = qc.getQueryData<InfiniteData<Page, string | undefined>>(k6);
        if (d) qc.setQueryData(k6, { pages: [...d.pages], pageParams: [...d.pageParams] });
      });
      await act(async () => cur.release());
    }
    await waitFor(() => expect(g6.signal).toBeDefined());
    act(() => {
      const d = qc.getQueryData<InfiniteData<Page, string | undefined>>(k6);
      if (d) qc.setQueryData(k6, { pages: [...d.pages], pageParams: [...d.pageParams] });
    });
    const beforeCap = s6.cursors.length;
    vi.useFakeTimers();
    try {
      await act(async () => {
        g6.release();
        await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS * 2);
      });
      expect(s6.cursors).toHaveLength(beforeCap);
    } finally {
      vi.useRealTimers();
    }
    m6.unmount();
    qc.clear();
  });
});

describe("capped authoritative reconnect continuations without polling", () => {
  it.each([1, 2, 7])("keeps the recovery boundary after %i full head pages arrive", async (newPages) => {
    vi.useFakeTimers();
    const { qc, wrapper } = makeClient();
    const base = Array.from({ length: 44 }, (_, i): [string, number] => [String(60 - i), 60 - i]);
    const src = createScoredSource(makeItems(...base), 2);
    const key = ["moving-reconnect-head", newPages];
    const m = renderHook(() => usePagedList(src.opts(key)), { wrapper });
    try {
      await act(async () => { await vi.advanceTimersByTimeAsync(10); });
      for (let page = 1; page < 18; page++) {
        await act(async () => { await m.result.current.fetchNextPage(); });
      }
      const withMissed = [...base];
      withMissed.splice(26, 0, ["34.5", 34.5]);
      src.setStore(makeItems(...withMissed));
      await act(async () => {
        resync(qc);
        await vi.advanceTimersByTimeAsync(10);
      });
      expect(m.result.current.isResyncing).toBe(true);
      expect(idsOf(m.result.current.data)).not.toContain("34.5");
      const newHead = Array.from({ length: 2 * newPages }, (_, i): [string, number] => {
        const score = 60 + 2 * newPages - i;
        return [String(score), score];
      });
      src.setStore(makeItems(...newHead, ...withMissed));
      for (let pass = 0; pass < 5 && m.result.current.isResyncing; pass++) {
        await act(async () => { await vi.advanceTimersByTimeAsync(PAGED_EVENT_GAP_MS + 10); });
      }
      expect(m.result.current.isResyncing).toBe(false);
      expect(idsOf(m.result.current.data)).toContain("34.5");
      expect(qc.getQueryCache().find({ queryKey: key })?.isStale()).toBe(false);
    } finally {
      m.unmount();
      qc.clear();
      vi.useRealTimers();
    }
  });

  it.each([1, 2, 7])("preserves recovery boundary and prunes expired tail when %i full head pages arrive alongside moving live retention", async (newPages) => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    const { qc, wrapper } = makeClient();
    const base = Array.from({ length: 44 }, (_, i): [string, number] => [String(60 - i), 60 - i]);
    const src = createScoredSource(makeItems(...base), 2);
    const key = ["moving-reconnect-live-retention", newPages];
    const m = renderHook(() => usePagedList(src.opts(key)), { wrapper });
    try {
      await act(async () => { await vi.advanceTimersByTimeAsync(10); });
      for (let page = 1; page < 18; page++) {
        await act(async () => { await m.result.current.fetchNextPage(); });
      }
      const withMissed = [...base];
      withMissed.splice(26, 0, ["34.5", 34.5]);
      src.setStore(makeItems(...withMissed));
      await act(async () => {
        resync(qc);
        await vi.advanceTimersByTimeAsync(10);
      });
      expect(m.result.current.isResyncing).toBe(true);
      expect(idsOf(m.result.current.data)).not.toContain("34.5");

      // Advance live retention window past the oldest loaded rows (25..29) while 1/2/7 full head pages arrive.
      src.setMinScore(30);
      const newHead = Array.from({ length: 2 * newPages }, (_, i): [string, number] => {
        const score = 60 + 2 * newPages - i;
        return [String(score), score];
      });
      src.setStore(makeItems(...newHead, ...withMissed));
      for (let pass = 0; pass < 8 && m.result.current.isResyncing; pass++) {
        const beforePass = src.cursors.length;
        await act(async () => { await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS); });
        // Enforce the 9-request budget per continuation pass even when bridging up to 7 head pages.
        expect(src.cursors.length - beforePass).toBeLessThanOrEqual(9);
      }
      expect(m.result.current.isResyncing).toBe(false);
      const finalIds = idsOf(m.result.current.data);
      expect(finalIds).toContain("34.5");
      expect(finalIds).toContain(String(60 + 2 * newPages));
      expect(finalIds).toContain("30");
      expect(finalIds).not.toContain("29");
      expect(finalIds).not.toContain("25");
      expect(qc.getQueryCache().find({ queryKey: key })?.isStale()).toBe(false);
    } finally {
      m.unmount();
      qc.clear();
      vi.useRealTimers();
    }
  });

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
      expect(src.cursors).toHaveLength(callsAfterFail);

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
      expect(src.cursors).toHaveLength(callsAfterDone);

      m.unmount();
      qc.clear();
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps continuation scanning linear across small (20-page) and large (512-page) capped reconnects", async () => {
    async function measureContinuation(totalPages: number, pageSize: number) {
      vi.useFakeTimers({ shouldAdvanceTime: false });
      try {
        const { qc, wrapper } = makeClient();
        const key = ["perf-continuation", totalPages, pageSize];
        const totalRows = totalPages * pageSize;
        const base: Item[] = Array.from({ length: totalRows }, (_, i) => ({
          id: `row-${totalRows - i}`,
          score: totalRows - i,
        }));
        const initialPages: Page[] = [];
        const initialParams: (string | undefined)[] = [];
        for (let p = 0; p < totalPages; p++) {
          const items = base.slice(p * pageSize, (p + 1) * pageSize);
          initialPages.push({ items, next_cursor: p + 1 < totalPages ? (items.at(-1)?.id ?? null) : null });
          initialParams.push(p === 0 ? undefined : base[p * pageSize - 1]?.id);
        }

        // Inject one mid-range and one deep final-page missed row so every pass has real work.
        const midIdx = Math.floor(totalRows / 2);
        const deepIdx = totalRows - Math.min(2, pageSize);
        const store = [...base];
        store.splice(deepIdx, 0, { id: "missed-deep", score: 0.5 });
        store.splice(midIdx, 0, { id: "missed-mid", score: totalRows / 2 + 0.5 });
        const indexById = new Map<string, number>();
        for (const [i, item] of store.entries()) indexById.set(item.id, i);

        let counting = false;
        let requests = 0;
        let passes = 0;
        let rowKeyCalls = 0;
        const fetchPage = async (cursor: string | undefined): Promise<Page> => {
          if (counting) {
            requests++;
            if (cursor === undefined) passes++;
          }
          const start = cursor === undefined ? 0 : (indexById.get(cursor) ?? -1) + 1;
          const items = store.slice(start, start + pageSize);
          const next = start + pageSize < store.length ? items.at(-1)!.id : null;
          return { items, next_cursor: next };
        };
        const rowKey = (r: Item) => {
          if (counting) rowKeyCalls++;
          return r.id;
        };

        const m = renderHook(() => usePagedList<Page>({ queryKey: key, fetchPage, rowKey, keep: () => undefined }), { wrapper });
        await act(async () => {
          await vi.advanceTimersByTimeAsync(10);
        });
        act(() => {
          qc.setQueryData<InfiniteData<Page, string | undefined>>(key, { pages: initialPages, pageParams: initialParams });
        });

        counting = true;
        await act(async () => {
          resync(qc);
          await vi.advanceTimersByTimeAsync(10);
        });
        while (m.result.current.isResyncing) {
          await act(async () => {
            await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS);
          });
        }
        const finalIds = new Set(idsOf(m.result.current.data));
        expect(finalIds.has("missed-mid")).toBe(true);
        expect(finalIds.has("missed-deep")).toBe(true);
        expect(finalIds.size).toBe(store.length);
        expect(m.result.current.isResyncing).toBe(false);
        expect(qc.getQueryCache().find({ queryKey: key })?.isStale()).toBe(false);
        m.unmount();
        qc.clear();
        return { requests, passes, rowKeyCalls, totalRows };
      } finally {
        vi.useRealTimers();
      }
    }

    const small = await measureContinuation(20, 100);
    const large = await measureContinuation(512, 100);

    // 512 pages at 8 boundary steps/pass completes in ~64 passes and ~575 requests without quadratic rescanning.
    expect(small.passes).toBe(3);
    expect(large.passes).toBeGreaterThanOrEqual(63);
    expect(large.passes).toBeLessThanOrEqual(65);
    expect(large.requests).toBeLessThanOrEqual(585);
    // Linear work: rowKey calls scale O(cached + fetched rows), not O(pages^2 * pageSize) (~19.6M).
    const smallPerRow = small.rowKeyCalls / (small.totalRows + small.requests * 100);
    const largePerRow = large.rowKeyCalls / (large.totalRows + large.requests * 100);
    expect(smallPerRow).toBeLessThan(2.5);
    expect(largePerRow).toBeLessThan(2.5);
    expect(large.rowKeyCalls).toBeLessThan(300_000);
  });

  it("revisits already-scanned prefix on observable head bursts to catch concurrent interior inserts alongside tail inserts, bursts across passes, errors, replacement, and quiet periods", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    try {
      // 1. Concurrent interior insert into an already-scanned page + 2 new full head pages between Pass 1 and Pass 2
      //    (plus an insert in the not-yet-processed tail): first reconnect finishes fresh with ALL rows (670/670, never 669/670).
      {
        const { qc, wrapper } = makeClient();
        const key = ["concurrent-interior-670"];
        const pageSize = 20;
        const initialCount = 628; // 32 pages (31x20 + 8 = 628); +40 new head rows + 1 interior + 1 tail = 670!
        const base: Item[] = Array.from({ length: initialCount }, (_, i) => ({
          id: `r-${initialCount - i}`,
          score: initialCount - i,
        }));
        const initialPages: Page[] = [];
        const initialParams: (string | undefined)[] = [];
        for (let offset = 0; offset < base.length; offset += pageSize) {
          const items = base.slice(offset, offset + pageSize);
          initialPages.push({ items, next_cursor: offset + pageSize < base.length ? (items.at(-1)?.id ?? null) : null });
          initialParams.push(offset === 0 ? undefined : base[offset - 1]?.id);
        }
        const src = createScoredSource(base, pageSize);
        const m = renderHook(() => usePagedList(src.opts(key)), { wrapper });
        await act(async () => { await vi.advanceTimersByTimeAsync(10); });
        act(() => {
          qc.setQueryData<InfiniteData<Page, string | undefined>>(key, { pages: initialPages, pageParams: initialParams });
        });

        // Pass 1 scans pages 0..8 (180 rows, 9 reads).
        const beforePass1 = src.cursors.length;
        await act(async () => {
          resync(qc);
          await vi.advanceTimersByTimeAsync(10);
        });
        expect(src.cursors.length - beforePass1).toBe(9);
        expect(m.result.current.isResyncing).toBe(true);

        // Between Pass 1 and Pass 2:
        // - 2 brand-new full head pages (40 rows: h-40..h-1)
        // - 1 concurrent interior insert into ALREADY-SCANNED page 3 (between r-568 and r-567)
        // - 1 concurrent insert into NOT-YET-PROCESSED tail page 20 (between r-228 and r-227)
        const mutated = [...base];
        mutated.splice(60, 0, { id: "interior-already-scanned", score: initialCount - 60 + 0.5 });
        mutated.splice(401, 0, { id: "interior-unprocessed-tail", score: initialCount - 400 + 0.5 });
        const twoHeadPages: Item[] = Array.from({ length: pageSize * 2 }, (_, i) => ({
          id: `head-${pageSize * 2 - i}`,
          score: initialCount + pageSize * 2 - i,
        }));
        const expectedTotal = twoHeadPages.length + mutated.length;
        expect(expectedTotal).toBe(670);
        src.setStore([...twoHeadPages, ...mutated]);

        for (let pass = 0; pass < 12 && m.result.current.isResyncing; pass++) {
          const before = src.cursors.length;
          await act(async () => { await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS); });
          expect(src.cursors.length - before).toBeLessThanOrEqual(9);
        }
        expect(m.result.current.isResyncing).toBe(false);
        expect(qc.getQueryCache().find({ queryKey: key })?.isStale()).toBe(false);
        const finalIds = new Set(idsOf(m.result.current.data));
        expect(finalIds.has("interior-already-scanned")).toBe(true);
        expect(finalIds.has("interior-unprocessed-tail")).toBe(true);
        expect(finalIds.has("head-40")).toBe(true);
        expect(finalIds.size).toBe(670);

        // Quiet period after completion sends ZERO extra requests.
        const callsAfterFresh = src.cursors.length;
        await act(async () => { await vi.advanceTimersByTimeAsync(PAGED_EVENT_GAP_MS * 5); });
        expect(src.cursors).toHaveLength(callsAfterFresh);

        m.unmount();
        qc.clear();
      }

      // 2. Multi-pass bursts (burst on Pass 2 + burst on Pass 3 + burst during Revisit Round 1) + error/Retry during revisit.
      {
        const { qc, wrapper } = makeClient();
        const key = ["multi-pass-bursts-and-revisit-error"];
        const base: Item[] = Array.from({ length: 48 }, (_, i) => ({ id: `b-${48 - i}`, score: 48 - i }));
        const src = createScoredSource(base, 2);
        const m = renderHook(() => usePagedList(src.opts(key)), { wrapper });
        await act(async () => { await vi.advanceTimersByTimeAsync(10); });
        for (let p = 1; p < 24; p++) {
          await act(async () => {
            await m.result.current.fetchNextPage();
            await vi.advanceTimersByTimeAsync(10);
          });
        }

        // Pass 1 scans pages 0..8 (b-48..b-31).
        await act(async () => {
          resync(qc);
          await vi.advanceTimersByTimeAsync(10);
        });
        expect(m.result.current.isResyncing).toBe(true);

        // Burst 1 before Pass 2: 2 new head pages + interior insert #1 in already-scanned page 2.
        const s1 = [
          { id: "burst1-4", score: 54 }, { id: "burst1-3", score: 53 },
          { id: "burst1-2", score: 52 }, { id: "burst1-1", score: 51 },
          ...base.slice(0, 4),
          { id: "miss-burst-1", score: 44.5 },
          ...base.slice(4),
        ];
        src.setStore(s1);
        const beforePass2 = src.cursors.length;
        await act(async () => { await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS); });
        expect(src.cursors.length - beforePass2).toBeLessThanOrEqual(9);
        expect(m.result.current.isResyncing).toBe(true);

        // Burst 2 before Pass 3: 1 new head page + interior insert #2 into page scanned during Pass 2.
        const s2 = [
          { id: "burst2-2", score: 56 }, { id: "burst2-1", score: 55 },
          ...s1.slice(0, 22),
          { id: "miss-burst-2", score: 30.5 },
          ...s1.slice(22),
        ];
        src.setStore(s2);
        const beforePass3 = src.cursors.length;
        await act(async () => { await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS); });
        expect(src.cursors.length - beforePass3).toBeLessThanOrEqual(9);
        expect(m.result.current.isResyncing).toBe(true);

        // Finish forward sweep, then fail a cursor right as Revisit Round 1 starts -> zero error loop, Retry recovers!
        let failedOnce = false;
        for (let pass = 0; pass < 12 && m.result.current.isResyncing; pass++) {
          if (!failedOnce && getHeadMeta(m.result.current.data?.pages[0])?.pending?.restartRevisit === true) {
            failedOnce = true;
            src.setFailCursor("burst2-1");
            await act(async () => { await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS); });
            expect(m.result.current.error?.message).toBe("cursor burst2-1 failed");
            // Zero timer spin while in error state.
            const callsOnErr = src.cursors.length;
            await act(async () => { await vi.advanceTimersByTimeAsync(PAGED_EVENT_GAP_MS * 3); });
            expect(src.cursors).toHaveLength(callsOnErr);
            // Manual Retry clears error and finishes revisit!
            src.setFailCursor(null);
            await act(async () => {
              await m.result.current.refetch();
              await vi.advanceTimersByTimeAsync(10);
            });
            continue;
          }
          const before = src.cursors.length;
          await act(async () => { await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS); });
          expect(src.cursors.length - before).toBeLessThanOrEqual(9);
        }

        expect(failedOnce).toBe(true);
        expect(m.result.current.error).toBeNull();
        expect(m.result.current.isResyncing).toBe(false);
        expect(qc.getQueryCache().find({ queryKey: key })?.isStale()).toBe(false);
        const finalIds = new Set(idsOf(m.result.current.data));
        expect(finalIds.has("miss-burst-1")).toBe(true);
        expect(finalIds.has("miss-burst-2")).toBe(true);
        expect(finalIds.has("burst2-2")).toBe(true);
        expect(finalIds.size).toBe(s2.length);

        const quietCalls = src.cursors.length;
        await act(async () => { await vi.advanceTimersByTimeAsync(PAGED_EVENT_GAP_MS * 4); });
        expect(src.cursors).toHaveLength(quietCalls);

        // 3. Replacement fence mid-revisit discards old data cleanly without splicing old rows.
        const repStore = Array.from({ length: 40 }, (_, i) => ({ id: `old-${40 - i}`, score: 40 - i }));
        const repSrc = createScoredSource(repStore, 2);
        const repKey = ["revisit-replacement-fence"];
        const r = renderHook(() => usePagedList(repSrc.opts(repKey)), { wrapper });
        await act(async () => { await vi.advanceTimersByTimeAsync(10); });
        for (let p = 1; p < 16; p++) {
          await act(async () => {
            await r.result.current.fetchNextPage();
            await vi.advanceTimersByTimeAsync(10);
          });
        }
        await act(async () => {
          resync(qc);
          await vi.advanceTimersByTimeAsync(10);
        });
        repSrc.setStore([{ id: "old-42", score: 42 }, { id: "old-41", score: 41 }, ...repStore]);
        await act(async () => { await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS); });
        expect(r.result.current.isResyncing).toBe(true);
        // Core replacement arrives during revisit: must discard all old rows immediately and never splice old rows.
        repSrc.setStore([{ id: "new-2", score: 2 }, { id: "new-1", score: 1 }]);
        await act(async () => {
          resync(qc, true);
          await vi.advanceTimersByTimeAsync(10);
        });
        expect(r.result.current.isResyncing).toBe(false);
        expect(idsOf(r.result.current.data)).toEqual(["new-2", "new-1"]);

        r.unmount();
        m.unmount();
        qc.clear();
      }
    } finally {
      vi.useRealTimers();
    }
  });

  it("revalidates pruned pages from the retained prefix cursor, clears cursor on wholly expired pages, and rejects rewritten duplicate params", async () => {
    const { qc, wrapper } = makeClient();

    // 1. Pruned row on page 1 after head advances past page 0: walk starts from head.next_cursor ("c4"),
    //    never re-reading page 1's stale saved param ("c5") which would repeat row "4" and fail duplicate checks.
    {
      let minScore = 1;
      let phase: "init" | "refresh" = "init";
      const sentCursors: (string | undefined)[] = [];
      const key = ["boundary-prefix-cursor-advance"];
      const m = renderHook(
        () =>
          usePagedList<Page, number>({
            queryKey: key,
            rowKey: (r) => r.id,
            snapshot: () => minScore,
            keep: (min) => (r) => r.score >= min,
            fetchPage: async (cursor): Promise<Page> => {
              sentCursors.push(cursor);
              if (phase === "init") {
                if (cursor === undefined) return { items: makeItems(["7", 7], ["6", 6], ["5", 5]), next_cursor: "c5" };
                return { items: makeItems(["3", 3], ["2", 2], ["1", 1]), next_cursor: "c1" };
              }
              if (cursor === undefined) return { items: makeItems(["6", 6], ["5", 5], ["4", 4]), next_cursor: "c4" };
              if (cursor === "c5") return { items: makeItems(["4", 4], ["3", 3], ["2", 2]), next_cursor: null };
              if (cursor === "c4") return { items: makeItems(["3", 3], ["2", 2]), next_cursor: null };
              return { items: [], next_cursor: null };
            },
          }),
        { wrapper },
      );
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["7", "6", "5"]));
      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["7", "6", "5", "3", "2", "1"]));

      phase = "refresh";
      minScore = 2;
      sentCursors.length = 0;
      await act(() => m.result.current.refetch());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["6", "5", "4", "3", "2"]));
      expect(m.result.current.error).toBeNull();
      expect(sentCursors).toEqual([undefined, "c4"]);
      m.unmount();
    }

    // 2. When retention drops every row of a fetched page (boundary revalidation AND head bridge),
    //    clear next_cursor so Load older closes AND keep revisit cursor to recover late in-window rows.
    {
      let minScore = 1;
      let phase: "init" | "all-expired-boundary" | "late-arrival" | "all-expired-bridge" = "init";
      const key = ["wholly-expired-clears-cursor"];
      const m = renderHook(
        () =>
          usePagedList<Page, number>({
            queryKey: key,
            rowKey: (r) => r.id,
            snapshot: () => minScore,
            keep: (min) => (r) => r.score >= min,
            fetchPage: async (cursor): Promise<Page> => {
              if (phase === "init") {
                if (cursor === undefined) return { items: makeItems(["10", 10], ["9", 9]), next_cursor: "c9" };
                return { items: makeItems(["4", 4], ["3", 3]), next_cursor: "c3" };
              }
              if (phase === "all-expired-boundary") {
                if (cursor === undefined) return { items: makeItems(["10", 10], ["9", 9]), next_cursor: "c9" };
                if (cursor === "c9") return { items: makeItems(["4", 4], ["3", 3]), next_cursor: "c-older-expired" };
                return { items: [], next_cursor: null };
              }
              if (phase === "late-arrival") {
                if (cursor === undefined) return { items: makeItems(["10", 10], ["9", 9]), next_cursor: "c9" };
                if (cursor === "c9") return { items: makeItems(["8", 8]), next_cursor: null };
                return { items: [], next_cursor: null };
              }
              // Disjoint head bridge where the bridge step returns only expired rows with a non-null cursor.
              if (cursor === undefined) return { items: makeItems(["20", 20], ["19", 19]), next_cursor: "c19" };
              if (cursor === "c19") return { items: makeItems(["2", 2], ["1", 1]), next_cursor: "c-bridge-expired" };
              return { items: [], next_cursor: null };
            },
          }),
        { wrapper },
      );
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9"]));
      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "4", "3"]));

      phase = "all-expired-boundary";
      minScore = 5;
      await act(() => m.result.current.refetch());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9"]));
      expect(m.result.current.hasNextPage).toBe(false);
      expect(m.result.current.data?.pages.at(-1)?.next_cursor).toBeNull();
      expect(getHeadMeta(m.result.current.data?.pages[0])?.revisit).toEqual({ cursor: "c9", afterKey: "9" });

      // Preserved revisit cursor recovers a late in-window record arriving after "9".
      phase = "late-arrival";
      await act(() => m.result.current.refetch());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8"]));

      // Same invariant on disjoint head bridge: wholly expired bridge page clears next_cursor and keeps revisit.
      phase = "all-expired-bridge";
      await act(() => m.result.current.refetch());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["20", "19"]));
      expect(m.result.current.hasNextPage).toBe(false);
      expect(m.result.current.data?.pages.at(-1)?.next_cursor).toBeNull();
      expect(getHeadMeta(m.result.current.data?.pages[0])?.revisit).toEqual({ cursor: "c19", afterKey: "19" });
      m.unmount();
    }

    // 3. Parameter-only manual setQueryData write invalidates seenIndex (after c1 is indexed) so a repeated rewritten cursor still fails.
    {
      const key = ["param-only-seen-cursor-guard"];
      const m = renderHook(
        () =>
          usePagedList<Page>({
            queryKey: key,
            rowKey: (r) => r.id,
            fetchPage: async (cursor): Promise<Page> => {
              if (cursor === undefined) return makePage(["10", "9"], "c1");
              if (cursor === "c1") return makePage(["8", "7"], "c2");
              if (cursor === "c2") return makePage(["6", "5"], "c3");
              if (cursor === "c3") return makePage(["4", "3"], "rewritten-c1");
              return makePage([], null);
            },
          }),
        { wrapper },
      );
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9"]));
      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7"]));
      // Load one more page so seenIndex explicitly indexes page 1 (cursor "c1") before rewriting it.
      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7", "6", "5"]));

      // Rewrite pageParams[1] while preserving exact page object references.
      act(() => {
        qc.setQueryData<InfiniteData<Page, string | undefined>>(key, (prev) =>
          prev ? { pages: prev.pages, pageParams: [undefined, "rewritten-c1", "c2"] } : prev,
        );
      });

      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(m.result.current.isFetchNextPageError).toBe(true));
      expect(m.result.current.error?.message).toMatch(/repeated a pagination cursor/i);
      expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7", "6", "5"]);
      m.unmount();
    }

    // 4. Terminal disjoint bridge sets tailTracked so later unchanged-head refreshes reread the terminal tail,
    //    both on ordinary head refreshes and resync continuations; bounded refetch returns the current query result.
    {
      let phase: "init" | "terminal-bridge" | "late-tail" | "fail-head" = "init";
      let fetchCount = 0;
      const key = ["terminal-bridge-tail-track-and-refetch-result"];
      const m = renderHook(
        () =>
          usePagedList<Page, number>({
            queryKey: key,
            rowKey: (r) => r.id,
            snapshot: () => 1,
            keep: () => (r) => r.score >= 1,
            fetchPage: async (cursor): Promise<Page> => {
              fetchCount++;
              if (phase === "fail-head") throw new Error("head read failed");
              if (phase === "init") {
                if (cursor === undefined) return { items: makeItems(["10", 10], ["9", 9]), next_cursor: "c9" };
                return { items: makeItems(["8", 8], ["7", 7]), next_cursor: "c7" };
              }
              if (phase === "terminal-bridge") {
                if (cursor === undefined) return { items: makeItems(["20", 20], ["19", 19]), next_cursor: "c19" };
                if (cursor === "c19") return { items: makeItems(["18", 18], ["17", 17]), next_cursor: null };
                return { items: [], next_cursor: null };
              }
              if (cursor === undefined) return { items: makeItems(["20", 20], ["19", 19]), next_cursor: "c19" };
              if (cursor === "c19") return { items: makeItems(["18", 18], ["17", 17], ["16", 16]), next_cursor: null };
              return { items: [], next_cursor: null };
            },
          }),
        { wrapper },
      );
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9"]));
      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["10", "9", "8", "7"]));

      // Disjoint bridge ends terminally at [18, 17] (tailTracked was false beforehand).
      phase = "terminal-bridge";
      const beforeBridgeRefetch = fetchCount;
      let bridgeRes: Awaited<ReturnType<typeof m.result.current.refetch>> | undefined;
      await act(async () => {
        bridgeRes = await m.result.current.refetch();
      });
      expect(bridgeRes).toBeDefined();
      expect(bridgeRes?.isSuccess).toBe(true);
      expect(bridgeRes?.isRefetchError).toBe(false);
      expect(bridgeRes?.error).toBeNull();
      expect(idsOf(bridgeRes?.data)).toEqual(["20", "19", "18", "17"]);
      expect(fetchCount - beforeBridgeRefetch).toBe(2);

      // Unchanged head [20, 19] on next refresh rereads c19 because terminal bridge enabled tail tracking.
      phase = "late-tail";
      let lateRes: Awaited<ReturnType<typeof m.result.current.refetch>> | undefined;
      await act(async () => {
        lateRes = await m.result.current.refetch();
      });
      expect(lateRes?.isRefetchError).toBe(false);
      expect(idsOf(lateRes?.data)).toEqual(["20", "19", "18", "17", "16"]);
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["20", "19", "18", "17", "16"]));

      // Failed bounded refetch with cached data reports isRefetchError: true without issuing a second refetch.
      phase = "fail-head";
      const beforeFail = fetchCount;
      let errRes: Awaited<ReturnType<typeof m.result.current.refetch>> | undefined;
      await act(async () => {
        errRes = await m.result.current.refetch();
      });
      expect(errRes?.isError).toBe(true);
      expect(errRes?.isRefetchError).toBe(true);
      expect(errRes?.error?.message).toBe("head read failed");
      expect(idsOf(errRes?.data)).toEqual(["20", "19", "18", "17", "16"]);
      expect(fetchCount - beforeFail).toBe(1);
      m.unmount();
    }

    // 5. spliceVerifiedTail declines a clipped splice when a non-monotonic retain still accepts later rows.
    {
      const matched: Page = { items: makeItems(["10", 10], ["9", 9], ["8", 8]), next_cursor: "c8" };
      const later: Page = { items: makeItems(["7", 7], ["6", 6]), next_cursor: null };
      const boundary: Page = { items: makeItems(["10", 10], ["9", 9]), next_cursor: "c9" };
      const res = spliceVerifiedTail({
        boundary,
        built: { pages: [boundary], pageParams: [undefined] },
        tailSource: [matched, later],
        tailParamSource: [undefined, "c8"],
        tailStart: 0,
        tailEnd: 2,
        overlap: { pageIndex: 0, rowIndex: 1 },
        hasSeenKey: (k) => k === "10" || k === "9",
        tailMayPrune: true,
        retain: (r) => r.id !== "8",
        rowKey: (r) => r.id,
      });
      expect(res).toBeNull();
    }

    // 6. A refetch result remains bound to key A even if the observer switches to key B before refetch settles.
    {
      const srcA = createScoredSource(makeItems(["a6", 6], ["a5", 5], ["a4", 4], ["a3", 3], ["a2", 2], ["a1", 1]), 2);
      const srcB = createScoredSource(makeItems(["b6", 6], ["b5", 5], ["b4", 4], ["b3", 3]), 2);
      const keyA = ["bound-refetch-key", "A"];
      const keyB = ["bound-refetch-key", "B"];
      const m = renderHook(
        ({ active }: { active: "A" | "B" }) => usePagedList(active === "A" ? srcA.opts(keyA) : srcB.opts(keyB)),
        { initialProps: { active: "A" as "A" | "B" }, wrapper },
      );
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["a6", "a5"]));
      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["a6", "a5", "a4", "a3"]));

      srcA.setStore(makeItems(["a7", 7], ["a6", 6], ["a5", 5], ["a4", 4], ["a3", 3], ["a2", 2], ["a1", 1]));
      const heldHeadA = srcA.hold("HEAD");
      const refetchA = m.result.current.refetch;
      let pendingA!: ReturnType<typeof refetchA>;
      act(() => {
        pendingA = refetchA();
      });
      await waitFor(() => expect(heldHeadA.signal).toBeDefined());

      // Switch observer to key B while key A's refetch is still in flight.
      m.rerender({ active: "B" });
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["b6", "b5"]));
      const bCallsBefore = srcB.cursors.length;

      let resA: Awaited<ReturnType<typeof refetchA>> | undefined;
      await act(async () => {
        heldHeadA.release();
        resA = await pendingA;
      });
      const infA = resA as unknown as typeof m.result.current;
      expect(infA.hasNextPage).toBe(true);
      expect(idsOf(infA.data)).toEqual(["a6", "a5", "a4", "a3"]);

      // Calling fetchNextPage on key A's refetch result loads key A's next page and never touches key B.
      let nextResA: Awaited<ReturnType<typeof m.result.current.fetchNextPage>> | undefined;
      await act(async () => {
        nextResA = await infA.fetchNextPage();
      });
      expect(idsOf(nextResA?.data)).toContain("a2");
      expect(idsOf(qc.getQueryData<InfiniteData<Page>>(keyA))).toContain("a2");
      expect(srcB.cursors).toHaveLength(bCallsBefore);
      expect(idsOf(m.result.current.data)).toEqual(["b6", "b5"]);
      m.unmount();
    }

    // 7. When observer 1 starts a held refetch on A and switches to B while observer 2's pagination on A
    // fails, the settled refetch result reads A's live pagination-error flags rather than stale ctx.target.
    {
      const srcA = createScoredSource(makeItems(["p6", 6], ["p5", 5], ["p4", 4], ["p3", 3], ["p2", 2], ["p1", 1]), 2);
      const srcB = createScoredSource(makeItems(["q4", 4], ["q3", 3]), 2);
      const keyA = ["live-pagination-flags", "A"];
      const keyB = ["live-pagination-flags", "B"];
      const obs1 = renderHook(
        ({ active }: { active: "A" | "B" }) => usePagedList(active === "A" ? srcA.opts(keyA) : srcB.opts(keyB)),
        { initialProps: { active: "A" as "A" | "B" }, wrapper },
      );
      const obs2 = renderHook(() => usePagedList(srcA.opts(keyA)), { wrapper });
      await waitFor(() => expect(idsOf(obs1.result.current.data)).toEqual(["p6", "p5"]));
      await act(() => obs1.result.current.fetchNextPage());
      await waitFor(() => expect(idsOf(obs1.result.current.data)).toEqual(["p6", "p5", "p4", "p3"]));

      const heldHeadA = srcA.hold("HEAD");
      const refetchA = obs1.result.current.refetch;
      let pendingA!: ReturnType<typeof refetchA>;
      act(() => {
        pendingA = refetchA();
      });
      await waitFor(() => expect(heldHeadA.signal).toBeDefined());

      // Observer 1 switches to B while A's held refetch is still pending; observer 2 fails pagination on A.
      obs1.rerender({ active: "B" });
      await waitFor(() => expect(idsOf(obs1.result.current.data)).toEqual(["q4", "q3"]));
      srcA.setFailCursor("p3");
      await act(() => obs2.result.current.fetchNextPage());
      await waitFor(() => expect(obs2.result.current.isFetchNextPageError).toBe(true));

      let settledA: Awaited<ReturnType<typeof refetchA>> | undefined;
      await act(async () => {
        heldHeadA.release();
        settledA = await pendingA;
      });
      const infA = settledA as unknown as typeof obs2.result.current;
      expect(infA.isError).toBe(true);
      expect(infA.isFetchNextPageError).toBe(true);
      expect(infA.isFetchPreviousPageError).toBe(false);
      expect(infA.isRefetchError).toBe(false);
      expect(infA.error?.message).toBe("cursor p3 failed");
      obs1.unmount();
      obs2.unmount();
    }

    // 8. Failed custom head reads live in weak per-query state and are released when an inactive key is evicted.
    {
      const srcA = createScoredSource(makeItems(["e6", 6], ["e5", 5], ["e4", 4], ["e3", 3]), 2);
      const srcB = createScoredSource(makeItems(["f4", 4], ["f3", 3]), 2);
      const keyA = ["evict-failed-head", "A"];
      const keyB = ["evict-failed-head", "B"];
      const m = renderHook(
        ({ active }: { active: "A" | "B" }) => usePagedList(active === "A" ? srcA.opts(keyA) : srcB.opts(keyB)),
        { initialProps: { active: "A" as "A" | "B" }, wrapper },
      );
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["e6", "e5"]));
      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["e6", "e5", "e4", "e3"]));

      srcA.setFailAll("head-boom");
      let errResA: Awaited<ReturnType<typeof m.result.current.refetch>> | undefined;
      await act(async () => {
        errResA = await m.result.current.refetch();
      });
      expect(errResA?.isError).toBe(true);
      expect(errResA?.isRefetchError).toBe(true);
      expect(errResA?.error?.message).toBe("head-boom");
      const queryA = qc.getQueryCache().find({ queryKey: keyA });
      expect(queryA).toBeDefined();
      expect(getQueryFailedHead(queryA)?.error.message).toBe("head-boom");

      // Switch to key B: error lookup stays intact while queryA remains cached, then releases on cache eviction.
      m.rerender({ active: "B" });
      await waitFor(() => expect(idsOf(m.result.current.data)).toEqual(["f4", "f3"]));
      expect(getQueryFailedHead(queryA)?.error.message).toBe("head-boom");

      act(() => {
        qc.removeQueries({ queryKey: keyA, exact: true });
      });
      expect(qc.getQueryCache().find({ queryKey: keyA })).toBeUndefined();
      expect(getQueryFailedHead(queryA)).toBeUndefined();
      m.unmount();
    }

    qc.clear();
  });
});
