// Durable verification of bounded index ownership/lifetime across pruning, generation restarts,
// cache removal, and inactive observers, plus 512-page live scalability and allocation controls.
import { describe, expect, it, vi } from "vitest";
import type * as React from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { RESYNC_CONTINUE_GAP_MS, retainFromCutoff, usePagedList } from "@/api/queries/paged";
import { getHeadMeta } from "@/api/queries/paged-plan";
import { queryStates } from "@/api/queries/paged-state";

type Item = { id: string; score: number };
type Page = { items: Item[]; next_cursor: string | null };

function makeClient() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  );
  return { qc, wrapper };
}

describe("bounded index ownership and lifetime", () => {
  it("releases pruned pages and expired rows from pagination and continuation indices after pruning, unmount, and cache removal", async () => {
    const { qc, wrapper } = makeClient();
    const key = ["bounded-index-prune-650-to-32"];
    const totalRows = 650;
    const pageSize = 50;
    let minScore = 1;
    const store: Item[] = Array.from({ length: totalRows }, (_, i) => ({
      id: `row-${totalRows - i}`,
      score: totalRows - i,
    }));
    const indexById = new Map(store.map((r, i) => [r.id, i]));
    const fetchPage = async (cursor: string | undefined): Promise<Page> => {
      const valid = store.filter((r) => r.score >= minScore);
      const start = cursor === undefined ? 0 : valid.findIndex((r) => r.id === cursor) + 1;
      const items = valid.slice(start, start + pageSize);
      return { items, next_cursor: start + pageSize < valid.length ? (items.at(-1)?.id ?? null) : null };
    };

    const m = renderHook(
      () =>
        usePagedList<Page, number>({
          queryKey: key,
          fetchPage,
          rowKey: (r) => r.id,
          snapshot: () => minScore,
          keep: (min) => (r) => r.score >= min,
        }),
      { wrapper },
    );
    await waitFor(() => expect(m.result.current.data?.pages).toHaveLength(1));
    // Load all 13 pages (650 rows) via Load older so seenIndex actively indexes 12 prior pages.
    for (let p = 1; p < 13; p++) {
      await act(() => m.result.current.fetchNextPage());
    }
    await waitFor(() => expect(m.result.current.data?.pages).toHaveLength(13));
    const query = qc.getQueryCache().find({ queryKey: key })!;
    expect(queryStates.get(query)?.seenIndex).toBeDefined();
    expect(indexById.size).toBe(650);

    // Advance live window so only the newest 32 rows remain (dropping 12 pages / 618 rows).
    minScore = totalRows - 31;
    await act(() => m.result.current.refetch());
    await waitFor(() => expect(m.result.current.data?.pages).toHaveLength(1));
    const keptRows = m.result.current.data!.pages.flatMap((p) => p.items);
    expect(keptRows).toHaveLength(32);

    // Neither seenIndex nor HeadMeta may retain any of the 12 pruned pages or expired rows.
    expect(queryStates.get(query)?.seenIndex).toBeUndefined();
    const metaAfterPrune = getHeadMeta(m.result.current.data!.pages[0]);
    expect(metaAfterPrune?.keyIndex).toBeUndefined();
    expect(metaAfterPrune?.verifiedKeys).toBeUndefined();
    expect(metaAfterPrune?.retainCache).toBeUndefined();

    // Unmounting mid-continuation strips ephemeral continuation caches while keeping compact pending state.
    minScore = 1;
    const fullPages: Page[] = [];
    const fullParams: (string | undefined)[] = [];
    for (let p = 0; p < 13; p++) {
      const items = store.slice(p * pageSize, (p + 1) * pageSize);
      fullPages.push({ items, next_cursor: p + 1 < 13 ? (items.at(-1)?.id ?? null) : null });
      fullParams.push(p === 0 ? undefined : store[p * pageSize - 1]?.id);
    }
    act(() => {
      qc.setQueryData<InfiniteData<Page, string | undefined>>(key, { pages: fullPages, pageParams: fullParams });
    });
    vi.useFakeTimers({ shouldAdvanceTime: false });
    try {
      await act(async () => {
        resync(qc);
        await vi.advanceTimersByTimeAsync(10);
      });
      expect(m.result.current.isResyncing).toBe(true);
      const firstMid = qc.getQueryData<InfiniteData<Page>>(key)?.pages[0];
      expect(getHeadMeta(firstMid)?.keyIndex?.pageKeys.size).toBe(13);

      // Unmount last observer -> ephemeral index caches dropped immediately while pending marker remains.
      m.unmount();
      expect(queryStates.get(query)?.seenIndex).toBeUndefined();
      const metaInactive = getHeadMeta(firstMid);
      expect(metaInactive?.pending).toBeDefined();
      expect(metaInactive?.keyIndex).toBeUndefined();
      expect(metaInactive?.verifiedKeys).toBeUndefined();
      expect(metaInactive?.retainCache).toBeUndefined();

      // Cache removal forgets HeadMeta and clears per-query refs completely.
      qc.removeQueries({ queryKey: key, exact: true });
      expect(getHeadMeta(firstMid)).toBeUndefined();
      expect(queryStates.get(query)?.seenIndex).toBeUndefined();
    } finally {
      vi.useRealTimers();
      qc.clear();
    }
  });

  it("keeps live predicate calls, moving-head verified-key updates, pacing, and generation-restart index size linear at 512x100", async () => {
    async function runProbe(opts: { totalPages: number; pageSize: number; movingHeadPerPass: number; restartAtPass: number }) {
      const { totalPages, pageSize, movingHeadPerPass, restartAtPass } = opts;
      vi.useFakeTimers({ shouldAdvanceTime: false });
      const origSet = globalThis.Set;
      let setCopyElements = 0;
      class TrackedSet<T> extends origSet<T> {
        constructor(iterable?: Iterable<T> | null) {
          super(iterable);
          if (iterable instanceof origSet) setCopyElements += iterable.size;
        }
      }
      try {
        const { qc, wrapper } = makeClient();
        const key = ["live-scale", totalPages, pageSize, movingHeadPerPass, restartAtPass];
        const totalRows = totalPages * pageSize;
        const base: Item[] = Array.from({ length: totalRows }, (_, i) => ({
          id: `r-${totalRows - i}`,
          score: totalRows - i,
        }));
        const initialPages: Page[] = [];
        const initialParams: (string | undefined)[] = [];
        for (let p = 0; p < totalPages; p++) {
          const items = base.slice(p * pageSize, (p + 1) * pageSize);
          initialPages.push({ items, next_cursor: p + 1 < totalPages ? (items.at(-1)?.id ?? null) : null });
          initialParams.push(p === 0 ? undefined : base[p * pageSize - 1]?.id);
        }
        const store = [...base];
        store.splice(totalRows - 2, 0, { id: "missed-deep", score: 0.5 });
        store.splice(Math.floor(totalRows / 2), 0, { id: "missed-mid", score: totalRows / 2 + 0.5 });
        let idx = new Map(store.map((r, i) => [r.id, i]));

        let counting = false;
        let requests = 0;
        let passes = 0;
        let rowKeyCalls = 0;
        let keepCalls = 0;
        let maxPassRequests = 0;
        let currentPassRequests = 0;
        let extraSeq = 0;

        const fetchPage = async (cursor: string | undefined): Promise<Page> => {
          if (counting) {
            requests++;
            if (cursor === undefined) {
              if (passes > 0) maxPassRequests = Math.max(maxPassRequests, currentPassRequests);
              currentPassRequests = 1;
              passes++;
              if (passes > 1 && movingHeadPerPass > 0) {
                for (let n = 0; n < movingHeadPerPass; n++) {
                  extraSeq++;
                  store.unshift({ id: `live-${extraSeq}`, score: totalRows + extraSeq });
                }
                idx = new Map(store.map((r, i) => [r.id, i]));
              }
            } else {
              currentPassRequests++;
            }
          }
          const start = cursor === undefined ? 0 : (idx.get(cursor) ?? -1) + 1;
          const items = store.slice(start, start + pageSize);
          return { items, next_cursor: start + pageSize < store.length ? (items.at(-1)?.id ?? null) : null };
        };

        const m = renderHook(
          () =>
            usePagedList<Page, number>({
              queryKey: key,
              fetchPage,
              rowKey: (r) => {
                if (counting) rowKeyCalls++;
                return r.id;
              },
              snapshot: () => 0,
              keep: (min) => (r) => {
                if (counting) keepCalls++;
                return r.score >= min;
              },
            }),
          { wrapper },
        );
        await act(async () => {
          await vi.advanceTimersByTimeAsync(10);
        });
        act(() => {
          qc.setQueryData<InfiniteData<Page, string | undefined>>(key, { pages: initialPages, pageParams: initialParams });
        });

        const simStart = Date.now();
        globalThis.Set = TrackedSet;
        counting = true;
        await act(async () => {
          resync(qc);
          await vi.advanceTimersByTimeAsync(10);
        });
        let maxPages = 0;
        let maxExtraIndexed = 0;
        let restarted = false;
        let sawNewGen = false;
        while (m.result.current.isResyncing) {
          const pages = qc.getQueryData<InfiniteData<Page>>(key)?.pages ?? [];
          const meta = getHeadMeta(pages[0]);
          maxPages = Math.max(maxPages, pages.length);
          if (meta?.keyIndex) {
            maxExtraIndexed = Math.max(maxExtraIndexed, meta.keyIndex.pageKeys.size - pages.length);
          }
          if (restartAtPass > 0 && !restarted && passes >= restartAtPass) {
            restarted = true;
            const genBefore = meta?.pending?.resyncGen;
            expect(genBefore).toBeDefined();
            await act(async () => {
              resync(qc);
              await vi.advanceTimersByTimeAsync(10);
            });
            const genAfter = getHeadMeta(qc.getQueryData<InfiniteData<Page>>(key)?.pages[0])?.pending?.resyncGen;
            expect(genAfter).toBeDefined();
            expect(genAfter).not.toBe(genBefore);
            sawNewGen = true;
          } else {
            await act(async () => {
              await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS);
            });
          }
        }
        if (restartAtPass > 0) expect(sawNewGen).toBe(true);
        maxPassRequests = Math.max(maxPassRequests, currentPassRequests);
        globalThis.Set = origSet;
        const simulatedMs = Date.now() - simStart;
        const finalPages = qc.getQueryData<InfiniteData<Page>>(key)?.pages ?? [];
        const finalMeta = getHeadMeta(finalPages[0]);
        const finalIds = finalPages.flatMap((p) => p.items.map((r) => r.id));
        expect(finalIds).toEqual(store.map((r) => r.id));
        expect(finalMeta?.keyIndex).toBeUndefined();
        expect(finalMeta?.verifiedKeys).toBeUndefined();
        expect(finalMeta?.retainCache).toBeUndefined();
        expect(maxExtraIndexed).toBe(0);
        expect(maxPassRequests).toBeLessThanOrEqual(9);
        m.unmount();
        qc.clear();
        return { passes, requests, rowKeyCalls, keepCalls, setCopyElements, maxPages, simulatedMs, sawNewGen };
      } finally {
        globalThis.Set = origSet;
        vi.useRealTimers();
      }
    }

    const small = await runProbe({ totalPages: 20, pageSize: 100, movingHeadPerPass: 0, restartAtPass: 0 });
    const largeStatic = await runProbe({ totalPages: 512, pageSize: 100, movingHeadPerPass: 0, restartAtPass: 0 });
    const largeMoving = await runProbe({ totalPages: 512, pageSize: 100, movingHeadPerPass: 1, restartAtPass: 0 });
    const largeRestart = await runProbe({ totalPages: 512, pageSize: 100, movingHeadPerPass: 0, restartAtPass: 32 });

    expect(small.passes).toBe(3);
    expect(largeStatic.passes).toBe(64);
    expect(largeStatic.requests).toBeLessThanOrEqual(580);
    // Moving-head verified-key updates never clone verifiedKeys Set (0 vs 1.62M previously).
    expect(largeMoving.setCopyElements).toBe(0);
    // Bounded revisit rounds cap continuous moving-head work cleanly (linear O(N), never 6.55M).
    expect(largeMoving.keepCalls).toBeLessThan(300_000);
    // Mid-resync page count stays tightly bounded by actual row count (zero unpruned page bloat).
    expect(largeStatic.maxPages).toBeLessThanOrEqual(513);
    expect(largeMoving.maxPages).toBeLessThanOrEqual(515);
    expect(largeRestart.sawNewGen).toBe(true);
    expect(largeRestart.passes).toBeGreaterThan(largeStatic.passes);
    expect(largeRestart.maxPages).toBeLessThanOrEqual(513);
    // Continuation pacing avoids forced 2s-per-pass stalls (64 passes in <15s simulated vs 128s).
    expect(largeStatic.simulatedMs).toBeLessThan(15_000);
    expect(largeStatic.rowKeyCalls).toBeLessThan(150_000);
    expect(largeMoving.rowKeyCalls).toBeLessThan(450_000);
  });

  it("eliminates repeated rolling-cutoff scans and shifted-page structural-sharing enumerations while preserving reference identity and pruning accuracy", async () => {
    async function runRollingProbe(opts: {
      totalPages: number;
      pageSize: number;
      newHeadPagesPerPass: number;
      cutoffStepPerPass: number;
      burstPasses: number;
    }) {
      const { totalPages, pageSize, newHeadPagesPerPass, cutoffStepPerPass, burstPasses } = opts;
      vi.useFakeTimers({ shouldAdvanceTime: false });
      const origObjectKeys = Object.keys;
      const origSet = globalThis.Set;
      let rowEnumerations = 0;
      let setCopyElements = 0;
      const isRowObj = (v: unknown): boolean =>
        v !== null && typeof v === "object" && Object.hasOwn(v, "score") && Object.hasOwn(v, "id");
      const trackedKeys: typeof Object.keys = (obj: object) => {
        if (isRowObj(obj)) rowEnumerations++;
        return origObjectKeys(obj);
      };
      class TrackedSet<T> extends origSet<T> {
        constructor(iterable?: Iterable<T> | null) {
          super(iterable);
          if (iterable instanceof origSet) setCopyElements += iterable.size;
        }
      }
      try {
        const { qc, wrapper } = makeClient();
        const key = ["rolling-cutoff-scale", totalPages, pageSize, newHeadPagesPerPass, cutoffStepPerPass, burstPasses];
        const totalRows = totalPages * pageSize;
        const base: Item[] = Array.from({ length: totalRows }, (_, i) => ({
          id: `r-${totalRows - i}`,
          score: totalRows - i,
        }));
        const initialPages: Page[] = [];
        const initialParams: (string | undefined)[] = [];
        for (let p = 0; p < totalPages; p++) {
          const items = base.slice(p * pageSize, (p + 1) * pageSize);
          initialPages.push({ items, next_cursor: p + 1 < totalPages ? (items.at(-1)?.id ?? null) : null });
          initialParams.push(p === 0 ? undefined : base[p * pageSize - 1]?.id);
        }
        const store = [...base];
        store.splice(Math.floor(totalRows / 2), 0, { id: "missed-mid", score: totalRows / 2 + 0.5 });
        let idx = new Map(store.map((r, i) => [r.id, i]));

        let counting = false;
        let requests = 0;
        let passes = 0;
        let rowKeyCalls = 0;
        let rankCalls = 0;
        let maxPassRequests = 0;
        let currentPassRequests = 0;
        let cutoff = 1;
        let extraSeq = 0;
        let shiftedIdentityChecks = 0;
        let shiftedIdentityPreserved = 0;

        const scoreRank = (r: Item) => {
          if (counting) rankCalls++;
          return r.score;
        };

        const fetchPage = async (cursor: string | undefined, _sig: AbortSignal, snap?: number): Promise<Page> => {
          const activeCutoff = snap ?? cutoff;
          if (counting) {
            requests++;
            if (cursor === undefined) {
              if (passes > 0) maxPassRequests = Math.max(maxPassRequests, currentPassRequests);
              currentPassRequests = 1;
              passes++;
            } else {
              currentPassRequests++;
            }
          }
          const start = cursor === undefined ? 0 : (idx.get(cursor) ?? -1) + 1;
          const items: Item[] = [];
          for (let i = start; i < store.length && items.length < pageSize; i++) {
            const row = store[i]!;
            if (row.score < activeCutoff) break;
            items.push({ ...row });
          }
          const lastIdx = start + items.length;
          const hasMore = lastIdx < store.length && store[lastIdx]!.score >= activeCutoff;
          return { items, next_cursor: hasMore ? (items.at(-1)?.id ?? null) : null };
        };

        const m = renderHook(
          () =>
            usePagedList<Page, number>({
              queryKey: key,
              fetchPage,
              rowKey: (r) => {
                if (counting) rowKeyCalls++;
                return r.id;
              },
              snapshot: () => {
                if (counting) {
                  if (cutoffStepPerPass > 0) cutoff += cutoffStepPerPass;
                  if (newHeadPagesPerPass > 0 && passes < burstPasses) {
                    const count = newHeadPagesPerPass * pageSize;
                    const fresh: Item[] = Array.from({ length: count }, (_, i) => {
                      extraSeq++;
                      return { id: `head-${extraSeq}`, score: totalRows + extraSeq + (count - 1 - 2 * i) };
                    });
                    fresh.sort((a, b) => b.score - a.score);
                    store.unshift(...fresh);
                    idx = new Map(store.map((r, i) => [r.id, i]));
                  }
                }
                return cutoff;
              },
              keep: (min) => retainFromCutoff({ rank: scoreRank, cutoff: min, floor: 0 }),
            }),
          { wrapper },
        );
        await act(async () => {
          await vi.advanceTimersByTimeAsync(10);
        });
        act(() => {
          qc.setQueryData<InfiniteData<Page, string | undefined>>(key, { pages: initialPages, pageParams: initialParams });
        });

        // Verify reference identity on an identical no-op head refresh (oldData === nextData).
        const dataBeforeSameHead = qc.getQueryData<InfiniteData<Page>>(key)!;
        const page0Before = dataBeforeSameHead.pages[0]!;
        const page5Before = dataBeforeSameHead.pages[5]!;
        await act(async () => {
          await m.result.current.refetch();
        });
        expect(qc.getQueryData<InfiniteData<Page>>(key)).toBe(dataBeforeSameHead);
        expect(qc.getQueryData<InfiniteData<Page>>(key)?.pages[0]).toBe(page0Before);
        expect(qc.getQueryData<InfiniteData<Page>>(key)?.pages[5]).toBe(page5Before);

        Object.keys = trackedKeys;
        globalThis.Set = TrackedSet;
        counting = true;
        await act(async () => {
          resync(qc);
          await vi.advanceTimersByTimeAsync(10);
        });

        let maxExtraIndexed = 0;
        let watchedTailRow: Item | undefined;
        let verifiedByKeyEviction = false;
        let prevSnapPages = qc.getQueryData<InfiniteData<Page>>(key)?.pages ?? [];
        while (m.result.current.isResyncing) {
          const curPages = qc.getQueryData<InfiniteData<Page>>(key)?.pages ?? [];
          const meta = getHeadMeta(curPages[0]);
          if (meta?.keyIndex) {
            maxExtraIndexed = Math.max(maxExtraIndexed, meta.keyIndex.pageKeys.size - curPages.length);
            if (!watchedTailRow) {
              const tailRow = curPages.at(-1)?.items.at(-1);
              if (tailRow && meta.keyIndex.byKey.has(tailRow.id)) watchedTailRow = tailRow;
            } else if (!verifiedByKeyEviction && cutoff > watchedTailRow.score) {
              expect(meta.keyIndex.byKey.has(watchedTailRow.id)).toBe(false);
              verifiedByKeyEviction = true;
            }
          }
          if (newHeadPagesPerPass > 0 && curPages.length > prevSnapPages.length && prevSnapPages.length > 20) {
            const shift = curPages.length - prevSnapPages.length;
            const probeOld = prevSnapPages[prevSnapPages.length - 5];
            const probeNew = curPages[prevSnapPages.length - 5 + shift];
            if (probeOld && probeNew && probeOld.items[0]?.id === probeNew.items[0]?.id && probeOld.items.length === probeNew.items.length) {
              shiftedIdentityChecks++;
              if (probeOld === probeNew) shiftedIdentityPreserved++;
            }
          }
          prevSnapPages = curPages;
          await act(async () => {
            await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS);
          });
        }
        maxPassRequests = Math.max(maxPassRequests, currentPassRequests);
        Object.keys = origObjectKeys;
        globalThis.Set = origSet;

        const finalPages = qc.getQueryData<InfiniteData<Page>>(key)?.pages ?? [];
        const finalRows = finalPages.flatMap((p) => p.items);
        const expectedRows = store.filter((r) => r.score >= cutoff);
        expect(finalRows.map((r) => r.id)).toEqual(expectedRows.map((r) => r.id));
        if (cutoffStepPerPass > 0) expect(verifiedByKeyEviction).toBe(true);
        expect(maxExtraIndexed).toBe(0);
        expect(maxPassRequests).toBeLessThanOrEqual(9);
        expect(getHeadMeta(finalPages[0])?.keyIndex).toBeUndefined();
        expect(getHeadMeta(finalPages[0])?.retainCache).toBeUndefined();
        if (shiftedIdentityChecks > 0) {
          expect(shiftedIdentityPreserved).toBe(shiftedIdentityChecks);
        }
        m.unmount();
        qc.clear();
        return { passes, requests, rowKeyCalls, rankCalls, rowEnumerations, setCopyElements, shiftedIdentityPreserved };
      } finally {
        Object.keys = origObjectKeys;
        globalThis.Set = origSet;
        vi.useRealTimers();
      }
    }

    const smallRolling = await runRollingProbe({ totalPages: 20, pageSize: 100, newHeadPagesPerPass: 0, cutoffStepPerPass: 5, burstPasses: 0 });
    const largeRolling = await runRollingProbe({ totalPages: 512, pageSize: 100, newHeadPagesPerPass: 0, cutoffStepPerPass: 5, burstPasses: 0 });
    const largeFullHead = await runRollingProbe({ totalPages: 512, pageSize: 100, newHeadPagesPerPass: 1, cutoffStepPerPass: 10, burstPasses: 64 });

    // Rolling cutoff scans each page once instead of O(pages^2) (6,011 -> ~2k at 20x100; 3.20M -> ~115k at 512x100).
    expect(smallRolling.rankCalls).toBeLessThan(5_000);
    expect(largeRolling.rankCalls).toBeLessThan(140_000);
    expect(largeRolling.rowEnumerations).toBeLessThan(120_000);
    expect(largeRolling.setCopyElements).toBe(0);

    // Full head page every pass + rolling cutoff avoids TanStack position-shifted 7.87M row enumerations
    // and preserves shifted ListPage reference identity across commits.
    expect(largeFullHead.rowEnumerations).toBeLessThan(400_000);
    expect(largeFullHead.rankCalls).toBeLessThan(400_000);
    expect(largeFullHead.setCopyElements).toBe(0);
    expect(largeFullHead.shiftedIdentityPreserved).toBeGreaterThan(0);
  });
});
