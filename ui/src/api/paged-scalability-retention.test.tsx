// Durable verification of bounded index ownership/lifetime across pruning, generation restarts,
// cache removal, and inactive observers, plus 512-page live scalability and allocation controls.
import { describe, expect, it, vi } from "vitest";
import type * as React from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { RESYNC_CONTINUE_GAP_MS, usePagedList } from "@/api/queries/paged";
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
        while (m.result.current.isResyncing) {
          const pages = qc.getQueryData<InfiniteData<Page>>(key)?.pages ?? [];
          const meta = getHeadMeta(pages[0]);
          maxPages = Math.max(maxPages, pages.length);
          if (meta?.keyIndex) {
            maxExtraIndexed = Math.max(maxExtraIndexed, meta.keyIndex.pageKeys.size - pages.length);
          }
          if (restartAtPass > 0 && !restarted && passes >= restartAtPass) {
            restarted = true;
            await act(async () => {
              resync(qc);
              await vi.advanceTimersByTimeAsync(10);
            });
          } else {
            await act(async () => {
              await vi.advanceTimersByTimeAsync(RESYNC_CONTINUE_GAP_MS);
            });
          }
        }
        maxPassRequests = Math.max(maxPassRequests, currentPassRequests);
        globalThis.Set = origSet;
        const simulatedMs = Date.now() - simStart;
        const finalPages = qc.getQueryData<InfiniteData<Page>>(key)?.pages ?? [];
        const finalMeta = getHeadMeta(finalPages[0]);
        const finalIds = new Set(finalPages.flatMap((p) => p.items.map((r) => r.id)));
        expect(finalIds.has("missed-mid")).toBe(true);
        expect(finalIds.has("missed-deep")).toBe(true);
        expect(finalIds.size).toBe(store.length);
        expect(finalMeta?.keyIndex).toBeUndefined();
        expect(finalMeta?.verifiedKeys).toBeUndefined();
        expect(finalMeta?.retainCache).toBeUndefined();
        expect(maxExtraIndexed).toBe(0);
        expect(maxPassRequests).toBeLessThanOrEqual(9);
        m.unmount();
        qc.clear();
        return { passes, requests, rowKeyCalls, keepCalls, setCopyElements, maxPages, simulatedMs };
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
    // Live predicate calls stay linear (~108k vs 6.55M previously).
    expect(largeStatic.keepCalls).toBeLessThan(150_000);
    expect(largeMoving.keepCalls).toBeLessThan(150_000);
    // Moving-head verified-key updates never clone verifiedKeys Set (0 vs 1.62M previously).
    expect(largeMoving.setCopyElements).toBe(0);
    // Mid-resync page count stays tightly bounded even after boundary shifts.
    expect(largeStatic.maxPages).toBeLessThanOrEqual(513);
    expect(largeMoving.maxPages).toBeLessThanOrEqual(513);
    expect(largeRestart.maxPages).toBeLessThanOrEqual(513);
    // Continuation pacing avoids forced 2s-per-pass stalls (64 passes in <15s simulated vs 128s).
    expect(largeStatic.simulatedMs).toBeLessThan(15_000);
    expect(largeStatic.rowKeyCalls).toBeLessThan(150_000);
    expect(largeMoving.rowKeyCalls).toBeLessThan(160_000);
  });
});
