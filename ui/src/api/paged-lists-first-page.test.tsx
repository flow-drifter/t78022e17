// A paged list joins a fresh first page to the pages loaded (withHead), and past its first page
// still shows new rows, reading only its first page.
import { describe, expect, it } from "vitest";
import type * as React from "react";
import { act, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager, hashKey, QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";
import { prunePages, usePagedList, withHead } from "@/api/queries";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

/** The window losing and regaining focus. */
function refocus() {
  act(() => {
    focusManager.setFocused(false);
    focusManager.setFocused(true);
  });
  focusManager.setFocused(undefined);
}

// ---------------------------------------------------------------------------------------------
// G1

type P = { items: { id: string }[]; next_cursor: string | null };
const page = (ids: string[], next: string | null): P => ({ items: ids.map((id) => ({ id })), next_cursor: next });
const data = (...pages: P[]): InfiniteData<P, string | undefined> => ({ pages, pageParams: pages.map((_, i) => (i === 0 ? undefined : `c${i}`)) });
const rows = (d: InfiniteData<P>) => d.pages.flatMap((p) => p.items.map((r) => r.id));
const byId = (r: { id: string }) => r.id;

function makePagedClient() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
  const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  return { qc, wrapper };
}

function staleRefocus(qc: QueryClient, queryKey: readonly unknown[]) {
  act(() => void qc.invalidateQueries({ queryKey, refetchType: "none" }));
  refocus();
}

async function mountTwoPages<Page extends { items: unknown[]; next_cursor?: string | null }, S = undefined>(
  wrapper: ({ children }: { children: React.ReactNode }) => React.ReactNode,
  opts: Parameters<typeof usePagedList<Page, S>>[0],
) {
  const rendered = renderHook(() => usePagedList(opts), { wrapper });
  await waitFor(() => expect(rendered.result.current.data?.pages).toHaveLength(1));
  await act(() => rendered.result.current.fetchNextPage());
  await waitFor(() => expect(rendered.result.current.data?.pages).toHaveLength(2));
  return rendered;
}

async function mountPausedBoundaryFixture(
  queryKey: readonly unknown[],
  opts: { onOlderCursor?: () => Promise<P>; onDeferredHead?: () => Promise<P> } = {},
) {
  const { qc, wrapper } = makePagedClient();
  let minId = 1;
  let releaseBoundary: ((p: P) => void) | undefined;
  const fetchPage = (cursor: string | undefined): Promise<P> => {
    if (!cursor) {
      if (minId === 3 && opts.onDeferredHead) return opts.onDeferredHead();
      return Promise.resolve(minId === 1 ? page(["4", "3"], "c3") : page(["5", "4"], "c4"));
    }
    if (cursor === "c3" && minId === 1) return Promise.resolve(page(["2", "1"], "c1"));
    if (cursor === "c1" && opts.onOlderCursor) return opts.onOlderCursor();
    return new Promise<P>((resolve) => {
      releaseBoundary = resolve;
    });
  };
  const mounted = await mountTwoPages(wrapper, {
    queryKey,
    fetchPage,
    rowKey: byId,
    snapshot: () => minId,
    keep: (m) => (r) => Number(r.id) >= m,
  });
  const pauseBoundary = async () => {
    releaseBoundary = undefined;
    minId = 2;
    staleRefocus(qc, queryKey);
    await waitFor(() => expect(releaseBoundary).toBeDefined());
  };
  const resolveBoundary = async (p: P) => {
    await act(async () => {
      releaseBoundary?.(p);
    });
  };
  return {
    qc,
    ...mounted,
    setMinId: (n: number) => {
      minId = n;
    },
    pauseBoundary,
    resolveBoundary,
    cachedQuery: () => qc.getQueryCache().get(hashKey(queryKey))!,
  };
}

type ScoredItem = { id: string; score: number };
type ScoredPage = { items: ScoredItem[]; next_cursor: string | null };
const scored = (...pairs: [string, number][]): ScoredItem[] => pairs.map(([id, score]) => ({ id, score }));
const scoredIds = (d: InfiniteData<ScoredPage>) => d.pages.flatMap((p) => p.items.map((r) => r.id));

function makeScoredPager(initialStore: ScoredItem[], initialMin: number, initialSize: number) {
  let store = initialStore;
  let minScore = initialMin;
  let pageSize = initialSize;
  let failCursor: string | null = null;
  const cursors: (string | undefined)[] = [];
  const fetchPage = (cursor: string | undefined): Promise<ScoredPage> => {
    cursors.push(cursor);
    if (failCursor && cursor === failCursor) return Promise.reject(new Error("burst step failed"));
    const valid = store.filter((r) => r.score >= minScore);
    const start = cursor ? valid.findIndex((r) => r.id === cursor) + 1 : 0;
    const slice = valid.slice(start, start + pageSize);
    const hasMore = start + pageSize < valid.length;
    return Promise.resolve({ items: slice, next_cursor: hasMore ? slice.at(-1)!.id : null });
  };
  return {
    cursors,
    setStore: (next: ScoredItem[]) => {
      store = next;
    },
    setMinScore: (n: number) => {
      minScore = n;
    },
    setPageSize: (n: number) => {
      pageSize = n;
    },
    setFailCursor: (c: string | null) => {
      failCursor = c;
    },
    opts: (queryKey: readonly unknown[]) => ({
      queryKey,
      fetchPage,
      rowKey: (r: ScoredItem) => r.id,
      snapshot: () => minScore,
      keep: (m: number) => (r: ScoredItem) => r.score >= m,
    }),
  };
}

// ---------------------------------------------------------------------------------------------
// G2

describe("joining a fresh first page to the loaded pages (withHead)", () => {
  it("puts new rows first and keeps the rows they pushed out of the first page, then the older pages", () => {
    const d = withHead(data(page(["5", "4", "3"], "c1"), page(["2", "1"], "c2")), page(["7", "6", "5"], "x"), byId);
    expect(rows(d)).toEqual(["7", "6", "5", "4", "3", "2", "1"]);
    // The first page continues where the loaded first page did; the next pages stay as loaded.
    expect(d.pages.map((p) => p.next_cursor)).toEqual(["c1", "c2"]);
    expect(d.pageParams).toEqual([undefined, "c1"]);
  });

  it("drops a row the fresh page no longer has above its last row, and keeps changes to the rows it has", () => {
    const d = withHead(
      data(page(["5", "4", "3"], "c1"), page(["2", "1"], null)),
      { items: [{ id: "6" }, { id: "5", state: "x" } as never, { id: "3" }], next_cursor: "x" },
      byId,
    );
    expect(rows(d)).toEqual(["6", "5", "3", "2", "1"]);
    expect(d.pages[0]!.items[1]).toEqual({ id: "5", state: "x" });
  });

  it("joins at the last shared row in an older page: rows that left the list there are dropped, none twice", () => {
    // 5, 4 and 3 left the list (e.g. allows that ended); the fresh page reaches into page 2.
    const d = withHead(data(page(["5", "4", "3"], "c1"), page(["2", "1", "0"], "c2"), page(["-1"], null)), page(["6", "2", "1"], "x"), byId);
    expect(rows(d)).toEqual(["6", "2", "1", "0", "-1"]);
    expect(d.pages).toHaveLength(2);
    expect(d.pages[0]!.next_cursor).toBe("c2");
    expect(d.pageParams).toEqual([undefined, "c2"]);
    // Joined in the last page with rows after the shared one: Load more goes on after those.
    const e = withHead(data(page(["4", "3"], "c1"), page(["2", "1"], "c2")), page(["5", "4", "2"], "after-2"), byId);
    expect(rows(e)).toEqual(["5", "4", "2", "1"]);
    expect(e.pages.map((p) => p.next_cursor)).toEqual(["c2"]);
  });

  it("goes on from the fresh page's cursor when it reaches the last loaded row (Load more reads nothing twice)", () => {
    const d = withHead(data(page(["4", "3"], "c1"), page(["2"], null)), page(["5", "4", "2"], "after-2"), byId);
    expect(rows(d)).toEqual(["5", "4", "2"]);
    expect(d.pages).toHaveLength(1);
    expect(d.pages[0]!.next_cursor).toBe("after-2");
  });

  it("takes a fresh page with nothing after it as the whole list", () => {
    const d = withHead(data(page(["4", "3"], "c1"), page(["2", "1"], null)), page(["5", "3"], null), byId);
    expect(rows(d)).toEqual(["5", "3"]);
    expect(d.pages[0]!.next_cursor).toBeNull();
  });

  it("starts again from a fresh page that shares no row with the loaded ones (more new rows than a page)", () => {
    const d = withHead(data(page(["4", "3"], "c1"), page(["2", "1"], null)), page(["9", "8"], "after-8"), byId);
    expect(rows(d)).toEqual(["9", "8"]);
    expect(d.pages[0]!.next_cursor).toBe("after-8");
    expect(d.pageParams).toEqual([undefined]);
  });

  it("prunes rows that age out across repeated overlapping refreshes while keeping pagination inside the retained window", () => {
    const keepFrom = (min: number) => (r: { id: string }) => Number(r.id) >= min;
    // Start with two loaded pages covering 6..1 and a next_cursor to older rows still in the window.
    let d = data(page(["6", "5", "4"], "c4"), page(["3", "2", "1"], "c1"));
    // Lower bound at 1: every loaded row stays in the window, so pagination (c1) is preserved.
    d = withHead(d, page(["7", "6", "5"], "c5"), byId, keepFrom(1));
    expect(rows(d)).toEqual(["7", "6", "5", "4", "3", "2", "1"]);
    expect(d.pages.map((p) => p.next_cursor)).toEqual(["c4", "c1"]);
    // Repeated overlapping refreshes advance the lower bound: aged-out rows leave the cache and
    // next_cursor is cleared once pruning drops rows past the window.
    for (let top = 8; top <= 14; top++) {
      const min = top - 5;
      d = withHead(d, page([String(top), String(top - 1), String(top - 2)], `c${top - 2}`), byId, keepFrom(min));
      expect(rows(d)).toEqual(Array.from({ length: 6 }, (_, i) => String(top - i)));
      expect(d.pages.at(-1)!.next_cursor).toBeNull();
    }
    // Older pages that became completely empty were dropped from the cache.
    expect(d.pages).toHaveLength(1);
    expect(d.pageParams).toEqual([undefined]);
  });

  it("keeps a single empty page with no next cursor when every cached row is pruned", () => {
    const d = prunePages(data(page(["4", "3"], "c3"), page(["2", "1"], "c1")), () => false);
    expect(d.pages).toEqual([{ items: [], next_cursor: null }]);
    expect(d.pageParams).toEqual([undefined]);
  });
});

describe("a paged list past its first page still shows new rows, reading only its first page", () => {

  it("and for the query log: the focus reads the newest records with older ones loaded, keeping them", async () => {
    const user = userEvent.setup();
    const first = W5["/logs?limit=3"] as { items: Rec[]; next_cursor: string };
    const all = (W5["/logs"] as { items: Rec[] }).items;
    const older = { items: [all.at(-1)], next_cursor: null };
    const newest = { ...all[0], id: "bmV3ZXN0", seq: 10, qname: "newest.example", ts: "2026-11-24T02:12:08.238000Z" };
    let withNew = false;
    const { calls } = mockApi([
      { method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") ? older : withNew ? { items: [newest, ...first.items.slice(0, 2)], next_cursor: first.next_cursor } : first) },
    ]);
    const { queryClient } = renderApp("/query-log");
    await screen.findByText("lookup.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load older records" }));
    expect(await screen.findByText("ads.example", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    withNew = true;
    const n = gets(calls, "/logs").length;
    refocus();
    expect(await screen.findByText("newest.example", undefined, T)).toBeInTheDocument();
    // The third record, pushed out of the newest page, and the older page stay.
    for (const r of [...first.items, ...older.items]) expect(screen.getAllByText(String((r as Rec).qname)).length).toBeGreaterThan(0);
    expect(gets(calls, "/logs").slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
  });

  it("reads the first page of the search shown, after the search changed", async () => {
    const user = userEvent.setup();
    const first = W5["/logs?limit=3"] as { items: Rec[]; next_cursor: string };
    const all = (W5["/logs"] as { items: Rec[] }).items;
    const older = { items: [all.at(-1)], next_cursor: null };
    const { calls } = mockApi([{ method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") ? older : first) }]);
    const { queryClient, router } = renderApp("/query-log");
    await screen.findByText("lookup.example", undefined, T);
    await act(() => router.navigate({ to: "/query-log", search: { decision: "block" } as never }));
    await waitFor(() => expect(gets(calls, "/logs").at(-1)?.query.get("decision")).toBe("block"), T);
    await user.click(await screen.findByRole("button", { name: "Load older records" }, T));
    expect(await screen.findByText("ads.example", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    const n = gets(calls, "/logs").length;
    refocus();
    await waitFor(() => expect(gets(calls, "/logs")).toHaveLength(n + 1), T);
    expect(gets(calls, "/logs").slice(n).map((c) => [c.query.get("cursor"), c.query.get("decision")])).toEqual([[null, "block"]]);
  });

  it("cancels a first-page read still out when the list goes (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const signals: AbortSignal[] = [];
    const fetchPage = (cursor: string | undefined, signal: AbortSignal): Promise<P> => {
      if (cursor) return Promise.resolve(page(["1"], null));
      signals.push(signal);
      return signals.length === 1 ? Promise.resolve(page(["2"], "c1")) : new Promise<P>(() => undefined);
    };
    const { unmount } = await mountTwoPages(wrapper, { queryKey: ["list"], fetchPage, rowKey: byId });
    staleRefocus(qc, ["list"]);
    expect(signals).toHaveLength(2);
    expect(signals[1]!.aborted).toBe(false);
    unmount();
    expect(signals[1]!.aborted).toBe(true);
    qc.clear();
  });

  it("drops a pending boundary response if the query was cleared or updated in the same millisecond (usePagedList)", async () => {
    const fx = await mountPausedBoundaryFixture(["bounded"]);

    // Trigger a boundary revalidation that waits while in flight, then commit newer data at the
    // exact same millisecond (same dataUpdatedAt, higher dataUpdateCount).
    await fx.pauseBoundary();
    const cachedQuery = fx.cachedQuery();
    const prevAt = cachedQuery.state.dataUpdatedAt;
    const prevCount = cachedQuery.state.dataUpdateCount;
    act(() => {
      fx.qc.setQueryData(["bounded"], data(page(["99", "98"], null)), { updatedAt: prevAt });
    });
    expect(cachedQuery.state.dataUpdatedAt).toBe(prevAt);
    expect(cachedQuery.state.dataUpdateCount).toBe(prevCount + 1);
    await fx.resolveBoundary(page(["2"], null));
    expect(rows(fx.qc.getQueryData(["bounded"])!)).toEqual(["99", "98"]);

    // Now test eviction/clear: start another pending boundary read, clear the cache, then resolve it.
    fx.setMinId(1);
    act(() => {
      fx.qc.setQueryData(["bounded"], data(page(["4", "3"], "c3"), page(["2", "1"], "c1")));
    });
    await fx.pauseBoundary();
    act(() => {
      fx.qc.clear();
    });
    await fx.resolveBoundary(page(["2"], null));
    expect(fx.qc.getQueryCache().findAll({ queryKey: ["bounded"] })).toHaveLength(0);
    fx.unmount();
  });

  it("lets non-bounded lists (such as active allows) replace a collapsed single page so removed rows disappear", async () => {
    const { qc, wrapper } = makePagedClient();
    let phase = 0;
    const fetchPage = (cursor: string | undefined): Promise<P> => {
      if (cursor) return Promise.resolve(page(["3", "2", "1"], "c1"));
      if (phase === 0) return Promise.resolve(page(["5", "4"], "c4"));
      // Phase 1: "4" and "3" expired; head reaches into page 2 ("2") and collapses to 1 page with rest ["1"].
      if (phase === 1) return Promise.resolve(page(["6", "5", "2"], "after-2"));
      // Phase 2: "1" also expired on core, while "7" arrived; a single-page refetch must replace page 0 cleanly.
      return Promise.resolve(page(["7", "6", "5"], "after-5"));
    };
    const { result, unmount } = await mountTwoPages(wrapper, { queryKey: ["allows"], fetchPage, rowKey: byId });

    phase = 1;
    staleRefocus(qc, ["allows"]);
    await waitFor(() => expect(rows(result.current.data!)).toEqual(["6", "5", "2", "1"]));
    expect(result.current.data!.pages).toHaveLength(1);

    phase = 2;
    staleRefocus(qc, ["allows"]);
    await waitFor(() => expect(rows(result.current.data!)).toEqual(["7", "6", "5"]));
    unmount();
    qc.clear();
  });

  it("preserves a newer pagination error when a pending head or boundary refresh settles (usePagedList)", async () => {
    let failOlder = true;
    let rejectHead: ((err: Error) => void) | undefined;
    const fx = await mountPausedBoundaryFixture(["bounded-err"], {
      onOlderCursor: () => (failOlder ? Promise.reject(new Error("older page unavailable")) : Promise.resolve(page(["0"], null))),
      onDeferredHead: () =>
        new Promise<P>((_, reject) => {
          rejectHead = reject;
        }),
    });

    // Start a boundary revalidation that pauses while in flight; while pending, user-initiated
    // Load older fails (errorUpdateCount advances while dataUpdatedAt and dataUpdateCount stay unchanged).
    await fx.pauseBoundary();
    const cachedQuery = fx.cachedQuery();
    const prevAt = cachedQuery.state.dataUpdatedAt;
    const prevCount = cachedQuery.state.dataUpdateCount;
    await act(() => fx.result.current.fetchNextPage());
    await waitFor(() => expect(fx.result.current.isFetchNextPageError).toBe(true));
    expect(fx.result.current.error?.message).toBe("older page unavailable");
    expect(cachedQuery.state.dataUpdatedAt).toBe(prevAt);
    expect(cachedQuery.state.dataUpdateCount).toBe(prevCount);
    expect(cachedQuery.state.errorUpdateCount).toBe(1);

    // Settling the older boundary response must not overwrite data or clear the pagination error.
    await fx.resolveBoundary(page(["2"], null));
    expect(rows(fx.result.current.data!)).toEqual(["4", "3", "2", "1"]);
    expect(fx.result.current.isFetchNextPageError).toBe(true);
    expect(fx.result.current.error?.message).toBe("older page unavailable");

    // A pending head rejection that settles after another pagination error also leaves the pagination error intact.
    fx.setMinId(3);
    staleRefocus(fx.qc, ["bounded-err"]);
    await waitFor(() => expect(rejectHead).toBeDefined());
    await act(() => fx.result.current.fetchNextPage());
    await waitFor(() => expect(cachedQuery.state.errorUpdateCount).toBe(2));
    await act(async () => {
      rejectHead?.(new Error("head refresh failed"));
    });
    expect(fx.result.current.isFetchNextPageError).toBe(true);
    expect(fx.result.current.error?.message).toBe("older page unavailable");

    // Retrying Load older still reads only that older page and clears the pagination error.
    failOlder = false;
    await act(() => fx.result.current.fetchNextPage());
    await waitFor(() => expect(rows(fx.result.current.data!)).toEqual(["4", "3", "2", "1", "0"]));
    expect(fx.result.current.error).toBeNull();
    expect(fx.result.current.isFetchNextPageError).toBe(false);
    fx.unmount();
    fx.qc.clear();
  });

  it("preserves terminal-tail tracking across changed-head and same-head reconnects, error/retry, and isolates eviction, keys, and unbounded lists (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    type Item = { id: string; score: number };
    type Page = { items: Item[]; next_cursor: string | null };
    const item = (id: string, score: number): Item => ({ id, score });
    const ids = (d: InfiniteData<Page>) => d.pages.flatMap((p) => p.items.map((r) => r.id));

    let store: Item[] = [item("6", 60), item("5", 50), item("4", 40), item("3", 30)];
    let minScore = 30;
    let failMsg: string | null = null;
    const seenCursors: (string | undefined)[] = [];
    const fetchPage = (cursor: string | undefined): Promise<Page> => {
      seenCursors.push(cursor);
      if (failMsg) return Promise.reject(new Error(failMsg));
      const inWindow = [...store].filter((r) => r.score >= minScore).sort((a, b) => b.score - a.score);
      const start = cursor ? inWindow.findIndex((r) => r.id === cursor) + 1 : 0;
      const slice = inWindow.slice(start, start + 2);
      const hasMore = start + 2 < inWindow.length;
      return Promise.resolve({ items: slice, next_cursor: hasMore ? slice.at(-1)!.id : null });
    };
    const boundedOpts = (queryKey: readonly unknown[]) => ({
      queryKey,
      fetchPage,
      rowKey: (r: Item) => r.id,
      snapshot: () => minScore,
      keep: (m: number) => (r: Item) => r.score >= m,
    });

    const { result, unmount } = await mountTwoPages(wrapper, boundedOpts(["bounded-tail", "a"]));
    expect(ids(result.current.data!)).toEqual(["6", "5", "4", "3"]);

    // Prune "3" (score 30 < 40) to enter terminal-tail tracking on this Query instance.
    minScore = 40;
    staleRefocus(qc, ["bounded-tail", "a"]);
    await waitFor(() => expect(ids(result.current.data!)).toEqual(["6", "5", "4"]));
    const beforeChangedReconnectPage0 = result.current.data!.pages[0];

    // 1. Successful changed-head reconnect replaces pages[0] with a new object and changes the last
    // page's request cursor to "6"; terminal-tail tracking must survive on the Query instance.
    store = [item("7", 70), ...store];
    await act(() => qc.invalidateQueries({ queryKey: ["bounded-tail", "a"] }));
    await waitFor(() => expect(ids(result.current.data!)).toEqual(["7", "6", "5", "4"]));
    expect(result.current.data!.pages[0]).not.toBe(beforeChangedReconnectPage0);
    expect(result.current.data!.pageParams).toEqual([undefined, "6"]);

    // Late in-window "4b" arrives below "4": refocus re-reads current last cursor "6" and restores cursor "4".
    store = [...store, item("4b", 40 - 0.1)];
    minScore = 39;
    staleRefocus(qc, ["bounded-tail", "a"]);
    await waitFor(() => expect(result.current.data!.pages.at(-1)!.next_cursor).toBe("4"));

    // Normal pagination while next_cursor "4" is active: refocus reads only head (no extra boundary fetch).
    const beforeNormal = seenCursors.length;
    staleRefocus(qc, ["bounded-tail", "a"]);
    await waitFor(() => expect(seenCursors.length).toBeGreaterThan(beforeNormal));
    expect(seenCursors.slice(beforeNormal)).toEqual([undefined]);

    // Exhaust restored cursor "4" via user-initiated fetchNextPage -> pageParams ends with "4".
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(ids(result.current.data!)).toEqual(["7", "6", "5", "4", "4b"]));
    expect(result.current.data!.pageParams).toEqual([undefined, "6", "4"]);

    // 2. Successful same-head reconnect keeps page 0 equal and preserves terminal-tail tracking.
    await act(() => qc.invalidateQueries({ queryKey: ["bounded-tail", "a"] }));
    await waitFor(() => expect(qc.isFetching()).toBe(0));
    store = [...store, item("4c", 39.5)];
    staleRefocus(qc, ["bounded-tail", "a"]);
    await waitFor(() => expect(ids(result.current.data!)).toEqual(["7", "6", "5", "4", "4b", "4c"]));

    // 3. Reconnect error + Retry preserves bounded depth, clears the error, and retains tail tracking.
    failMsg = "reconnect down";
    await act(() => qc.invalidateQueries({ queryKey: ["bounded-tail", "a"] }));
    await waitFor(() => expect(result.current.error?.message).toBe("reconnect down"));
    expect(ids(result.current.data!)).toEqual(["7", "6", "5", "4", "4b", "4c"]);
    failMsg = null;
    store = [item("8", 80), ...store, item("4d", 39.2)];
    await act(() => result.current.refetch());
    await waitFor(() => expect(result.current.error).toBeNull());
    expect(ids(result.current.data!)).toEqual(["8", "7", "6", "5", "4", "4b", "4c"]);
    expect(result.current.data!.pages.at(-1)!.next_cursor).toBe("4c");
    unmount();

    const assertSingleHeadOnRefocus = async (queryKey: readonly unknown[], isBounded: boolean) => {
      const mounted = isBounded
        ? await mountTwoPages(wrapper, boundedOpts(queryKey))
        : await mountTwoPages(wrapper, { queryKey, fetchPage, rowKey: (r: Item) => r.id });
      expect(ids(mounted.result.current.data!)).toEqual(["6", "5", "4"]);
      const before = seenCursors.length;
      staleRefocus(qc, queryKey);
      await waitFor(() => expect(seenCursors.length).toBeGreaterThan(before));
      expect(seenCursors.slice(before)).toEqual([undefined]);
      mounted.unmount();
    };

    // 4. Key isolation, 5. eviction isolation, and 6. ordinary unbounded lists never inherit tail tracking.
    store = [item("6", 60), item("5", 50), item("4", 40)];
    minScore = 30;
    await assertSingleHeadOnRefocus(["bounded-tail", "b"], true);
    act(() => qc.removeQueries({ queryKey: ["bounded-tail", "a"] }));
    await assertSingleHeadOnRefocus(["bounded-tail", "a"], true);
    await assertSingleHeadOnRefocus(["unbounded-list"], false);
    qc.clear();
  });

  it("preserves displaced still-valid rows and cursor alignment across multi-page boundary rereads (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const pager = makeScoredPager(scored(["10", 100], ["9", 90], ["8", 80], ["7", 70], ["6", 60], ["5", 50]), 50, 3);

    // Scenario A: 2 loaded pages (size 3). Row "5" expires while two late rows ("7b", "7a") fill
    // the boundary reread from "8", displacing still-valid "6". Revalidation must continue through
    // "6" and align every page's next_cursor with the next pageParam and oldest committed row.
    const a = await mountTwoPages(wrapper, pager.opts(["displaced-boundary"]));
    expect(scoredIds(a.result.current.data!)).toEqual(["10", "9", "8", "7", "6", "5"]);

    // Expire "5" (50 < 60), insert late rows "7b"/"7a" right after "8", and place two older valid
    // rows ("5b", "5a") below "6" so continuation after the committed boundary is exercised too.
    pager.setMinScore(60);
    pager.setStore(scored(["10", 100], ["9", 90], ["8", 80], ["7b", 75], ["7a", 74], ["7", 70], ["6", 60], ["5b", 60], ["5a", 60], ["5", 50]));
    staleRefocus(qc, ["displaced-boundary"]);
    await waitFor(() => expect(scoredIds(a.result.current.data!)).toEqual(["10", "9", "8", "7b", "7a", "7", "6", "5b", "5a"]));
    expect(a.result.current.data!.pageParams).toEqual([undefined, "8", "7"]);
    expect(a.result.current.data!.pages.map((p) => p.next_cursor)).toEqual(["8", "7", null]);
    a.unmount();

    // Scenario B: 3 loaded pages (size 3) where an out-of-order row "6" on page 1 expires, a late
    // row "7b" arrives after "8", and page 2 ("4", "3", "2") stays valid with continuation "2" -> "1".
    // Revalidation reads "7b"/"7"/"5" from "8", then splices page 2 untouched without rereading cursor "5".
    pager.setPageSize(3);
    pager.setMinScore(10);
    pager.setStore(
      scored(
        ["10", 100], ["9", 90], ["8", 80],
        ["7", 70], ["6", 10], ["5", 50],
        ["4", 40], ["3", 30], ["2", 20], ["1", 20],
      ),
    );
    const b = await mountTwoPages(wrapper, pager.opts(["multi-page-splice"]));
    await act(() => b.result.current.fetchNextPage());
    await waitFor(() => expect(b.result.current.data?.pages).toHaveLength(3));
    expect(scoredIds(b.result.current.data!)).toEqual(["10", "9", "8", "7", "6", "5", "4", "3", "2"]);

    pager.setMinScore(20);
    pager.setStore(
      scored(
        ["10", 100], ["9", 90], ["8", 80],
        ["7b", 75], ["7", 70], ["6", 10], ["5", 50],
        ["4", 40], ["3", 30], ["2", 20], ["1", 20],
      ),
    );
    const beforeSplice = pager.cursors.length;
    staleRefocus(qc, ["multi-page-splice"]);
    await waitFor(() => expect(scoredIds(b.result.current.data!)).toEqual(["10", "9", "8", "7b", "7", "5", "4", "3", "2"]));
    // Fetched head and boundary "8"; spliced page 2 without fetching cursor "5".
    expect(pager.cursors.slice(beforeSplice)).toEqual([undefined, "8"]);
    expect(b.result.current.data!.pageParams).toEqual([undefined, "8", "5"]);
    expect(b.result.current.data!.pages.map((p) => p.next_cursor)).toEqual(["8", "5", "2"]);

    // Continuing pagination from the aligned cursor "2" loads "1" with no duplicates.
    await act(() => b.result.current.fetchNextPage());
    await waitFor(() => expect(scoredIds(b.result.current.data!)).toEqual(["10", "9", "8", "7b", "7", "5", "4", "3", "2", "1"]));
    b.unmount();
    qc.clear();
  });

  it("keeps the loaded pages when a boundary response repeats a fetched cursor", async () => {
    const { qc, wrapper } = makePagedClient();
    const pager = makeScoredPager(scored(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6], ["5", 5]), 5, 3);
    const opts = pager.opts(["repeated-boundary"]);
    let repeat = false;
    const mounted = await mountTwoPages<ScoredPage, number>(wrapper, {
      ...opts,
      fetchPage: async (cursor) => {
        const page = await opts.fetchPage(cursor);
        return repeat && cursor ? { ...page, next_cursor: cursor } : page;
      },
    });
    const before = mounted.result.current.data;
    repeat = true;
    pager.setMinScore(6);
    pager.setStore(scored(["10", 10], ["9", 9], ["8", 8], ["7b", 7], ["7a", 7], ["7", 7], ["6", 6], ["5", 5]));
    await act(() => mounted.result.current.refetch());
    await waitFor(() => expect(mounted.result.current.error?.message).toMatch(/repeated.*cursor/i));
    expect(mounted.result.current.data).toBe(before);
    repeat = false;
    await act(() => mounted.result.current.refetch());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["10", "9", "8", "7b", "7a", "7", "6"]));
    mounted.unmount();
    qc.clear();
  });

  it("preserves still-valid rows through a >8-page displaced burst and finishes progressively without Load older (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const initial = scored(["10", 100], ["9", 90], ["8", 80], ["7", 70], ["6", 60], ["5", 50]);
    const pager = makeScoredPager(initial, 50, 3);
    const mounted = await mountTwoPages(wrapper, pager.opts(["burst-cap"]));
    expect(scoredIds(mounted.result.current.data!)).toEqual(["10", "9", "8", "7", "6", "5"]);

    // Expire "5" and inject 27 late rows (9 full pages of 3) after "8", plus older valid "5b"/"5a" below "6".
    const lateIds = Array.from({ length: 27 }, (_, i) => `L${27 - i}`);
    const lateItems: ScoredItem[] = lateIds.map((id, i) => ({ id, score: 79 - i * 0.1 }));
    const cappedExpected = ["10", "9", "8", ...lateIds.slice(0, 24), "7", "6"];
    pager.setMinScore(60);
    pager.setStore([...initial.slice(0, 3), ...lateItems, ...scored(["7", 70], ["6", 60], ["5b", 60], ["5a", 60], ["5", 50])]);

    // Focus #1: strictly bounded to 1 head + 8 boundary fetches (L27..L4), yet row "6" (and "7") stay visible.
    const beforeFirst = pager.cursors.length;
    staleRefocus(qc, ["burst-cap"]);
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toContain("L4"));
    expect(pager.cursors.slice(beforeFirst)).toHaveLength(9);
    expect(scoredIds(mounted.result.current.data!)).toEqual(cappedExpected);
    expect(mounted.result.current.data!.pageParams.at(-1)).toBe("L4");
    expect(mounted.result.current.data!.pages.at(-2)!.next_cursor).toBe("L4");
    expect(mounted.result.current.data!.pages.at(-1)!.next_cursor).toBeNull();

    // Error during Focus #2 leaves Focus #1's data and pending continuation intact.
    pager.setFailCursor("L4");
    staleRefocus(qc, ["burst-cap"]);
    await waitFor(() => expect(mounted.result.current.error?.message).toBe("burst step failed"));
    expect(scoredIds(mounted.result.current.data!)).toEqual(cappedExpected);

    // Focus #2 (no Load older): resumes from "L4" (does not re-fetch "8".."L7"), clears error,
    // reconciles L3..L1 + 7 + 6 + 5b, and aligns final continuation cursor "5b" -> "5a".
    pager.setFailCursor(null);
    const beforeSecond = pager.cursors.length;
    staleRefocus(qc, ["burst-cap"]);
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toContain("L1"));
    expect(mounted.result.current.error).toBeNull();
    expect(pager.cursors.slice(beforeSecond)).toEqual([undefined, "L4", "L1"]);
    expect(scoredIds(mounted.result.current.data!)).toEqual(["10", "9", "8", ...lateIds, "7", "6", "5b"]);
    expect(mounted.result.current.data!.pages.at(-1)!.next_cursor).toBe("5b");
    expect(mounted.result.current.data!.pageParams.slice(-2)).toEqual(["L4", "L1"]);

    // Subsequent normal pagination from aligned cursor "5b" loads "5a" cleanly with no duplicates.
    await act(() => mounted.result.current.fetchNextPage());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["10", "9", "8", ...lateIds, "7", "6", "5b", "5a"]));

    const enterPendingBurst = async () => {
      act(() => {
        qc.setQueryData(["burst-cap"], {
          pages: [
            { items: initial.slice(0, 3), next_cursor: "8" },
            { items: initial.slice(3), next_cursor: "5" },
          ],
          pageParams: [undefined, "8"],
        });
      });
      staleRefocus(qc, ["burst-cap"]);
      await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(cappedExpected));
    };

    // Ordinary resync while a >8-page burst is pending advances from the paused cursor without dropping "6".
    await enterPendingBurst();
    const beforeResync = pager.cursors.length;
    act(() => resync(qc));
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["10", "9", "8", ...lateIds, "7", "6", "5b"]));
    expect(pager.cursors.slice(beforeResync)).toEqual([undefined, "L4", "L1"]);

    // True core replacement while pending is active: even if the restored core shares top IDs ("10".."8"),
    // old burst rows and preserved tail ("7", "6") must never splice onto the replacement dataset.
    await enterPendingBurst();
    pager.setStore(scored(["10", 100], ["9", 90], ["8", 80], ["R1", 75]));
    act(() => resync(qc, true));
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["10", "9", "8", "R1"]));
    expect(mounted.result.current.data!.pages.at(-1)!.next_cursor).toBeNull();
    mounted.unmount();
    qc.clear();
  });

  it("drops stale second-page boundary responses on concurrent updates, pagination errors, and failures (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    let minId = 1;
    let failOlder = true;
    let releaseStep2: ((p: P) => void) | undefined;
    let rejectStep2: ((err: Error) => void) | undefined;
    const fetchPage = (cursor: string | undefined): Promise<P> => {
      if (!cursor) return Promise.resolve(page(["6", "5"], "c5"));
      if (cursor === "c5" && minId === 1) return Promise.resolve(page(["4", "1"], "c1"));
      if (cursor === "c1") return failOlder ? Promise.reject(new Error("older load failed")) : Promise.resolve(page(["0"], null));
      if (cursor === "c5") return Promise.resolve(page(["4.2", "4.1"], "c4.1"));
      return new Promise<P>((resolve, reject) => {
        releaseStep2 = resolve;
        rejectStep2 = reject;
      });
    };
    const { result, unmount } = await mountTwoPages(wrapper, {
      queryKey: ["boundary-step2-race"],
      fetchPage,
      rowKey: byId,
      snapshot: () => minId,
      keep: (m) => (r) => Number(r.id) >= m,
    });

    // 1. Concurrent Load-older error while boundary continuation page 2 ("c4a") is in flight:
    // settling step 2 must not commit partial step 1 or clear the pagination error.
    minId = 2;
    staleRefocus(qc, ["boundary-step2-race"]);
    await waitFor(() => expect(releaseStep2).toBeDefined());
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.isFetchNextPageError).toBe(true));
    await act(async () => releaseStep2?.(page(["4"], null)));
    expect(rows(result.current.data!)).toEqual(["6", "5", "4", "1"]);
    expect(result.current.error?.message).toBe("older load failed");

    // 2. Network failure on boundary continuation page 2 leaves the cache atomic and surfaces error.
    failOlder = false;
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.isFetchNextPageError).toBe(false));
    act(() => {
      qc.setQueryData(["boundary-step2-race"], {
        pages: [page(["6", "5"], "c5"), page(["4", "1"], "c1")],
        pageParams: [undefined, "c5"],
      });
    });
    releaseStep2 = undefined;
    rejectStep2 = undefined;
    staleRefocus(qc, ["boundary-step2-race"]);
    await waitFor(() => expect(rejectStep2).toBeDefined());
    await act(async () => rejectStep2?.(new Error("step2 unavailable")));
    await waitFor(() => expect(result.current.error?.message).toBe("step2 unavailable"));
    expect(rows(result.current.data!)).toEqual(["6", "5", "4", "1"]);

    // 3. Same-millisecond cache update while boundary continuation page 2 is pending drops step 2.
    releaseStep2 = undefined;
    staleRefocus(qc, ["boundary-step2-race"]);
    await waitFor(() => expect(releaseStep2).toBeDefined());
    const cachedQuery = qc.getQueryCache().get(hashKey(["boundary-step2-race"]))!;
    const prevAt = cachedQuery.state.dataUpdatedAt;
    act(() => {
      qc.setQueryData(["boundary-step2-race"], data(page(["99", "98"], null)), { updatedAt: prevAt });
    });
    await act(async () => releaseStep2?.(page(["4"], null)));
    expect(rows(qc.getQueryData(["boundary-step2-race"])!)).toEqual(["99", "98"]);
    unmount();
    qc.clear();
  });

});
