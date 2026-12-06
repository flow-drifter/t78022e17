// A paged list joins a fresh first page to the pages loaded (withHead), and past its first page
// still shows new rows, reading only its first page.
import { describe, expect, it } from "vitest";
import type * as React from "react";
import { act, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager, hashKey, QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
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
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
    const signals: AbortSignal[] = [];
    const fetchPage = (cursor: string | undefined, signal: AbortSignal): Promise<P> => {
      if (cursor) return Promise.resolve(page(["1"], null));
      signals.push(signal);
      return signals.length === 1 ? Promise.resolve(page(["2"], "c1")) : new Promise<P>(() => undefined);
    };
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    const { result, unmount } = renderHook(() => usePagedList({ queryKey: ["list"], fetchPage, rowKey: byId }), { wrapper });
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(1));
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(2));
    act(() => void qc.invalidateQueries({ queryKey: ["list"], refetchType: "none" }));
    refocus();
    expect(signals).toHaveLength(2);
    expect(signals[1]!.aborted).toBe(false);
    unmount();
    expect(signals[1]!.aborted).toBe(true);
    qc.clear();
  });

  it("drops a pending boundary response if the query was cleared or updated in the same millisecond (usePagedList)", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
    let minId = 1;
    let releaseBoundary: ((p: P) => void) | undefined;
    const fetchPage = (cursor: string | undefined): Promise<P> => {
      if (!cursor) return Promise.resolve(minId === 1 ? page(["4", "3"], "c3") : page(["5", "4"], "c4"));
      if (cursor === "c3" && minId === 1) return Promise.resolve(page(["2", "1"], "c1"));
      return new Promise<P>((resolve) => {
        releaseBoundary = resolve;
      });
    };
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    const { result, unmount } = renderHook(
      () => usePagedList({ queryKey: ["bounded"], fetchPage, rowKey: byId, snapshot: () => minId, keep: (m) => (r) => Number(r.id) >= m }),
      { wrapper },
    );
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(1));
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(2));

    // Trigger a boundary revalidation that waits on releaseBoundary, then commit newer data at the
    // exact same millisecond (same dataUpdatedAt, higher dataUpdateCount).
    minId = 2;
    act(() => void qc.invalidateQueries({ queryKey: ["bounded"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(releaseBoundary).toBeDefined());
    const cachedQuery = qc.getQueryCache().get(hashKey(["bounded"]))!;
    const prevAt = cachedQuery.state.dataUpdatedAt;
    const prevCount = cachedQuery.state.dataUpdateCount;
    act(() => {
      qc.setQueryData(["bounded"], data(page(["99", "98"], null)), { updatedAt: prevAt });
    });
    expect(cachedQuery.state.dataUpdatedAt).toBe(prevAt);
    expect(cachedQuery.state.dataUpdateCount).toBe(prevCount + 1);
    await act(async () => {
      releaseBoundary?.(page(["2"], null));
    });
    expect(rows(qc.getQueryData(["bounded"])!)).toEqual(["99", "98"]);

    // Now test eviction/clear: start another pending boundary read, clear the cache, then resolve it.
    releaseBoundary = undefined;
    minId = 1;
    act(() => {
      qc.setQueryData(["bounded"], data(page(["4", "3"], "c3"), page(["2", "1"], "c1")));
    });
    minId = 2;
    act(() => void qc.invalidateQueries({ queryKey: ["bounded"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(releaseBoundary).toBeDefined());
    act(() => {
      qc.clear();
    });
    await act(async () => {
      releaseBoundary?.(page(["2"], null));
    });
    expect(qc.getQueryCache().findAll({ queryKey: ["bounded"] })).toHaveLength(0);
    unmount();
  });

  it("lets non-bounded lists (such as active allows) replace a collapsed single page so removed rows disappear", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
    let phase = 0;
    const fetchPage = (cursor: string | undefined): Promise<P> => {
      if (cursor) return Promise.resolve(page(["3", "2", "1"], "c1"));
      if (phase === 0) return Promise.resolve(page(["5", "4"], "c4"));
      // Phase 1: "4" and "3" expired; head reaches into page 2 ("2") and collapses to 1 page with rest ["1"].
      if (phase === 1) return Promise.resolve(page(["6", "5", "2"], "after-2"));
      // Phase 2: "1" also expired on core, while "7" arrived; a single-page refetch must replace page 0 cleanly.
      return Promise.resolve(page(["7", "6", "5"], "after-5"));
    };
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    const { result, unmount } = renderHook(() => usePagedList({ queryKey: ["allows"], fetchPage, rowKey: byId }), { wrapper });
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(1));
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(2));

    phase = 1;
    act(() => void qc.invalidateQueries({ queryKey: ["allows"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(rows(result.current.data!)).toEqual(["6", "5", "2", "1"]));
    expect(result.current.data!.pages).toHaveLength(1);

    phase = 2;
    act(() => void qc.invalidateQueries({ queryKey: ["allows"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(rows(result.current.data!)).toEqual(["7", "6", "5"]));
    unmount();
    qc.clear();
  });

  it("preserves a newer pagination error when a pending head or boundary refresh settles (usePagedList)", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
    let minId = 1;
    let failOlder = true;
    let releaseBoundary: ((p: P) => void) | undefined;
    let rejectHead: ((err: Error) => void) | undefined;
    const fetchPage = (cursor: string | undefined): Promise<P> => {
      if (!cursor) {
        if (minId === 3) {
          return new Promise<P>((_, reject) => {
            rejectHead = reject;
          });
        }
        return Promise.resolve(minId === 1 ? page(["4", "3"], "c3") : page(["5", "4"], "c4"));
      }
      if (cursor === "c3" && minId === 1) return Promise.resolve(page(["2", "1"], "c1"));
      if (cursor === "c1") {
        return failOlder ? Promise.reject(new Error("older page unavailable")) : Promise.resolve(page(["0"], null));
      }
      return new Promise<P>((resolve) => {
        releaseBoundary = resolve;
      });
    };
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    const { result, unmount } = renderHook(
      () => usePagedList({ queryKey: ["bounded-err"], fetchPage, rowKey: byId, snapshot: () => minId, keep: (m) => (r) => Number(r.id) >= m }),
      { wrapper },
    );
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(1));
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(2));

    // Start a boundary revalidation that pauses while in flight.
    minId = 2;
    act(() => void qc.invalidateQueries({ queryKey: ["bounded-err"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(releaseBoundary).toBeDefined());

    // While the boundary read is pending, user-initiated Load older fails (errorUpdateCount advances
    // while dataUpdatedAt and dataUpdateCount stay unchanged).
    const cachedQuery = qc.getQueryCache().get(hashKey(["bounded-err"]))!;
    const prevAt = cachedQuery.state.dataUpdatedAt;
    const prevCount = cachedQuery.state.dataUpdateCount;
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.isFetchNextPageError).toBe(true));
    expect(result.current.error?.message).toBe("older page unavailable");
    expect(cachedQuery.state.dataUpdatedAt).toBe(prevAt);
    expect(cachedQuery.state.dataUpdateCount).toBe(prevCount);
    expect(cachedQuery.state.errorUpdateCount).toBe(1);

    // Settling the older boundary response must not overwrite data or clear the pagination error.
    await act(async () => {
      releaseBoundary?.(page(["2"], null));
    });
    expect(rows(result.current.data!)).toEqual(["4", "3", "2", "1"]);
    expect(result.current.isFetchNextPageError).toBe(true);
    expect(result.current.error?.message).toBe("older page unavailable");

    // A pending head rejection that settles after another pagination error also leaves the pagination error intact.
    minId = 3;
    act(() => void qc.invalidateQueries({ queryKey: ["bounded-err"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(rejectHead).toBeDefined());
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(cachedQuery.state.errorUpdateCount).toBe(2));
    await act(async () => {
      rejectHead?.(new Error("head refresh failed"));
    });
    expect(result.current.isFetchNextPageError).toBe(true);
    expect(result.current.error?.message).toBe("older page unavailable");

    // Retrying Load older still reads only that older page and clears the pagination error.
    failOlder = false;
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(rows(result.current.data!)).toEqual(["4", "3", "2", "1", "0"]));
    expect(result.current.error).toBeNull();
    expect(result.current.isFetchNextPageError).toBe(false);
    unmount();
    qc.clear();
  });

  it("preserves terminal-tail tracking across changed-head and same-head reconnects, error/retry, and isolates eviction, keys, and unbounded lists (usePagedList)", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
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
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;

    const { result, unmount } = renderHook(
      () =>
        usePagedList({
          queryKey: ["bounded-tail", "a"],
          fetchPage,
          rowKey: (r) => r.id,
          snapshot: () => minScore,
          keep: (m) => (r) => r.score >= m,
        }),
      { wrapper },
    );
    await waitFor(() => expect(ids(result.current.data!)).toEqual(["6", "5"]));
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(ids(result.current.data!)).toEqual(["6", "5", "4", "3"]));

    // Prune "3" (score 30 < 40) to enter terminal-tail tracking on this Query instance.
    minScore = 40;
    act(() => void qc.invalidateQueries({ queryKey: ["bounded-tail", "a"], refetchType: "none" }));
    refocus();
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
    act(() => void qc.invalidateQueries({ queryKey: ["bounded-tail", "a"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(result.current.data!.pages.at(-1)!.next_cursor).toBe("4"));

    // Normal pagination while next_cursor "4" is active: refocus reads only head (no extra boundary fetch).
    const beforeNormal = seenCursors.length;
    act(() => void qc.invalidateQueries({ queryKey: ["bounded-tail", "a"], refetchType: "none" }));
    refocus();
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
    act(() => void qc.invalidateQueries({ queryKey: ["bounded-tail", "a"], refetchType: "none" }));
    refocus();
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

    // 4. Key isolation: a sibling bounded query key that never pruned does not inherit tail tracking.
    store = [item("6", 60), item("5", 50), item("4", 40)];
    minScore = 30;
    const sibling = renderHook(
      () =>
        usePagedList({
          queryKey: ["bounded-tail", "b"],
          fetchPage,
          rowKey: (r) => r.id,
          snapshot: () => minScore,
          keep: (m) => (r) => r.score >= m,
        }),
      { wrapper },
    );
    await waitFor(() => expect(ids(sibling.result.current.data!)).toEqual(["6", "5"]));
    await act(() => sibling.result.current.fetchNextPage());
    await waitFor(() => expect(ids(sibling.result.current.data!)).toEqual(["6", "5", "4"]));
    const beforeSibling = seenCursors.length;
    act(() => void qc.invalidateQueries({ queryKey: ["bounded-tail", "b"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(seenCursors.length).toBeGreaterThan(beforeSibling));
    expect(seenCursors.slice(beforeSibling)).toEqual([undefined]);
    sibling.unmount();

    // 5. Eviction isolation: removing key "a" drops its Query instance's tail tracking cleanly.
    act(() => qc.removeQueries({ queryKey: ["bounded-tail", "a"] }));
    const freshA = renderHook(
      () =>
        usePagedList({
          queryKey: ["bounded-tail", "a"],
          fetchPage,
          rowKey: (r) => r.id,
          snapshot: () => minScore,
          keep: (m) => (r) => r.score >= m,
        }),
      { wrapper },
    );
    await waitFor(() => expect(ids(freshA.result.current.data!)).toEqual(["6", "5"]));
    await act(() => freshA.result.current.fetchNextPage());
    await waitFor(() => expect(ids(freshA.result.current.data!)).toEqual(["6", "5", "4"]));
    const beforeFreshA = seenCursors.length;
    act(() => void qc.invalidateQueries({ queryKey: ["bounded-tail", "a"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(seenCursors.length).toBeGreaterThan(beforeFreshA));
    expect(seenCursors.slice(beforeFreshA)).toEqual([undefined]);
    freshA.unmount();

    // 6. Ordinary unbounded list never enters tail tracking and reads only head past page 1.
    const unbounded = renderHook(
      () => usePagedList({ queryKey: ["unbounded-list"], fetchPage, rowKey: (r) => r.id }),
      { wrapper },
    );
    await waitFor(() => expect(ids(unbounded.result.current.data!)).toEqual(["6", "5"]));
    await act(() => unbounded.result.current.fetchNextPage());
    await waitFor(() => expect(ids(unbounded.result.current.data!)).toEqual(["6", "5", "4"]));
    const beforeUnbounded = seenCursors.length;
    act(() => void qc.invalidateQueries({ queryKey: ["unbounded-list"], refetchType: "none" }));
    refocus();
    await waitFor(() => expect(seenCursors.length).toBeGreaterThan(beforeUnbounded));
    expect(seenCursors.slice(beforeUnbounded)).toEqual([undefined]);
    unbounded.unmount();
    qc.clear();
  });

});
