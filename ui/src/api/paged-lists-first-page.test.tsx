// A paged list joins a fresh first page to the pages loaded (withHead), and past its first page
// still shows new rows, reading only its first page.
import { describe, expect, it } from "vitest";
import type * as React from "react";
import { act, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager, hashKey, onlineManager, QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { toApiError } from "@/api/errors";
import { session } from "@/api/session";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";
import { prunePages, qk, useAlerts, useIdentity, usePagedList, useSettings, withHead } from "@/api/queries";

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
  let failAll: string | null = null;
  let holdCursor: string | null = null;
  let releaseHeld: (() => void) | undefined;
  let heldSignal: AbortSignal | undefined;
  const cursors: (string | undefined)[] = [];
  const fetchPage = async (cursor: string | undefined, signal?: AbortSignal): Promise<ScoredPage> => {
    cursors.push(cursor);
    if (failAll) throw new Error(failAll);
    if (failCursor && cursor === failCursor) throw new Error("burst step failed");
    const valid = store.filter((r) => r.score >= minScore);
    const start = cursor ? valid.findIndex((r) => r.id === cursor) + 1 : 0;
    const slice = valid.slice(start, start + pageSize);
    if (holdCursor !== null && holdCursor === (cursor ?? "HEAD")) {
      holdCursor = null;
      heldSignal = signal;
      await new Promise<void>((resolve) => {
        releaseHeld = resolve;
      });
    }
    const hasMore = start + pageSize < valid.length;
    return { items: slice, next_cursor: hasMore ? slice.at(-1)!.id : null };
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
    setFailAll: (msg: string | null) => {
      failAll = msg;
    },
    hold: (cursor: string) => {
      holdCursor = cursor;
      releaseHeld = undefined;
      heldSignal = undefined;
    },
    release: () => releaseHeld?.(),
    signal: () => heldSignal,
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
  it("reports a failed next page to a sibling that mounts during reconnect", async () => {
    const { qc, wrapper } = makePagedClient();
    let holdHead = false;
    let releaseHead: (() => void) | undefined;
    let expire: (() => void) | undefined;
    const opts = {
      queryKey: ["logs", "sibling-expiry"],
      rowKey: byId,
      keep: () => () => true,
      fetchPage: async (cursor: string | undefined) => {
        if (cursor === undefined) {
          if (holdHead) await new Promise<void>((resolve) => { releaseHead = resolve; });
          return page(["10", "9"], "9");
        }
        if (cursor === "9") return page(["8", "7"], "7");
        await new Promise<void>((resolve) => { expire = resolve; });
        throw toApiError(new Response("", { status: 401 }), { error: { code: "session_expired", message: "session expired" } });
      },
    };
    const first = await mountTwoPages(wrapper, opts);
    holdHead = true;
    await act(async () => { resync(qc); });
    act(() => { void first.result.current.fetchNextPage(); });
    await waitFor(() => expect(expire).toBeDefined());
    const second = renderHook(() => usePagedList(opts), { wrapper });
    try {
      await act(async () => expire?.());
      await waitFor(() => expect(session.get()).toBe("expired"));
      expect(second.result.current.error?.message).toBe("session expired");
    } finally {
      first.unmount();
      second.unmount();
      await act(async () => releaseHead?.());
      qc.clear();
      session.set("ok");
    }
  });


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

    // Ordinary resync while a >8-page burst is pending authoritatively revalidates up to 8 pages
    // without dropping "6", then the next refresh resumes from "L4" to finish without Load older.
    await enterPendingBurst();
    const beforeResync = pager.cursors.length;
    act(() => resync(qc));
    await waitFor(() => expect(pager.cursors).toHaveLength(beforeResync + 9));
    expect(scoredIds(mounted.result.current.data!)).toEqual(cappedExpected);
    const beforeResume = pager.cursors.length;
    staleRefocus(qc, ["burst-cap"]);
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["10", "9", "8", ...lateIds, "7", "6", "5b"]));
    expect(pager.cursors.slice(beforeResume)).toEqual([undefined, "L4", "L1"]);

    // True core replacement while pending is active: even if the restored core shares top IDs ("10".."8"),
    // old burst rows and preserved tail ("7", "6") must never splice onto the replacement dataset,
    // and Load older cleanly loads the replacement's next page once the fence lifts.
    await enterPendingBurst();
    pager.setStore(scored(["10", 100], ["9", 90], ["8", 80], ["R1", 75]));
    act(() => resync(qc, true));
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["10", "9", "8"]));
    expect(mounted.result.current.data!.pages.at(-1)!.next_cursor).toBe("8");
    await act(() => mounted.result.current.fetchNextPage());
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

  it("fences replacement retries against splicing old rows behind shared head IDs (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const key = ["replacement-fence"];
    const pager = makeScoredPager(scored(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6]), 0, 2);
    const mounted = await mountTwoPages(wrapper, pager.opts(key));
    pager.setStore(scored(["11", 11], ["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6]));
    await act(() => mounted.result.current.refetch());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["11", "10", "9", "8", "7"]));

    // Replacement shares top IDs (11, 10) and fails on its first read: fence blocks pagination and head-merge.
    pager.setStore(scored(["11", 11], ["10", 10], ["4", 4], ["3", 3], ["2", 2]));
    pager.setFailAll("replacement unavailable");
    act(() => resync(qc, true));
    await waitFor(() => expect(mounted.result.current.error?.message).toBe("replacement unavailable"));
    expect(mounted.result.current.hasNextPage).toBe(false);

    // Retry commits only the replacement first page (no old 9, 8, 7), then lifts the fence for Load older.
    pager.setFailAll(null);
    await act(() => mounted.result.current.refetch());
    await waitFor(() => expect(mounted.result.current.error).toBeNull());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["11", "10"]));
    expect(mounted.result.current.hasNextPage).toBe(true);
    await act(() => mounted.result.current.fetchNextPage());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["11", "10", "4", "3"]));

    // Inactive replacement fence: replacement while unmounted also resets cleanly on remount.
    mounted.unmount();
    pager.setStore(scored(["11", 11], ["10", 10], ["1", 1]));
    act(() => resync(qc, true));
    const remounted = renderHook(() => usePagedList(pager.opts(key)), { wrapper });
    await waitFor(() => expect(scoredIds(remounted.result.current.data!)).toEqual(["11", "10"]));
    await act(() => remounted.result.current.fetchNextPage());
    await waitFor(() => expect(scoredIds(remounted.result.current.data!)).toEqual(["11", "10", "1"]));
    remounted.unmount();
    qc.clear();
  });

  it("authoritatively revalidates loaded range on ordinary resync, cancelling active pagination and bounding >8 pages (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const key = ["authoritative-resync"];
    const pager = makeScoredPager(scored(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6], ["5", 5]), 0, 2);
    const mounted = await mountTwoPages(wrapper, pager.opts(key));
    pager.setStore(scored(["11", 11], ["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6], ["5", 5]));
    await act(() => mounted.result.current.refetch());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["11", "10", "9", "8", "7"]));

    // Hold active pagination on "7", inject missed interior row 8.5 + head 12, and trigger ordinary resync.
    pager.hold("7");
    let nextReq: Promise<unknown> | undefined;
    act(() => {
      nextReq = mounted.result.current.fetchNextPage();
    });
    await waitFor(() => expect(pager.signal()).toBeDefined());
    pager.setStore(scored(["12", 12], ["11", 11], ["10", 10], ["9", 9], ["8.5", 8.5], ["8", 8], ["7", 7], ["6", 6], ["5", 5]));
    act(() => resync(qc));
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["12", "11", "10", "9", "8.5", "8", "7", "6"]));
    expect(pager.signal()?.aborted).toBe(true);
    const afterResync = scoredIds(mounted.result.current.data!);
    await act(async () => {
      pager.release();
      await nextReq;
    });
    expect(scoredIds(mounted.result.current.data!)).toEqual(afterResync);
    mounted.unmount();

    // >8-page loaded range: ordinary resync caps at 1 head + 8 pages while setting authoritative pending,
    // catching interior missed rows on both the first pass and the resumed pass.
    const deepKey = ["authoritative-deep"];
    const baseDeep = Array.from({ length: 22 }, (_, i) => [`d${22 - i}`, 22 - i] as [string, number]);
    const deepPager = makeScoredPager(scored(...baseDeep), 0, 2);
    const deep = renderHook(() => usePagedList(deepPager.opts(deepKey)), { wrapper });
    await waitFor(() => expect(deep.result.current.data?.pages).toHaveLength(1));
    for (let p = 1; p < 10; p++) {
      await act(() => deep.result.current.fetchNextPage());
      await waitFor(() => expect(deep.result.current.data?.pages).toHaveLength(p + 1));
    }
    const withMissed = [...baseDeep];
    withMissed.splice(6, 0, ["miss-early", 16.5]);
    withMissed.splice(20, 0, ["miss-deep", 3.5]);
    deepPager.setStore(scored(...withMissed));
    const beforeDeep = deepPager.cursors.length;
    act(() => resync(qc));
    await waitFor(() => expect(deepPager.cursors).toHaveLength(beforeDeep + 9));
    await waitFor(() => expect(scoredIds(deep.result.current.data!)).toContain("miss-early"));
    expect(scoredIds(deep.result.current.data!)).toContain("d3");
    await act(() => deep.result.current.refetch());
    await waitFor(() => expect(scoredIds(deep.result.current.data!)).toContain("miss-deep"));
    deep.unmount();
    qc.clear();
  });

  it("bridges disjoint new head pages during pending capped bursts and prunes expired leading/trailing rows (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const initial = scored(["100", 100], ["99", 99], ["98", 98], ["40", 40], ["30", 30], ["10", 10]);
    const late: ScoredItem[] = Array.from({ length: 27 }, (_, i) => ({ id: `b${27 - i}`, score: 97 - i }));
    const lateIds = late.map((r) => r.id);

    const mountCapped = async (key: readonly unknown[]) => {
      const pager = makeScoredPager(initial, 0, 3);
      const mounted = await mountTwoPages(wrapper, pager.opts(key));
      pager.setStore([...initial.slice(0, 3), ...late, ...scored(["40", 40], ["30", 30], ["29", 29], ["28", 28], ["10", 10])]);
      pager.setMinScore(28);
      await act(() => mounted.result.current.refetch());
      await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["100", "99", "98", ...lateIds.slice(0, 24), "40", "30"]));
      return { pager, mounted };
    };

    // 1. Disjoint full new head page (3 newer rows) bridges to cached history and finishes pending burst.
    const { pager: p1, mounted: m1 } = await mountCapped(["disjoint-3"]);
    p1.setStore([...scored(["103", 103], ["102", 102], ["101", 101]), ...initial.slice(0, 3), ...late, ...scored(["40", 40], ["30", 30], ["29", 29], ["28", 28], ["10", 10])]);
    await act(() => m1.result.current.refetch());
    await waitFor(() => expect(scoredIds(m1.result.current.data!)).toEqual(["103", "102", "101", "100", "99", "98", ...lateIds, "40", "30", "29"]));
    m1.unmount();

    // 2. >8 disjoint new head pages cap cleanly within the 8-step budget and finish on the next refresh.
    const { pager: p2, mounted: m2 } = await mountCapped(["disjoint-27"]);
    const headBurst = Array.from({ length: 27 }, (_, i) => ({ id: `h${27 - i}`, score: 200 - i }));
    p2.setStore([...headBurst, ...initial.slice(0, 3), ...late, ...scored(["40", 40], ["30", 30], ["29", 29], ["28", 28], ["10", 10])]);
    const beforeBurst = p2.cursors.length;
    await act(() => m2.result.current.refetch());
    await waitFor(() => expect(p2.cursors.length - beforeBurst).toBe(9));
    await waitFor(() => expect(scoredIds(m2.result.current.data!)).toContain("h27"));
    expect(scoredIds(m2.result.current.data!)).toContain("30");
    await act(() => m2.result.current.refetch());
    await waitFor(() => expect(scoredIds(m2.result.current.data!)).toContain("h1"));
    expect(scoredIds(m2.result.current.data!)).toContain("100");
    m2.unmount();

    // 3. Pruning leading expired page and trailing rows while burst continuation is pending.
    const { pager: p3, mounted: m3 } = await mountCapped(["prune-pending"]);
    p3.setMinScore(90);
    await act(() => m3.result.current.refetch());
    await waitFor(() =>
      expect(scoredIds(m3.result.current.data!)).toEqual(["100", "99", "98", "b27", "b26", "b25", "b24", "b23", "b22", "b21", "b20"]),
    );
    expect(m3.result.current.data!.pages.at(-1)!.next_cursor).toBeNull();
    p3.setMinScore(110);
    await act(() => m3.result.current.refetch());
    await waitFor(() => expect(scoredIds(m3.result.current.data!)).toEqual([]));
    m3.unmount();
    qc.clear();
  });

  it("drops cached history past the final row when a disjoint head bridges to a terminal page", async () => {
    const { wrapper } = makePagedClient();
    const pager = makeScoredPager(scored(["4", 4], ["3", 3], ["2", 2], ["1", 1]), 0, 2);
    const mounted = await mountTwoPages(wrapper, pager.opts(["terminal-bridge"]));
    pager.setStore(scored(["6", 6], ["5", 5], ["4", 4]));
    await act(() => mounted.result.current.refetch());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toEqual(["6", "5", "4"]));
    expect(mounted.result.current.hasNextPage).toBe(false);
  });

  it("preserves collapsed depth across mount/reconnect/sibling observers and recovers aborted unmount resyncs (usePagedList)", async ({
    onTestFinished,
  }) => {
    onTestFinished(() => onlineManager.setOnline(true));
    const { qc, wrapper } = makePagedClient();
    const key = ["lifecycle-collapsed"];
    let records = scored(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6]);
    const pager = makeScoredPager(records, 0, 2);
    const addHead = (score: number) => {
      records = [{ id: String(score), score }, ...records];
      pager.setStore(records);
    };
    const m1 = await mountTwoPages(wrapper, pager.opts(key));
    addHead(11);
    pager.setMinScore(9);
    await act(() => m1.result.current.refetch());
    await waitFor(() => expect(m1.result.current.data!.pages).toHaveLength(1));
    expect(scoredIds(m1.result.current.data!)).toEqual(["11", "10", "9"]);

    // 1. Second observer mounting on a stale collapsed query preserves merged depth and shares in-flight reads.
    addHead(12);
    act(() => void qc.invalidateQueries({ queryKey: key, refetchType: "none" }));
    const m2 = renderHook(() => usePagedList(pager.opts(key)), { wrapper });
    await waitFor(() => expect(scoredIds(m2.result.current.data!)).toEqual(["12", "11", "10", "9"]));

    // 2. Browser network reconnect preserves merged depth prior to WebSocket resync.
    addHead(13);
    act(() => void qc.invalidateQueries({ queryKey: key, refetchType: "none" }));
    act(() => {
      onlineManager.setOnline(false);
      onlineManager.setOnline(true);
    });
    await waitFor(() => expect(scoredIds(m1.result.current.data!)).toEqual(["13", "12", "11", "10", "9"]));

    // 3. Unmounting one sibling while resync is in flight keeps the read alive for the remaining observer.
    addHead(14);
    pager.hold("HEAD");
    act(() => resync(qc));
    await waitFor(() => expect(pager.signal()).toBeDefined());
    m2.unmount();
    expect(pager.signal()?.aborted).toBe(false);
    await act(async () => pager.release());
    await waitFor(() => expect(scoredIds(m1.result.current.data!)).toEqual(["14", "13", "12", "11", "10", "9"]));

    // 4. Unmounting the last observer while resync is in flight aborts it and leaves cache stale+pending,
    // so immediate remount authoritatively fetches the missed row (15).
    addHead(15);
    pager.hold("HEAD");
    act(() => resync(qc));
    await waitFor(() => expect(pager.signal()).toBeDefined());
    m1.unmount();
    expect(pager.signal()?.aborted).toBe(true);
    await act(async () => pager.release());
    const m3 = renderHook(() => usePagedList(pager.opts(key)), { wrapper });
    await waitFor(() => expect(scoredIds(m3.result.current.data!)).toEqual(["15", "14", "13", "12", "11", "10", "9"]));
    m3.unmount();
    qc.clear();
  });

  it("keeps replacement fence and pending resync across pagination/no-op Load older and cancel-revert remounts (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const base = Array.from({ length: 10 }, (_, i) => [String(10 - i), 10 - i] as [string, number]);

    // 1. Completing fetchNextPage() while authoritative resync is held must not clear pending resync.
    const p1 = makeScoredPager(scored(...base), 0, 2);
    const m1 = await mountTwoPages(wrapper, p1.opts(["resync-vs-next"]));
    p1.setStore(scored(...[["11", 11], ...base.slice(0, 2), ["8.5", 8.5], ...base.slice(2)] as [string, number][]));
    p1.hold("HEAD");
    act(() => resync(qc));
    await waitFor(() => expect(p1.signal()).toBeDefined());
    await act(() => m1.result.current.fetchNextPage());
    await act(async () => p1.release());
    await act(() => m1.result.current.refetch());
    await waitFor(() => expect(scoredIds(m1.result.current.data!)).toContain("8.5"));
    m1.unmount();

    // 2. Unmounting after cancel({revert}) of active pagination and immediately remounting still recovers 8.5.
    const p2 = makeScoredPager(scored(...base), 0, 2);
    const m2 = await mountTwoPages(wrapper, p2.opts(["cancel-revert-remount"]));
    p2.hold("7");
    act(() => {
      void m2.result.current.fetchNextPage();
    });
    await waitFor(() => expect(p2.signal()).toBeDefined());
    const pageSig = p2.signal()!;
    const releasePage = p2.release;
    p2.setStore(scored(...[["11", 11], ...base.slice(0, 2), ["8.5", 8.5], ...base.slice(2)] as [string, number][]));
    p2.hold("HEAD");
    act(() => resync(qc));
    await waitFor(() => expect(p2.signal()).toBeDefined());
    expect(pageSig.aborted).toBe(true);
    const headSig = p2.signal()!;
    m2.unmount();
    expect(headSig.aborted).toBe(true);
    await act(async () => {
      p2.release();
      releasePage();
    });
    const m2b = renderHook(() => usePagedList(p2.opts(["cancel-revert-remount"])), { wrapper });
    await waitFor(() => expect(scoredIds(m2b.result.current.data!)).toContain("8.5"));
    m2b.unmount();

    // 3. A pre-captured Load older invoked during resync(qc, true) is ignored while old rows stay discarded and the replacement read completes cleanly.
    const p3 = makeScoredPager(scored(...base), 0, 2);
    const m3 = await mountTwoPages(wrapper, p3.opts(["stale-load-fence"]));
    const preCapturedLoad = m3.result.current.fetchNextPage;
    p3.setStore(scored(["10", 10], ["9", 9], ["3", 3], ["2", 2], ["1", 1]));
    p3.hold("HEAD");
    let blockedResult: Awaited<ReturnType<typeof preCapturedLoad>> | undefined;
    await act(async () => {
      resync(qc, true);
      blockedResult = await preCapturedLoad();
    });
    expect(blockedResult?.data).toBeUndefined();
    expect(blockedResult?.hasNextPage).toBe(false);
    expect(blockedResult?.isSuccess).toBe(false);
    expect(blockedResult?.isPending).toBe(true);
    expect(blockedResult?.status).toBe("pending");
    expect(qc.getQueryData(["stale-load-fence"])).toBeUndefined();
    await waitFor(() => expect(m3.result.current.data).toBeUndefined());
    expect(m3.result.current.hasNextPage).toBe(false);
    expect(p3.signal()?.aborted).toBe(false);
    await act(async () => p3.release());
    await waitFor(() => expect(scoredIds(m3.result.current.data!)).toEqual(["10", "9"]));
    expect(m3.result.current.hasNextPage).toBe(true);
    await act(() => m3.result.current.fetchNextPage());
    await waitFor(() => expect(scoredIds(m3.result.current.data!)).toEqual(["10", "9", "3", "2"]));
    m3.unmount();
    qc.clear();
  });

  it("isolates per-query resync guards, freezes shared-read callbacks on filter change, and carries authoritative bursts (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const baseA = Array.from({ length: 10 }, (_, i) => [String(10 - i), 10 - i] as [string, number]);
    const baseB = Array.from({ length: 10 }, (_, i) => [String(30 - i), 30 - i] as [string, number]);

    // 1. A second mounted list does not suppress the first list's delayed post-cancel resync.
    const pa = makeScoredPager(scored(...baseA), 0, 2);
    const pb = makeScoredPager(scored(...baseB), 0, 2);
    const ma = await mountTwoPages(wrapper, pa.opts(["iso-a"]));
    const mb = await mountTwoPages(wrapper, pb.opts(["iso-b"]));
    pa.hold("7");
    act(() => {
      void ma.result.current.fetchNextPage();
    });
    await waitFor(() => expect(pa.signal()).toBeDefined());
    pa.setStore(scored(...[["11", 11], ...baseA.slice(0, 2), ["8.5", 8.5], ...baseA.slice(2)] as [string, number][]));
    act(() => resync(qc));
    await act(async () => pa.release());
    await waitFor(() => expect(scoredIds(ma.result.current.data!)).toContain("8.5"));
    ma.unmount();
    mb.unmount();

    // 2. Re-keying the initiating observer mid-resync keeps the surviving sibling's boundary reads on key "a".
    const pfa = makeScoredPager(scored(...baseA), 0, 2);
    const pfb = makeScoredPager(scored(...baseB), 0, 2);
    const optsFor = (k: "a" | "b") => (k === "a" ? pfa.opts(["filter-a"]) : pfb.opts(["filter-b"]));
    const first = renderHook(({ k }: { k: "a" | "b" }) => usePagedList(optsFor(k)), { initialProps: { k: "a" }, wrapper });
    await waitFor(() => expect(first.result.current.data?.pages).toHaveLength(1));
    await act(() => first.result.current.fetchNextPage());
    await waitFor(() => expect(first.result.current.data?.pages).toHaveLength(2));
    const surviving = renderHook(() => usePagedList(optsFor("a")), { wrapper });
    expect(scoredIds(surviving.result.current.data!)).toEqual(["10", "9", "8", "7"]);
    pfa.setStore(scored(...[["11", 11], ...baseA.slice(0, 2), ["8.5", 8.5], ...baseA.slice(2)] as [string, number][]));
    pfa.hold("HEAD");
    act(() => resync(qc));
    await waitFor(() => expect(pfa.signal()).toBeDefined());
    first.rerender({ k: "b" });
    await waitFor(() => expect(scoredIds(first.result.current.data!)).toEqual(["30", "29"]));
    await act(async () => pfa.release());
    await waitFor(() => expect(scoredIds(surviving.result.current.data!)).toEqual(["11", "10", "9", "8.5", "8", "7"]));
    first.unmount();
    surviving.unmount();

    // 3. Two capped bursts in succession carry authoritative interior recovery to completion within <= 9 calls/pass.
    const deep = Array.from({ length: 100 }, (_, i) => [String(100 - i), 100 - i] as [string, number]);
    const pDeep = makeScoredPager(scored(...deep), 0, 2);
    const mDeep = renderHook(() => usePagedList(pDeep.opts(["two-bursts"])), { wrapper });
    await waitFor(() => expect(mDeep.result.current.data?.pages).toHaveLength(1));
    for (let i = 1; i < 10; i++) {
      await act(() => mDeep.result.current.fetchNextPage());
      await waitFor(() => expect(mDeep.result.current.data?.pages).toHaveLength(i + 1));
    }
    const withMissed = [...deep];
    withMissed.splice(4, 0, ["96.5", 96.5]);
    withMissed.splice(19, 0, ["82.5", 82.5]);
    pDeep.setStore(scored(...withMissed));
    act(() => resync(qc));
    await waitFor(() => expect(scoredIds(mDeep.result.current.data!)).toContain("96.5"));
    expect(scoredIds(mDeep.result.current.data!)).not.toContain("82.5");
    const burst2 = Array.from({ length: 19 }, (_, i) => [String(119 - i), 119 - i] as [string, number]);
    pDeep.setStore(scored(...burst2, ...withMissed));
    for (let i = 0; i < 4; i++) {
      const n = pDeep.cursors.length;
      await act(() => mDeep.result.current.refetch());
      expect(pDeep.cursors.length - n).toBeLessThanOrEqual(9);
    }
    await waitFor(() => expect(scoredIds(mDeep.result.current.data!)).toContain("82.5"));
    expect(scoredIds(mDeep.result.current.data!)).toContain("81");
    mDeep.unmount();
    qc.clear();
  });

  it("retries a failed older page during a full refetch", async () => {
    const { qc, wrapper } = makePagedClient();
    const queryKey = ["retry-older-page"];
    qc.setQueryDefaults(queryKey, { retry: 1, retryDelay: 0 });
    let olderAttempts = 0;
    const mounted = await mountTwoPages<P>(wrapper, {
      queryKey,
      rowKey: byId,
      fetchPage: async (cursor) => {
        if (cursor === undefined) return page(["head"], "older");
        olderAttempts++;
        if (olderAttempts === 2) throw new Error("temporarily unavailable");
        return page([olderAttempts === 1 ? "old" : "updated"], null);
      },
    });
    await act(() => qc.refetchQueries({ queryKey, exact: true }));
    expect(olderAttempts).toBe(3);
    await waitFor(() => expect(rows(mounted.result.current.data!)).toEqual(["head", "updated"]));
    mounted.unmount();
    qc.clear();
  });

  it("rejects repeated server cursors/pages on ordinary fetchNextPage and drops removed older rows on unbounded remount (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();

    // 1. Ordinary Load older rejects a repeated page/cursor before duplicate rows enter the cache.
    const dupHook = renderHook(
      () =>
        usePagedList({
          queryKey: ["dup-fetch-next"],
          rowKey: byId,
          keep: () => () => true,
          fetchPage: () => Promise.resolve(page(["10", "9"], "same")),
        }),
      { wrapper },
    );
    await waitFor(() => expect(dupHook.result.current.hasNextPage).toBe(true));
    await act(() => dupHook.result.current.fetchNextPage());
    await waitFor(() => expect(dupHook.result.current.isFetchNextPageError).toBe(true));
    expect(rows(dupHook.result.current.data!)).toEqual(["10", "9"]);
    dupHook.unmount();

    // 2. Unbounded mutable list drops removed older rows on stale remount via authoritative TanStack refetch.
    const base = Array.from({ length: 10 }, (_, i) => [String(10 - i), 10 - i] as [string, number]);
    const pUnbounded = makeScoredPager(scored(...base), 0, 2);
    const unboundedOpts = { queryKey: ["unbounded-remount"], fetchPage: pUnbounded.opts(["unbounded-remount"]).fetchPage, rowKey: (r: ScoredItem) => r.id };
    const m1 = await mountTwoPages(wrapper, unboundedOpts);
    m1.unmount();
    pUnbounded.setStore(scored(["10", 10], ["9", 9], ["7", 7], ["6", 6], ["5", 5]));
    act(() => void qc.invalidateQueries({ queryKey: ["unbounded-remount"], refetchType: "none" }));
    const m2 = renderHook(() => usePagedList(unboundedOpts), { wrapper });
    await waitFor(() => expect(scoredIds(m2.result.current.data!)).toEqual(["10", "9", "7", "6"]));
    m2.unmount();
    qc.clear();
  });

  it("resumes pending authoritative cursor when Load older + window advance prunes the newly appended page (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const base = Array.from({ length: 26 }, (_, i) => [String(100 - i), 100 - i] as [string, number]);
    const pager = makeScoredPager(scored(...base), 0, 2);
    const mounted = renderHook(() => usePagedList(pager.opts(["capped-load-prune"])), { wrapper });
    await waitFor(() => expect(mounted.result.current.data?.pages).toHaveLength(1));
    for (let i = 1; i < 10; i++) {
      await act(() => mounted.result.current.fetchNextPage());
      await waitFor(() => expect(mounted.result.current.data?.pages).toHaveLength(i + 1));
    }
    expect(scoredIds(mounted.result.current.data!).at(-1)).toBe("81");

    // Inject missed interior rows 96.5 and 82.5; ordinary resync caps at 8 boundary pages (pending "83").
    const withMissed = [...base];
    withMissed.splice(4, 0, ["96.5", 96.5]);
    withMissed.splice(19, 0, ["82.5", 82.5]);
    pager.setStore(scored(...withMissed));
    act(() => resync(qc));
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toContain("96.5"));
    expect(scoredIds(mounted.result.current.data!)).not.toContain("82.5");

    // Load older appends [80, 79] behind the provisional tail [82, 81], then window advances to 80 (pruning 79).
    await act(() => mounted.result.current.fetchNextPage());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toContain("79"));
    pager.setMinScore(80);
    const beforePrune = pager.cursors.length;
    await act(() => mounted.result.current.refetch());
    await waitFor(() => expect(scoredIds(mounted.result.current.data!)).toContain("82.5"));
    expect(pager.cursors.slice(beforePrune)).toEqual([undefined, "84", "82.5", "81"]);
    expect(scoredIds(mounted.result.current.data!)).toContain("80");
    expect(scoredIds(mounted.result.current.data!)).not.toContain("79");
    for (let i = 0; i < 3; i++) {
      await act(() => mounted.result.current.refetch());
    }
    expect(scoredIds(mounted.result.current.data!)).toContain("82.5");
    expect(scoredIds(mounted.result.current.data!)).toContain("80");
    expect(scoredIds(mounted.result.current.data!)).not.toContain("79");
    mounted.unmount();
    qc.clear();
  });

  it("does not fence ordinary app queries on dataset replacement while still fencing inactive paged lists", async () => {
    const { calls } = mockApi();
    const { qc, wrapper } = makePagedClient();
    const identity = renderHook(() => useIdentity(), { wrapper });
    const settings = renderHook(() => useSettings(), { wrapper });
    const alerts = renderHook(() => useAlerts({ state: "open" }), { wrapper });
    await waitFor(() => expect(identity.result.current.isSuccess).toBe(true), T);
    await waitFor(() => expect(settings.result.current.isSuccess).toBe(true), T);
    await waitFor(() => expect(alerts.result.current.isSuccess).toBe(true), T);

    // Also load and unmount a bounded paged list so it is inactive during replacement.
    const pagedKey = ["inactive-replaced-paged"];
    const pager = makeScoredPager(scored(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6]), 0, 2);
    const paged = await mountTwoPages(wrapper, pager.opts(pagedKey));
    paged.unmount();
    pager.setStore(scored(["10", 10], ["9", 9], ["2", 2], ["1", 1]));

    // Dataset replacement refetches active standard and direct-infinite queries once and leaves them valid/fresh.
    const beforeReplace = calls.length;
    act(() => resync(qc, true));
    await waitFor(() => expect(gets(calls.slice(beforeReplace), "/identity")).toHaveLength(1), T);
    await waitFor(() => expect(gets(calls.slice(beforeReplace), "/settings")).toHaveLength(1), T);
    await waitFor(() => expect(gets(calls.slice(beforeReplace), "/alerts")).toHaveLength(1), T);
    await waitFor(() => expect(qc.isFetching()).toBe(0), T);
    expect(qc.getQueryCache().find({ queryKey: qk.identity })?.isStale()).toBe(false);
    expect(qc.getQueryCache().find({ queryKey: qk.settings })?.isStale()).toBe(false);
    expect(qc.getQueryCache().find({ queryKey: qk.alerts({ state: "open" }) })?.isStale()).toBe(false);

    // Fresh remount of ordinary identity/settings and direct-infinite alerts queries must issue zero spurious requests.
    identity.unmount();
    settings.unmount();
    alerts.unmount();
    const beforeRemount = calls.length;
    const identity2 = renderHook(() => useIdentity(), { wrapper });
    const settings2 = renderHook(() => useSettings(), { wrapper });
    const alerts2 = renderHook(() => useAlerts({ state: "open" }), { wrapper });
    await waitFor(() => expect(identity2.result.current.isSuccess).toBe(true), T);
    await waitFor(() => expect(settings2.result.current.isSuccess).toBe(true), T);
    await waitFor(() => expect(alerts2.result.current.isSuccess).toBe(true), T);
    expect(gets(calls.slice(beforeRemount), "/identity")).toHaveLength(0);
    expect(gets(calls.slice(beforeRemount), "/settings")).toHaveLength(0);
    expect(gets(calls.slice(beforeRemount), "/alerts")).toHaveLength(0);

    // Inactive paged list stays fenced and resets cleanly on remount without splicing old rows (8, 7).
    const paged2 = renderHook(() => usePagedList(pager.opts(pagedKey)), { wrapper });
    await waitFor(() => expect(scoredIds(paged2.result.current.data!)).toEqual(["10", "9"]));
    expect(paged2.result.current.hasNextPage).toBe(true);
    await act(() => paged2.result.current.fetchNextPage());
    await waitFor(() => expect(scoredIds(paged2.result.current.data!)).toEqual(["10", "9", "2", "1"]));
    identity2.unmount();
    settings2.unmount();
    alerts2.unmount();
    paged2.unmount();
    qc.clear();
  });

  it.each(["same", "changed"])("refetches a cancelled replacement on remount after a %s cache write", async (write) => {
    const { qc, wrapper } = makePagedClient();
    const key = ["replacement-remount", write];
    const pager = makeScoredPager(scored(["10", 10], ["9", 9], ["8", 8], ["7", 7]), 0, 2);
    const opts = pager.opts(key);
    const first = await mountTwoPages(wrapper, opts);
    pager.setStore(scored(["5", 5], ["4", 4], ["3", 3]));
    pager.hold("HEAD");
    act(() => resync(qc, true));
    await waitFor(() => expect(pager.signal()).toBeDefined());
    const query = qc.getQueryCache().find({ queryKey: key })!;
    const countBeforeWrite = query.state.dataUpdateCount;
    const replacementSafe: InfiniteData<ScoredPage> = {
      pages: [{ items: scored(["6", 6]), next_cursor: null }],
      pageParams: [undefined],
    };
    if (write === "same") {
      act(() => {
        qc.setQueryData<InfiniteData<ScoredPage>>(key, replacementSafe);
      });
      const countAfterSeed = query.state.dataUpdateCount;
      expect(countAfterSeed).toBeGreaterThan(countBeforeWrite);
      act(() => {
        qc.setQueryData<InfiniteData<ScoredPage>>(key, (old) => old);
      });
      expect(query.state.dataUpdateCount).toBeGreaterThan(countAfterSeed);
    } else {
      act(() => {
        qc.setQueryData<InfiniteData<ScoredPage>>(key, replacementSafe);
      });
      expect(query.state.dataUpdateCount).toBeGreaterThan(countBeforeWrite);
    }
    first.unmount();
    expect(pager.signal()?.aborted).toBe(true);
    const next = renderHook(() => usePagedList(opts), { wrapper });
    try {
      await waitFor(() => expect(scoredIds(next.result.current.data!)).toEqual(["5", "4"]));
      expect(next.result.current.hasNextPage).toBe(true);
    } finally {
      await act(async () => pager.release());
      next.unmount();
      qc.clear();
    }
  });

  it("preserves active refetch bookkeeping when setQueryData runs mid-head-read on ordinary and replacement refetches (usePagedList)", async () => {
    const { qc, wrapper } = makePagedClient();
    const base = scored(["10", 10], ["9", 9], ["8", 8], ["7", 7], ["6", 6]);

    // 1. Ordinary multi-page refetch (unbounded): manual setQueryData mid-head-read must not cause page 2 rejection.
    const ordinaryKey = ["setdata-mid-ordinary"];
    const pOrd = makeScoredPager(base, 0, 2);
    const ordOpts = { queryKey: ordinaryKey, fetchPage: pOrd.opts(ordinaryKey).fetchPage, rowKey: (r: ScoredItem) => r.id };
    const mOrd = await mountTwoPages(wrapper, ordOpts);
    pOrd.hold("HEAD");
    act(() => void qc.invalidateQueries({ queryKey: ordinaryKey }));
    await waitFor(() => expect(pOrd.signal()).toBeDefined());
    act(() => {
      qc.setQueryData(ordinaryKey, (old: unknown) => old);
    });
    await act(async () => pOrd.release());
    await waitFor(() => expect(qc.isFetching({ queryKey: ordinaryKey })).toBe(0));
    expect(mOrd.result.current.error).toBeNull();
    expect(scoredIds(mOrd.result.current.data!)).toEqual(["10", "9", "8", "7"]);
    mOrd.unmount();

    // 2. Replacement refetch (bounded): manual setQueryData mid-head-read must still lift fence, leave data fresh, and enable Load older.
    const repKey = ["setdata-mid-replacement"];
    const pRep = makeScoredPager(base, 0, 2);
    const mRep = await mountTwoPages(wrapper, pRep.opts(repKey));
    pRep.setStore(scored(["10", 10], ["9", 9], ["3", 3], ["2", 2], ["1", 1]));
    pRep.hold("HEAD");
    act(() => resync(qc, true));
    await waitFor(() => expect(pRep.signal()).toBeDefined());
    const repQuery = qc.getQueryCache().find({ queryKey: repKey })!;
    const repCountBefore = repQuery.state.dataUpdateCount;
    act(() => {
      qc.setQueryData<InfiniteData<ScoredPage>>(repKey, {
        pages: [{ items: scored(["99", 99]), next_cursor: null }],
        pageParams: [undefined],
      });
    });
    expect(repQuery.state.dataUpdateCount).toBeGreaterThan(repCountBefore);
    await act(async () => pRep.release());
    await waitFor(() => expect(qc.isFetching({ queryKey: repKey })).toBe(0));
    expect(scoredIds(mRep.result.current.data!)).toEqual(["10", "9"]);
    expect(qc.getQueryCache().find({ queryKey: repKey })?.isStale()).toBe(false);
    expect(mRep.result.current.hasNextPage).toBe(true);
    await act(() => mRep.result.current.fetchNextPage());
    await waitFor(() => expect(scoredIds(mRep.result.current.data!)).toEqual(["10", "9", "3", "2"]));
    mRep.unmount();
    qc.clear();
  });

});
