// Paged lists (`usePagedList`): newest-page merging, window pruning, polling, error recovery, and focus refreshes.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as React from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { focusManager, onlineManager, QueryClient, QueryClientProvider, useQuery, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { client, unwrap } from "@/api/http";
import { NEWEST_PAGES_MAX, pruned, refreshPagedLists, usePagedList, withNewest } from "@/api/queries";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { W5 } from "@/test/core-w5";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
type P = { items: { id: string }[]; next_cursor: string | null };
type List = InfiniteData<P, string | undefined>;

const page = (ids: string[], next: string | null): P => ({ items: ids.map((id) => ({ id })), next_cursor: next });
const data = (...pages: P[]): List => ({ pages, pageParams: pages.map((_, i) => (i === 0 ? undefined : `c${i}`)) });
const rows = (d: InfiniteData<P> | undefined) => d?.pages.flatMap((p) => p.items.map((r) => r.id)) ?? [];
const byId = (r: { id: string }) => r.id;
const coreError = (status: number, code: string, message: string) => reply(status, { error: { code, message } });
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("joining newest pages onto loaded pages (withNewest)", () => {
  it("prepends new rows and keeps rows pushed past the first page along with older pages", () => {
    const d = withNewest(data(page(["5", "4", "3"], "c1"), page(["2", "1"], "c2")), data(page(["7", "6", "5"], "x")), byId);
    expect(rows(d)).toEqual(["7", "6", "5", "4", "3", "2", "1"]);
    expect(d.pages.map((p) => p.next_cursor)).toEqual(["c1", "c2"]);
    expect(d.pageParams).toEqual([undefined, "c1"]);
  });

  it("joins several new pages at the last shared row", () => {
    const d = withNewest(data(page(["3", "2"], "c1"), page(["1"], "c2")), data(page(["7", "6"], "x"), page(["5", "4"], "y"), page(["3"], "z")), byId);
    expect(d.pages.map((p) => p.items.map(byId))).toEqual([["7", "6"], ["5", "4"], ["3", "2"], ["1"]]);
    expect(d.pages.at(-1)!.next_cursor).toBe("c2");
    expect(d.pageParams).toHaveLength(4);
  });

  it("drops rows removed above the join point and retains updated fields from the fresh page", () => {
    const d = withNewest(
      data(page(["5", "4", "3"], "c1"), page(["2", "1"], null)),
      data({ items: [{ id: "6" }, { id: "5", state: "x" } as never, { id: "3" }], next_cursor: "x" }),
      byId,
    );
    expect(rows(d)).toEqual(["6", "5", "3", "2", "1"]);
    expect(d.pages[0]!.items[1]).toEqual({ id: "5", state: "x" });
  });

  it("joins at the last shared row in an older page without duplicating rows", () => {
    const d = withNewest(data(page(["5", "4", "3"], "c1"), page(["2", "1", "0"], "c2"), page(["-1"], null)), data(page(["6", "2", "1"], "x")), byId);
    expect(rows(d)).toEqual(["6", "2", "1", "0", "-1"]);
    expect(d.pages.map((p) => p.next_cursor)).toEqual(["c2", null]);
    expect(d.pageParams).toEqual([undefined, "c2"]);

    const e = withNewest(data(page(["4", "3"], "c1"), page(["2", "1"], "c2")), data(page(["5", "4", "2"], "after-2")), byId);
    expect(rows(e)).toEqual(["5", "4", "2", "1"]);
    expect(e.pages.map((p) => p.next_cursor)).toEqual(["c2"]);
  });

  it("continues from the fresh page cursor when the fresh page reaches the last loaded row", () => {
    const d = withNewest(data(page(["4", "3"], "c1"), page(["2"], null)), data(page(["5", "4", "2"], "after-2")), byId);
    expect(d.pages).toEqual([page(["5", "4", "2"], "after-2")]);
  });

  it("takes a fresh page with null next_cursor as the complete list", () => {
    const d = withNewest(data(page(["4", "3"], "c1"), page(["2", "1"], null)), data(page(["5", "3"], null)), byId);
    expect(d.pages).toEqual([page(["5", "3"], null)]);
  });

  it("replaces loaded pages when fresh pages share no row with them", () => {
    const d = withNewest(data(page(["4", "3"], "c1"), page(["2", "1"], null)), data(page(["9", "8"], "after-8")), byId);
    expect(d).toEqual(data(page(["9", "8"], "after-8")));
  });

  it("preserves gap notices from the joined or fresh page", () => {
    const loaded = (gap: string | null) => data({ ...page(["4", "3"], "c1"), gap } as P, page(["2"], null));
    const fresh = (gap: string | null) => data({ ...page(["5", "4"], "x"), gap } as P);
    const gaps = (d: List) => d.pages.map((p) => (p as { gap?: string | null }).gap ?? null);
    expect(gaps(withNewest(loaded("dropped"), fresh(null), byId))).toEqual(["dropped", null]);
    expect(gaps(withNewest(loaded(null), fresh("dropped"), byId))).toEqual(["dropped", null]);
    expect(gaps(withNewest(loaded(null), fresh(null), byId))).toEqual([null, null]);
  });

  it("keeps loaded pages when fresh pages are empty with more cursors, and clears them at end of list", () => {
    const loaded = data(page([], "c1"), page(["1"], "c2"));
    expect(withNewest(loaded, data(page([], "x"), page([], "y")), byId)).toBe(loaded);
    const lossy = withNewest(loaded, data({ ...page([], "x"), gap: "dropped" } as P, page([], "y")), byId);
    expect(lossy).toEqual({ ...loaded, pages: [{ ...page([], "c1"), gap: "dropped" }, page(["1"], "c2")] });
    expect(withNewest(loaded, data(page([], "x"), page([], null)), byId).pages).toEqual([page([], "x"), page([], null)]);
  });
});

describe("pruning rows outside a moving time window (pruned)", () => {
  const loaded = data(page(["6", "5", "4"], "c4"), page(["3", "2", "1"], "c1"));
  const from = (min: number) => (r: { id: string }) => Number(r.id) >= min;

  it("returns the same reference while all rows remain in the window", () => {
    expect(pruned(loaded, from(1))).toBe(loaded);
  });

  it("cuts the list at the last in-window row and clears next_cursor", () => {
    expect(pruned(loaded, from(2)).pages).toEqual([loaded.pages[0], page(["3", "2"], null)]);
    const d = pruned(loaded, from(5));
    expect(d.pages).toEqual([page(["6", "5"], null)]);
    expect(d.pageParams).toEqual([undefined]);
    expect(pruned(loaded, from(9)).pages).toEqual([page([], null)]);
  });
});

/** In-memory paged list ordered newest-first, two rows per page. */
function coreList(initial: number[]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
  const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  const s = {
    rows: initial,
    reads: [] as (string | undefined)[],
    signals: [] as AbortSignal[],
    hold: undefined as Promise<void> | undefined,
    failing: false,
  };
  const queryKey = ["list"];
  const fetchPage = async (cursor: string | undefined, signal: AbortSignal): Promise<P> => {
    s.reads.push(cursor);
    s.signals.push(signal);
    const left = s.rows.filter((r) => cursor === undefined || r < Number(cursor));
    const answer = s.failing ? undefined : page(left.slice(0, 2).map(String), left.length > 2 ? String(left[1]) : null);
    await s.hold;
    if (!answer) throw new Error("core unreachable");
    return answer;
  };
  const mount = (opts: Partial<Parameters<typeof usePagedList<P>>[0]> = {}) =>
    renderHook(() => usePagedList<P>({ queryKey, fetchPage, rowKey: byId, ...opts }), { wrapper });
  return {
    s,
    qc,
    queryKey,
    mount,
    mountPages: async (n: number, opts?: Parameters<typeof mount>[0]) => {
      const list = mount(opts);
      await waitFor(() => expect(list.result.current.data?.pages).toHaveLength(1), T);
      for (let i = 2; i <= n; i++) {
        await act(() => list.result.current.fetchNextPage());
        await waitFor(() => expect(list.result.current.data?.pages).toHaveLength(i), T);
      }
      s.reads = [];
      return list;
    },
    stale: () => act(() => void qc.invalidateQueries({ queryKey, refetchType: "none" })),
    holdReads: () => {
      let release = () => {};
      s.hold = new Promise((ok) => (release = ok));
      return () =>
        act(async () => {
          s.hold = undefined;
          release();
          await new Promise((ok) => setTimeout(ok, 50));
        });
    },
  };
}

function refocus() {
  act(() => {
    focusManager.setFocused(false);
    focusManager.setFocused(true);
  });
}

async function heldFocusRead(core: ReturnType<typeof coreList>) {
  core.stale();
  const release = core.holdReads();
  refocus();
  await waitFor(() => expect(core.s.reads).toEqual([undefined]), T);
  core.s.hold = undefined;
  return release;
}

const down = (from: number, to: number) => Array.from({ length: from - to + 1 }, (_, i) => from - i);

describe("refresh behaviour (usePagedList)", () => {
  beforeEach(() => focusManager.setFocused(true));
  afterEach(() => {
    focusManager.setFocused(undefined);
    onlineManager.setOnline(true);
    vi.useRealTimers();
  });

  it("with older pages loaded, reads newest pages until they overlap loaded rows", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    core.s.rows = down(9, 1);
    core.stale();
    refocus();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(down(9, 3).map(String)), T);
    expect(core.s.reads).toEqual([undefined, "8"]);
    await act(() => list.result.current.fetchNextPage());
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(down(9, 1).map(String)), T);
  });

  it("resets the list when loaded rows are farther down than NEWEST_PAGES_MAX", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    core.s.rows = down(100, 1);
    core.stale();
    refocus();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(down(100, 101 - 2 * NEWEST_PAGES_MAX).map(String)), T);
    expect(core.s.reads).toHaveLength(NEWEST_PAGES_MAX);
    expect(list.result.current.hasNextPage).toBe(true);
  });

  it("polls only the newest page while focused and prunes rows that left the window", async () => {
    const core = coreList(down(6, 1));
    // Keep the query fresh across the 25 s unfocused pause so refocus does not trigger a separate stale refetch.
    core.qc.setQueryDefaults(core.queryKey, { staleTime: 60_000 });
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let min = 1;
      const list = await core.mountPages(3, { interval: 10_000, keep: () => (r) => Number(r.id) >= min });
      core.s.rows = down(7, 1);
      min = 4;
      act(() => focusManager.setFocused(false));
      await act(() => vi.advanceTimersByTimeAsync(25_000));
      expect(core.s.reads).toEqual([]);
      act(() => focusManager.setFocused(true));
      await act(() => vi.advanceTimersByTimeAsync(10_000));
      expect(core.s.reads).toEqual([undefined]);
      expect(rows(list.result.current.data)).toEqual(["7", "6", "5", "4"]);
      expect(list.result.current.hasNextPage).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps in-window rows when pruning collapses multiple pages into one", async () => {
    const core = coreList(down(6, 1));
    let min = 1;
    const list = await core.mountPages(2, { keep: () => (r) => Number(r.id) >= min });
    core.s.rows = down(7, 1);
    min = 6;
    core.stale();
    refocus();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["7", "6"]), T);
    expect(list.result.current.data?.pages).toHaveLength(1);
    core.s.rows = down(8, 1);
    core.stale();
    refocus();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["8", "7", "6"]), T);
  });

  it("without a window, re-reads a collapsed single page whole so deleted trailing rows disappear", async () => {
    const core = coreList(down(4, 1));
    const list = await core.mountPages(2);
    core.s.rows = [4, 2, 1];
    core.stale();
    refocus();
    await waitFor(() => expect(list.result.current.data?.pages).toHaveLength(1), T);
    core.s.rows = [5, 4];
    core.stale();
    refocus();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["5", "4"]), T);
  });

  it("with one page loaded, skips empty newest pages and retains still-valid loaded rows", async () => {
    const core = coreList([]);
    let pages: Record<string, P> = { top: page(["2", "1"], "after-1") };
    let min = 1;
    const fetchPage = (cursor = "top") => Promise.resolve(pages[cursor] ?? page([], `${cursor}+`));
    const list = core.mount({ fetchPage, keep: () => (r) => Number(r.id) >= min });
    const refresh = async () => (await act(() => list.result.current.refetch())).data?.pages;
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["2", "1"]), T);
    pages = {};
    expect(await refresh()).toEqual([page(["2", "1"], "after-1")]);
    min = 2;
    expect(await refresh()).toEqual([page(["2"], null)]);
    pages = { "top+": page(["4", "3"], "after-3") };
    expect(await refresh()).toEqual([page(["4", "3"], "after-3")]);
    pages = {};
    min = 9;
    expect(await refresh()).toEqual([page([], "top+")]);
  });

  it.each([
    ["a reconnect", (c: ReturnType<typeof coreList>) => act(() => resync(c.qc))],
    [
      "the browser coming back online",
      (c: ReturnType<typeof coreList>) => {
        c.stale();
        act(() => {
          onlineManager.setOnline(false);
          onlineManager.setOnline(true);
        });
      },
    ],
  ])("after %s reads every loaded page so mid-list changes appear", async (_, happen) => {
    const core = coreList([8, 7, 6, 4, 3, 2, 1]);
    const list = await core.mountPages(3);
    core.s.rows = [8, 7, 6, 5, 4, 2, 1];
    happen(core);
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["8", "7", "6", "5", "4", "2"]), T);
    expect(core.s.reads).toEqual([undefined, "7", "5"]);
  });

  it("re-reads every loaded page when remounting a stale list", async () => {
    const core = coreList([8, 7, 6, 4, 3, 2, 1]);
    (await core.mountPages(2)).unmount();
    core.s.rows = [8, 7, 6, 5, 4, 3, 2, 1];
    core.stale();
    const list = core.mount();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["8", "7", "6", "5"]), T);
  });

  it("ignores a late newest-page response overtaken by a reconnect", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    core.s.rows = down(7, 1);
    const release = await heldFocusRead(core);
    core.s.rows = down(8, 1);
    act(() => resync(core.qc));
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["8", "7", "6", "5"]), T);
    await release();
    expect(rows(list.result.current.data)).toEqual(["8", "7", "6", "5"]);
  });

  it("aborts an in-flight newest-page read on unmount", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    const release = await heldFocusRead(core);
    expect(core.s.signals.at(-1)!.aborted).toBe(false);
    list.unmount();
    expect(core.s.signals.at(-1)!.aborted).toBe(true);
    await release();
  });
});

describe("failed or overtaken refreshes (usePagedList)", () => {
  beforeEach(() => focusManager.setFocused(true));
  afterEach(() => focusManager.setFocused(undefined));

  it("exposes a failed newest-page read alongside kept rows until Retry succeeds", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    core.s.failing = true;
    core.stale();
    refocus();
    await waitFor(() => expect(list.result.current.error?.message).toBe("core unreachable"), T);
    expect(list.result.current.isFetchNextPageError).toBe(false);
    expect(rows(list.result.current.data)).toEqual(["6", "5", "4", "3"]);
    core.s.failing = false;
    core.s.reads = [];
    await act(() => list.result.current.refetch());
    await waitFor(() => expect(list.result.current.error).toBeNull(), T);
    expect(core.s.reads).toEqual([undefined, "5"]);
  });

  it("re-reads every page after a failed reconnect instead of only the newest page", async () => {
    const core = coreList([8, 7, 6, 4, 3, 2, 1]);
    const list = await core.mountPages(2);
    core.s.rows = down(8, 1);
    core.s.failing = true;
    act(() => resync(core.qc));
    await waitFor(() => expect(list.result.current.error?.message).toBe("core unreachable"), T);
    expect(rows(list.result.current.data)).toEqual(["8", "7", "6", "4"]);
    core.s.failing = false;
    core.stale();
    refocus();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["8", "7", "6", "5"]), T);
    expect(list.result.current.error).toBeNull();
  });

  it("preserves a failed Load more error when an earlier newest-page read lands afterwards", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    core.s.rows = down(7, 1);
    const release = await heldFocusRead(core);
    core.s.failing = true;
    await act(() => list.result.current.fetchNextPage());
    await waitFor(() => expect(list.result.current.isFetchNextPageError).toBe(true), T);
    await release();
    expect(list.result.current.isFetchNextPageError).toBe(true);
    expect(rows(list.result.current.data)).toEqual(["6", "5", "4", "3"]);
  });

  it.each([
    [
      "a failed read of every loaded page",
      (core: ReturnType<typeof coreList>) => {
        act(() => resync(core.qc));
      },
    ],
    [
      "a failed newest-page read",
      (core: ReturnType<typeof coreList>) => {
        core.stale();
        refocus();
      },
    ],
  ])("after %s, Load more reads the loaded pages again before any next page", async (_, failRefresh) => {
    const core = coreList([10, 8, 6, 4, 2, 1]);
    const list = await core.mountPages(2);
    // A row lands inside the loaded range; the refresh that would show it fails.
    core.s.rows = [10, 8, 7, 6, 4, 2, 1];
    core.s.failing = true;
    failRefresh(core);
    await waitFor(() => expect(list.result.current.error?.message).toBe("core unreachable"), T);
    expect(list.result.current.isFetchNextPageError).toBe(false);

    // While Core still fails, Load more retries the loaded pages: the error and the cached rows stay,
    // and the next page is not read on its own.
    core.s.reads = [];
    await act(() => list.result.current.fetchNextPage());
    await waitFor(() => expect(list.result.current.isFetching).toBe(false), T);
    expect(core.s.reads).toEqual([undefined]);
    expect(list.result.current.error?.message).toBe("core unreachable");
    expect(list.result.current.isFetchNextPageError).toBe(false);
    expect(rows(list.result.current.data)).toEqual(["10", "8", "6", "4"]);
    expect(list.result.current.hasNextPage).toBe(true);

    // Once Core answers, the loaded pages show the new row, and the next Load more goes on from them.
    core.s.failing = false;
    core.s.reads = [];
    await act(() => list.result.current.fetchNextPage());
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["10", "8", "7", "6"]), T);
    expect(core.s.reads).toEqual([undefined, "8"]);
    expect(list.result.current.error).toBeNull();
    core.s.reads = [];
    await act(() => list.result.current.fetchNextPage());
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["10", "8", "7", "6", "4", "2"]), T);
    expect(core.s.reads).toEqual(["6"]);
  });

  it("re-runs an event refresh overtaken by Load more", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    core.s.rows = down(7, 1);
    const release = core.holdReads();
    act(() => refreshPagedLists(core.qc, { queryKey: core.queryKey }));
    await waitFor(() => expect(core.s.reads).toEqual([undefined]), T);
    core.s.hold = undefined;
    await act(() => list.result.current.fetchNextPage());
    await release();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(down(7, 1).map(String)), T);
  });

  it.each([
    ["one-page list (failed page 2)", 1, ["6", "5"], ["6", "5", "4", "3"]],
    ["multi-page list (failed page 3)", 2, ["6", "5", "4", "3"], ["6", "5", "4", "3", "2", "1"]],
  ])("preserves a failed Load more across focus, interval polls, and event refreshes on a %s without rescheduling (#1178)", async (_, initialPages, beforeRows, afterRows) => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const core = coreList(down(6, 1));
      const list = await core.mountPages(initialPages, { interval: 5_000 });
      core.s.failing = true;
      await act(() => list.result.current.fetchNextPage());
      await waitFor(() => expect(list.result.current.isFetchNextPageError).toBe(true), T);
      expect(rows(list.result.current.data)).toEqual(beforeRows);

      // Focus while stale, 5s polling ticks, and event refreshes must not clobber the failed page or spin timers.
      core.s.failing = false;
      core.s.reads = [];
      core.stale();
      refocus();
      act(() => refreshPagedLists(core.qc, { queryKey: core.queryKey }));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(15_000);
      });
      expect(core.s.reads).toEqual([]);
      expect(list.result.current.isFetchNextPageError).toBe(true);
      expect(rows(list.result.current.data)).toEqual(beforeRows);

      // Explicit Retry via fetchNextPage loads the failed page and resumes normal polling/focus refreshes.
      await act(() => list.result.current.fetchNextPage());
      await waitFor(() => expect(rows(list.result.current.data)).toEqual(afterRows), T);
      expect(list.result.current.isFetchNextPageError).toBe(false);
      expect(list.result.current.error).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("dataset replacement on recovery (resync with replaced=true)", () => {
  it("clears old rows immediately across active and inactive lists even if the replacement read fails", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    core.qc.setQueryData(["other"], "kept");
    core.s.rows = [60, 50];
    core.s.failing = true;
    act(() => resync(core.qc, true));
    await waitFor(() => expect(list.result.current.error?.message).toBe("core unreachable"), T);
    expect(list.result.current.data).toBeUndefined();
    core.s.failing = false;
    await act(() => list.result.current.refetch());
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["60", "50"]), T);
    list.unmount();
    act(() => resync(core.qc, true));
    expect(core.qc.getQueryData(core.queryKey)).toBeUndefined();
    expect(core.qc.getQueryData(["other"])).toBe("kept");
  });

  it("reads once and discards an in-flight read from the replaced dataset", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    const release = core.holdReads();
    act(() => void list.result.current.refetch());
    await waitFor(() => expect(core.s.reads).toEqual([undefined]), T);
    core.s.hold = undefined;
    core.s.rows = [60, 50];
    core.s.reads = [];
    act(() => resync(core.qc, true));
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["60", "50"]), T);
    await release();
    expect(rows(list.result.current.data)).toEqual(["60", "50"]);
    expect(core.s.reads).toEqual([undefined]);
  });
});

describe("HTTP-backed query log pagination and error handling", () => {
  const stampNow = (r: Rec): Rec => ({ ...r, ts: new Date().toISOString() });
  const captured = W5["/logs?limit=3"] as { items: Rec[]; next_cursor: string };
  const first = { ...captured, items: captured.items.map(stampNow) };
  const all = (W5["/logs"] as { items: Rec[] }).items.map(stampNow);
  const older = { items: [all.at(-1)!], next_cursor: null };

  type LogPage = { items: Rec[]; next_cursor: string | null };
  const rowId = (r: Rec) => String(r.id);

  function useLogList(filter: Record<string, string | undefined> = {}) {
    return usePagedList<LogPage>({
      queryKey: ["logs", filter],
      fetchPage: (cursor, signal) =>
        unwrap(
          client.GET("/api/ui/v1/logs", {
            params: { query: { ...filter, cursor, limit: 3 } },
            signal,
          }),
        ) as Promise<LogPage>,
      rowKey: rowId,
    });
  }

  beforeEach(() => focusManager.setFocused(true));
  afterEach(() => focusManager.setFocused(undefined));

  it("keeps loaded records when Load older fails and retries only the failed cursor", async () => {
    let fail = true;
    const { calls } = mockApi([
      { method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") ? (fail ? coreError(503, "unavailable", "core is busy") : older) : first) },
    ]);
    const qc = makeQueryClient({ retry: false });
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;

    const { result } = renderHook(() => useLogList(), { wrapper });
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(1), T);

    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.isFetchNextPageError).toBe(true), T);
    expect(result.current.error?.message).toMatch(/core is busy/);
    expect(result.current.data?.pages[0]?.items.some((r) => r.qname === "lookup.example")).toBe(true);

    fail = false;
    const n = gets(calls, "/logs").length;
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(2), T);
    expect(result.current.isFetchNextPageError).toBe(false);
    expect(result.current.data?.pages[1]?.items.some((r) => r.qname === "ads.example")).toBe(true);
    expect(gets(calls, "/logs").slice(n).map((c) => c.query.get("cursor"))).toEqual([first.next_cursor]);
  });

  it("preserves loaded records on a failed background refetch and preserves detail data on failed detail refetch", async () => {
    let failList = false;
    let failDetail = false;
    const id = String(first.items[0]!.id);
    mockApi([
      { method: "GET", path: "/logs", body: () => (failList ? coreError(503, "unavailable", "core is busy") : first) },
      { method: "GET", path: `/logs/${id}`, body: () => (failDetail ? coreError(503, "unavailable", "core is busy") : W5["/logs/{seq 9}"]) },
    ]);
    const qc = makeQueryClient({ retry: false });
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;

    const listHook = renderHook(() => useLogList(), { wrapper });
    const detailHook = renderHook(
      () => {
        const q = useQuery({
          queryKey: ["logs", "item", id],
          queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/logs/{id}", { params: { path: { id } }, signal })),
        });
        return { data: q.data, error: q.error };
      },
      { wrapper },
    );
    await waitFor(() => expect(listHook.result.current.data?.pages).toHaveLength(1), T);
    await waitFor(() => expect(detailHook.result.current.data).toBeDefined(), T);

    failList = true;
    failDetail = true;
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["logs"] });
    });
    await waitFor(() => expect(listHook.result.current.error?.message).toMatch(/core is busy/), T);
    expect(listHook.result.current.data?.pages[0]?.items.some((r) => r.qname === "lookup.example")).toBe(true);
    await waitFor(() => expect(detailHook.result.current.error?.message).toMatch(/core is busy/), T);
    expect(detailHook.result.current.data).toBeDefined();
  });

  it("does not retry 4xx search refusals under makeQueryClient's production retry policy", async () => {
    const { calls } = mockApi([{ method: "GET", path: "/logs", body: () => coreError(400, "bad_request", "from: an RFC 3339 time") }]);
    const qc = makeQueryClient({ retry: true });
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;

    const { result } = renderHook(() => useLogList(), { wrapper });
    await waitFor(() => expect(result.current.error?.message).toMatch(/from: an RFC 3339 time/), T);
    await pause(250);
    expect(gets(calls, "/logs")).toHaveLength(1);
  });

  it("refetches on focus while one page is loaded, prepends newest records alone once older pages are loaded, and uses active filters", async () => {
    const newest = { ...all[0]!, id: "bmV3ZXN0", seq: 10, qname: "newest.example" };
    let withNew = false;
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/logs",
        body: (c: Call) =>
          c.query.get("cursor")
            ? older
            : withNew
              ? { items: [newest, ...first.items.slice(0, 2)], next_cursor: first.next_cursor }
              : first,
      },
    ]);
    const qc = makeQueryClient({ retry: false });
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;

    const { result, rerender } = renderHook(({ filter }: { filter: Record<string, string | undefined> }) => useLogList(filter), {
      initialProps: { filter: {} },
      wrapper,
    });
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(1), T);
    await waitFor(() => expect(qc.isFetching()).toBe(0), T);

    // While only one page is loaded, refocusing refetches that page.
    act(() => void qc.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    const beforeOnePageFocus = gets(calls, "/logs").length;
    refocus();
    await waitFor(() => expect(gets(calls, "/logs")).toHaveLength(beforeOnePageFocus + 1), T);
    expect(gets(calls, "/logs").slice(beforeOnePageFocus).map((c) => c.query.get("cursor"))).toEqual([null]);

    // Once older pages are loaded, refocusing reads only the newest page and keeps older pages intact.
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(2), T);
    await waitFor(() => expect(qc.isFetching()).toBe(0), T);

    act(() => void qc.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    withNew = true;
    const beforeFocus = gets(calls, "/logs").length;
    refocus();
    await waitFor(() => expect(result.current.data?.pages[0]?.items[0]?.qname).toBe("newest.example"), T);
    expect(result.current.data?.pages.flatMap((p) => p.items).some((r) => r.qname === "ads.example")).toBe(true);
    expect(gets(calls, "/logs").slice(beforeFocus).map((c) => c.query.get("cursor"))).toEqual([null]);

    // Switch filter and verify focus refresh carries the new decision query parameter.
    rerender({ filter: { decision: "block" } });
    await waitFor(() => expect(gets(calls, "/logs").at(-1)?.query.get("decision")).toBe("block"), T);
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(2), T);
    await waitFor(() => expect(qc.isFetching()).toBe(0), T);

    act(() => void qc.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    const beforeFilteredFocus = gets(calls, "/logs").length;
    refocus();
    await waitFor(() => expect(gets(calls, "/logs")).toHaveLength(beforeFilteredFocus + 1), T);
    expect(gets(calls, "/logs").slice(beforeFilteredFocus).map((c) => [c.query.get("cursor"), c.query.get("decision")])).toEqual([
      [null, "block"],
    ]);
  });
});
