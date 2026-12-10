// Paged lists (usePagedList): which pages each refresh reads, and how the rows read join the loaded ones.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type * as React from "react";
import { act, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager, onlineManager, QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { NEWEST_PAGES_MAX, pruned, refreshPagedLists, usePagedList, withNewest } from "@/api/queries";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
type P = { items: { id: string }[]; next_cursor: string | null };
type List = InfiniteData<P, string | undefined>;

const page = (ids: string[], next: string | null): P => ({ items: ids.map((id) => ({ id })), next_cursor: next });
const data = (...pages: P[]): List => ({ pages, pageParams: pages.map((_, i) => (i === 0 ? undefined : `c${i}`)) });
const rows = (d: InfiniteData<P> | undefined) => d?.pages.flatMap((p) => p.items.map((r) => r.id)) ?? [];
const byId = (r: { id: string }) => r.id;

describe("joining the newest pages to the loaded ones (withNewest)", () => {
  it("puts new rows first and keeps the rows they pushed out of the first page, then the older pages", () => {
    const d = withNewest(data(page(["5", "4", "3"], "c1"), page(["2", "1"], "c2")), data(page(["7", "6", "5"], "x")), byId);
    expect(rows(d)).toEqual(["7", "6", "5", "4", "3", "2", "1"]);
    expect(d.pages.map((p) => p.next_cursor)).toEqual(["c1", "c2"]);
    expect(d.pageParams).toEqual([undefined, "c1"]);
  });

  it("joins several new pages at the last one", () => {
    const d = withNewest(data(page(["3", "2"], "c1"), page(["1"], "c2")), data(page(["7", "6"], "x"), page(["5", "4"], "y"), page(["3"], "z")), byId);
    expect(d.pages.map((p) => p.items.map(byId))).toEqual([["7", "6"], ["5", "4"], ["3", "2"], ["1"]]);
    expect(d.pages.at(-1)!.next_cursor).toBe("c2");
    expect(d.pageParams).toHaveLength(4);
  });

  it("drops a row the fresh page no longer has above its last row, and keeps changes to the rows it has", () => {
    const d = withNewest(
      data(page(["5", "4", "3"], "c1"), page(["2", "1"], null)),
      data({ items: [{ id: "6" }, { id: "5", state: "x" } as never, { id: "3" }], next_cursor: "x" }),
      byId,
    );
    expect(rows(d)).toEqual(["6", "5", "3", "2", "1"]);
    expect(d.pages[0]!.items[1]).toEqual({ id: "5", state: "x" });
  });

  it("joins at the last shared row in an older page: rows that left the list there are dropped, none twice", () => {
    const d = withNewest(data(page(["5", "4", "3"], "c1"), page(["2", "1", "0"], "c2"), page(["-1"], null)), data(page(["6", "2", "1"], "x")), byId);
    expect(rows(d)).toEqual(["6", "2", "1", "0", "-1"]);
    expect(d.pages.map((p) => p.next_cursor)).toEqual(["c2", null]);
    expect(d.pageParams).toEqual([undefined, "c2"]);
    // Joined in the last page with rows after the shared one: Load more goes on after those.
    const e = withNewest(data(page(["4", "3"], "c1"), page(["2", "1"], "c2")), data(page(["5", "4", "2"], "after-2")), byId);
    expect(rows(e)).toEqual(["5", "4", "2", "1"]);
    expect(e.pages.map((p) => p.next_cursor)).toEqual(["c2"]);
  });

  it("goes on from the fresh page's cursor when it reaches the last loaded row (Load more reads nothing twice)", () => {
    const d = withNewest(data(page(["4", "3"], "c1"), page(["2"], null)), data(page(["5", "4", "2"], "after-2")), byId);
    expect(d.pages).toEqual([page(["5", "4", "2"], "after-2")]);
  });

  it("takes a fresh page with nothing after it as the whole list", () => {
    const d = withNewest(data(page(["4", "3"], "c1"), page(["2", "1"], null)), data(page(["5", "3"], null)), byId);
    expect(d.pages).toEqual([page(["5", "3"], null)]);
  });

  it("starts again from fresh pages that share no row with the loaded ones", () => {
    const d = withNewest(data(page(["4", "3"], "c1"), page(["2", "1"], null)), data(page(["9", "8"], "after-8")), byId);
    expect(d).toEqual(data(page(["9", "8"], "after-8")));
  });

  it("keeps what the joined page says of missing lines, or else what the fresh one says", () => {
    const loaded = (gap: string | null) => data({ ...page(["4", "3"], "c1"), gap } as P, page(["2"], null));
    const fresh = (gap: string | null) => data({ ...page(["5", "4"], "x"), gap } as P);
    const gaps = (d: List) => d.pages.map((p) => (p as { gap?: string | null }).gap ?? null);
    expect(gaps(withNewest(loaded("dropped"), fresh(null), byId))).toEqual(["dropped", null]);
    expect(gaps(withNewest(loaded(null), fresh("dropped"), byId))).toEqual(["dropped", null]);
    expect(gaps(withNewest(loaded(null), fresh(null), byId))).toEqual([null, null]);
  });

  it("keeps the loaded pages when the fresh ones hold no row but have more after them, and clears them at the list's end", () => {
    const loaded = data(page([], "c1"), page(["1"], "c2"));
    expect(withNewest(loaded, data(page([], "x"), page([], "y")), byId)).toBe(loaded);
    const lossy = withNewest(loaded, data({ ...page([], "x"), gap: "dropped" } as P, page([], "y")), byId);
    expect(lossy).toEqual({ ...loaded, pages: [{ ...page([], "c1"), gap: "dropped" }, page(["1"], "c2")] });
    expect(withNewest(loaded, data(page([], "x"), page([], null)), byId).pages).toEqual([page([], "x"), page([], null)]);
  });
});

describe("rows that left a moving window (pruned)", () => {
  const loaded = data(page(["6", "5", "4"], "c4"), page(["3", "2", "1"], "c1"));
  const from = (min: number) => (r: { id: string }) => Number(r.id) >= min;

  it("keeps the list as it is while every row is in the window", () => {
    expect(pruned(loaded, from(1))).toBe(loaded);
  });

  it("ends the list at the last row in the window: nothing after it is left to load", () => {
    expect(pruned(loaded, from(2)).pages).toEqual([loaded.pages[0], page(["3", "2"], null)]);
    const d = pruned(loaded, from(5));
    expect(d.pages).toEqual([page(["6", "5"], null)]);
    expect(d.pageParams).toEqual([undefined]);
    expect(pruned(loaded, from(9)).pages).toEqual([page([], null)]);
  });
});

/** A list core holds, newest (highest) first, two rows a page, whose cursor is the last row read. */
function coreList(initial: number[]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
  const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  const s = {
    rows: initial,
    reads: [] as (string | undefined)[],
    signals: [] as AbortSignal[],
    /** What a read waits for before it answers. */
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
    /** The list on screen with its first `n` pages loaded. */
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
    /** Holds every read from now on; the function returned lets them answer, and waits until what they answer has been dealt with. */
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

/** The window losing and regaining focus. */
function refocus() {
  act(() => {
    focusManager.setFocused(false);
    focusManager.setFocused(true);
  });
}

/** A read of the newest page on focus that is out until the function returned lets it answer; reads after it are not held. */
async function heldFocusRead(core: ReturnType<typeof coreList>) {
  core.stale();
  const release = core.holdReads();
  refocus();
  await waitFor(() => expect(core.s.reads).toEqual([undefined]), T);
  core.s.hold = undefined;
  return release;
}

const down = (from: number, to: number) => Array.from({ length: from - to + 1 }, (_, i) => from - i);

describe("what a refresh reads (usePagedList)", () => {
  beforeEach(() => focusManager.setFocused(true));
  afterEach(() => {
    focusManager.setFocused(undefined);
    onlineManager.setOnline(true);
    vi.useRealTimers();
  });

  it("with older pages loaded, reads the newest pages until they meet the loaded rows", async () => {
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

  it("starts the list again from what it read when the loaded rows are too far down", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    core.s.rows = down(100, 1);
    core.stale();
    refocus();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(down(100, 101 - 2 * NEWEST_PAGES_MAX).map(String)), T);
    expect(core.s.reads).toHaveLength(NEWEST_PAGES_MAX);
    expect(list.result.current.hasNextPage).toBe(true);
  });

  it("polls the newest page alone, only while the window has focus, and drops rows that left the window", async () => {
    const core = coreList(down(6, 1));
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let min = 1;
    const list = await core.mountPages(3, { interval: 5_000, keep: () => (r) => Number(r.id) >= min });
    core.s.rows = down(7, 1);
    min = 4;
    focusManager.setFocused(false);
    await act(() => vi.advanceTimersByTimeAsync(11_000));
    expect(core.s.reads).toEqual([]);
    focusManager.setFocused(true);
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    expect(core.s.reads).toEqual([undefined]);
    expect(rows(list.result.current.data)).toEqual(["7", "6", "5", "4"]);
    expect(list.result.current.hasNextPage).toBe(false);
  });

  it("keeps the rows still in the window when pruning leaves one page of them", async () => {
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

  it("without a window, reads one page left of several again whole: rows removed from its older end go", async () => {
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

  it("with one page loaded, reads past pages without a row to the newest rows, and keeps the loaded ones still in the window when it finds none", async () => {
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
    // None of the loaded rows is left in the window: there is nothing to keep, or to read on for.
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
  ])("after %s reads every loaded page: rows added and removed among the older ones show", async (_, happen) => {
    const core = coreList([8, 7, 6, 4, 3, 2, 1]);
    const list = await core.mountPages(3);
    core.s.rows = [8, 7, 6, 5, 4, 2, 1];
    happen(core);
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["8", "7", "6", "5", "4", "2"]), T);
    expect(core.s.reads).toEqual([undefined, "7", "5"]);
  });

  it("returning to the list once it is stale reads every loaded page", async () => {
    const core = coreList([8, 7, 6, 4, 3, 2, 1]);
    (await core.mountPages(2)).unmount();
    core.s.rows = [8, 7, 6, 5, 4, 3, 2, 1];
    core.stale();
    const list = core.mount();
    await waitFor(() => expect(rows(list.result.current.data)).toEqual(["8", "7", "6", "5"]), T);
  });

  it("a reconnect while the newest page is out reads it all again, and the late answer changes nothing", async () => {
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

  it("stops a read of the newest page when the list goes", async () => {
    const core = coreList(down(6, 1));
    const list = await core.mountPages(2);
    const release = await heldFocusRead(core);
    expect(core.s.signals.at(-1)!.aborted).toBe(false);
    list.unmount();
    expect(core.s.signals.at(-1)!.aborted).toBe(true);
    await release();
  });
});

describe("a refresh that fails or is overtaken (usePagedList)", () => {
  beforeEach(() => focusManager.setFocused(true));
  afterEach(() => focusManager.setFocused(undefined));

  it("shows a failed read of the newest page as the list's error, beside its rows, until Retry has read them all", async () => {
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

  it("reads every page again after a reconnect's read of them failed, not the newest alone", async () => {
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

  it("keeps a failed Load more's error when the newest page read before it lands after", async () => {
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

  it("an event's read that a Load more overtook is made again", async () => {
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
});

describe("core's data replaced by a recovery", () => {
  it("drops the old rows at once, though the first read fails, on lists shown and not", async () => {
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

  it("reads the list once, dropping a read of the old data that is still out", async () => {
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

describe("the query log past its first page", () => {
  // The captured records, as if logged just now: a followed window drops older ones as it moves on.
  const now = (r: Rec): Rec => ({ ...r, ts: new Date().toISOString() });
  const captured = W5["/logs?limit=3"] as { items: Rec[]; next_cursor: string };
  const first = { ...captured, items: captured.items.map(now) };
  const all = (W5["/logs"] as { items: Rec[] }).items.map(now);
  const older = { items: [all.at(-1)], next_cursor: null };
  const logReads = (calls: Call[]) => calls.filter((c) => c.method === "GET" && c.path === "/logs");

  it("shows new records on focus, keeping the older ones", async () => {
    const user = userEvent.setup();
    const newest = { ...all[0], id: "bmV3ZXN0", seq: 10, qname: "newest.example" };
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
    const n = logReads(calls).length;
    refocus();
    expect(await screen.findByText("newest.example", undefined, T)).toBeInTheDocument();
    for (const r of [...first.items, ...older.items]) expect(screen.getAllByText(String((r as Rec).qname)).length).toBeGreaterThan(0);
    expect(logReads(calls).slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
    focusManager.setFocused(undefined);
  });

  it("reads the newest records of the search shown, after the search changed", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") ? older : first) }]);
    const { queryClient, router } = renderApp("/query-log");
    await screen.findByText("lookup.example", undefined, T);
    await act(() => router.navigate({ to: "/query-log", search: { decision: "block" } as never }));
    await waitFor(() => expect(logReads(calls).at(-1)?.query.get("decision")).toBe("block"), T);
    await user.click(await screen.findByRole("button", { name: "Load older records" }, T));
    expect(await screen.findByText("ads.example", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    const n = logReads(calls).length;
    refocus();
    await waitFor(() => expect(logReads(calls)).toHaveLength(n + 1), T);
    expect(logReads(calls).slice(n).map((c) => [c.query.get("cursor"), c.query.get("decision")])).toEqual([[null, "block"]]);
    focusManager.setFocused(undefined);
  });
});
