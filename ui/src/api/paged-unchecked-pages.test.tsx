// A bounded paged list says when it kept older loaded pages without reading them again (a
// first-page-only refresh on remount or coming back online, a reconnect pass that reused pages an
// earlier pass read), and "Re-check loaded pages" (recheckLoaded) reads them all again.
import { describe, expect, it } from "vitest";
import type * as React from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { focusManager, onlineManager, QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { resync } from "@/api/events";
import { usePagedList } from "@/api/queries";

const T = { timeout: 5000 };
type Item = { id: string; score: number };
type Page = { items: Item[]; next_cursor: string | null };
const ids = (d: InfiniteData<Page> | undefined) => d?.pages.flatMap((p) => p.items.map((r) => r.id)) ?? [];
const rowsFrom = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `r${n - i}`, score: n - i }));

function setup(initial: Item[], pageSize = 2) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
  const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  let store = initial;
  const cursors: (string | undefined)[] = [];
  let beforeRead: ((n: number, cursor: string | undefined) => void) | undefined;
  let failing = false;
  const fetchPage = async (cursor: string | undefined): Promise<Page> => {
    cursors.push(cursor);
    beforeRead?.(cursors.length, cursor);
    if (failing) throw new Error("core unreachable");
    const start = cursor ? store.findIndex((r) => r.id === cursor) + 1 : 0;
    const items = store.slice(start, start + pageSize);
    return { items, next_cursor: start + pageSize < store.length ? items.at(-1)!.id : null };
  };
  const key = ["unchecked-pages"];
  const opts = { queryKey: key, fetchPage, rowKey: (r: Item) => r.id, keep: () => (r: Item) => r.score > 0 };
  const mount = () => renderHook(() => usePagedList(opts), { wrapper });
  const mountPages = async (n: number) => {
    const m = mount();
    await waitFor(() => expect(m.result.current.data?.pages).toHaveLength(1), T);
    for (let p = 1; p < n; p++) {
      await act(() => m.result.current.fetchNextPage());
      await waitFor(() => expect(m.result.current.data?.pages).toHaveLength(p + 1), T);
    }
    return m;
  };
  return {
    qc,
    cursors,
    mount,
    mountPages,
    setStore: (next: Item[]) => {
      store = next;
    },
    onRead: (f: typeof beforeRead) => {
      beforeRead = f;
    },
    fail: (on: boolean) => {
      failing = on;
    },
    stale: () => act(() => void qc.invalidateQueries({ queryKey: key, refetchType: "none" })),
  };
}

/** r10..r1 with a newer r11 and a late r7.5 that lands in the second loaded page. */
const withNewAndLate = () => [{ id: "r11", score: 11 }, ...rowsFrom(10).slice(0, 3), { id: "r7.5", score: 7.5 }, ...rowsFrom(10).slice(3)];

describe("older loaded pages a refresh did not read again", () => {
  it("marks them after a first-page-only refresh on a stale remount, keeping the loaded depth", async () => {
    const fx = setup(rowsFrom(10));
    const first = await fx.mountPages(3);
    expect(first.result.current.olderUnchecked).toBe(false);
    first.unmount();
    fx.setStore(withNewAndLate());
    fx.stale();
    const before = fx.cursors.length;
    const again = fx.mount();
    await waitFor(() => expect(ids(again.result.current.data)[0]).toBe("r11"), T);
    expect(fx.cursors.slice(before)).toEqual([undefined]);
    expect(ids(again.result.current.data)).toEqual(["r11", "r10", "r9", "r8", "r7", "r6", "r5"]);
    expect(again.result.current.olderUnchecked).toBe(true);
    again.unmount();
  });

  it("marks them when the remount's refresh finds nothing new, and when it fails and Retry reads the first page", async () => {
    const fx = setup(rowsFrom(10));
    const first = await fx.mountPages(3);
    const loaded = ids(first.result.current.data);
    first.unmount();
    fx.stale();
    const before = fx.cursors.length;
    const same = fx.mount();
    await waitFor(() => expect(same.result.current.olderUnchecked).toBe(true), T);
    expect(fx.cursors.slice(before)).toEqual([undefined]);
    expect(ids(same.result.current.data)).toEqual(loaded);
    same.unmount();

    // A list re-checked since (a full refetch) is unmarked; its next remount read fails.
    const query = fx.qc.getQueryCache().find({ queryKey: ["unchecked-pages"] })!;
    await act(() => query.fetch());
    expect(fx.qc.getQueryData<InfiniteData<Page>>(["unchecked-pages"])?.pages).toHaveLength(3);
    fx.stale();
    fx.fail(true);
    const failed = fx.mount();
    await waitFor(() => expect(failed.result.current.error).not.toBeNull(), T);
    expect(failed.result.current.olderUnchecked).toBe(true);
    fx.fail(false);
    fx.setStore([{ id: "r11", score: 11 }, ...rowsFrom(10)]);
    await act(() => failed.result.current.refetch());
    await waitFor(() => expect(ids(failed.result.current.data)[0]).toBe("r11"), T);
    expect(failed.result.current.error).toBeNull();
    expect(failed.result.current.olderUnchecked).toBe(true);
    failed.unmount();
  });

  it("marks them after a first-page-only refresh on coming back online, not on a focus refresh", async ({ onTestFinished }) => {
    onTestFinished(() => onlineManager.setOnline(true));
    const fx = setup(rowsFrom(10));
    const m = await fx.mountPages(3);
    fx.setStore([{ id: "r11", score: 11 }, ...rowsFrom(10)]);
    fx.stale();
    act(() => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
    });
    focusManager.setFocused(undefined);
    await waitFor(() => expect(ids(m.result.current.data)[0]).toBe("r11"), T);
    expect(m.result.current.olderUnchecked).toBe(false);

    fx.setStore([{ id: "r12", score: 12 }, ...withNewAndLate()]);
    fx.stale();
    const before = fx.cursors.length;
    act(() => {
      onlineManager.setOnline(false);
      onlineManager.setOnline(true);
    });
    await waitFor(() => expect(ids(m.result.current.data)[0]).toBe("r12"), T);
    expect(fx.cursors.slice(before)).toEqual([undefined]);
    expect(ids(m.result.current.data)).not.toContain("r7.5");
    expect(m.result.current.data?.pages.length).toBeGreaterThan(1);
    expect(m.result.current.olderUnchecked).toBe(true);
    m.unmount();
  });

  it("marks them after a multi-pass reconnect that reused a scanned page, and the re-check reads them again", async () => {
    const fx = setup(rowsFrom(22));
    const m = await fx.mountPages(10);
    const loaded = ids(m.result.current.data);
    expect(loaded.at(-1)).toBe("r3");
    // Pass 1 reads the first page and 8 more; before pass 2 reads the (unchanged) first page again,
    // a late record lands in the third page, which pass 1 already read.
    const before = fx.cursors.length;
    const late = [...rowsFrom(22).slice(0, 5), { id: "late", score: 17.5 }, ...rowsFrom(22).slice(5)];
    fx.onRead((n, cursor) => {
      if (n === before + 10 && cursor === undefined) fx.setStore(late);
    });
    act(() => resync(fx.qc));
    await waitFor(() => expect(fx.cursors.length).toBeGreaterThan(before + 10), T);
    await waitFor(() => expect(m.result.current.isResyncing).toBe(false), T);
    expect(ids(m.result.current.data)).toEqual(loaded);
    expect(m.result.current.olderUnchecked).toBe(true);

    fx.onRead(undefined);
    act(() => m.result.current.recheckLoaded());
    await waitFor(() => expect(ids(m.result.current.data)).toContain("late"), T);
    await waitFor(() => expect(m.result.current.isResyncing).toBe(false), T);
    // Every loaded record stays, with the late one, and the one it pushed into the last page read.
    expect(ids(m.result.current.data)).toEqual([...loaded.slice(0, 5), "late", ...loaded.slice(5), "r2"]);
    expect(m.result.current.olderUnchecked).toBe(false);
    m.unmount();
  });
});
