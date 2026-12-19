// Coalesced `alert` and `feed_run` events: bounded change lists, single refetch per list, and safe parsing.
import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider, QueryObserver, useQuery } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { W5, capturedEvent, capturedTruncated } from "@/test/core-w5";
import { alertFrame, feedRunFrame, truncatedRunFrame } from "@/test/events";
import { alertsOf, applyEvent, feedRunsOf, useEventStream } from "@/api/events";
import { client, unwrap } from "@/api/http";
import { ALERT_PAGES_GAP_MS, qk, useAlerts, useOpenAlerts } from "@/api/queries";
import { makeQueryClient } from "@/lib/query-client";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Query keys from `keys` currently marked invalidated in `qc`. */
const staleOf = (qc: QueryClient, keys: (readonly unknown[])[]) =>
  keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.join("/"));

const RAISED = capturedTruncated("raised");
const DELETED = capturedTruncated("deleted");

describe("coalesced alert events", () => {
  it("captured burst of 100 raised and deleted alerts caps each frame at 64 and flags truncation", () => {
    expect(W5["DELETE /alerts (burst)"]).toEqual({ deleted: 100 });
    for (const f of [RAISED, DELETED]) {
      expect(f.data.alerts).toHaveLength(64);
      expect(new Set(f.data.alerts.map((a) => a.id)).size).toBe(64);
    }
    expect(RAISED.data.changes).toBeGreaterThanOrEqual(100);
    expect(DELETED.data.changes).toBeGreaterThanOrEqual(100);
    expect(RAISED.data.alerts.every((a) => !a.deleted && a.state === "open" && a.kind === "category_blocked")).toBe(true);
    expect(DELETED.data.alerts.every((a) => a.deleted && a.state === null)).toBe(true);
    const first = capturedEvent("alert");
    expect(first.data.alerts_truncated).toBe(false);
    expect(first.data.alerts).toHaveLength(first.data.changes);
  });

  it("refetches each active alert list once per event, regardless of how many alerts the frame lists", async () => {
    const { calls } = mockApi();
    const qc = makeQueryClient({ retry: false });
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    );
    const { unmount } = renderHook(
      () => {
        useEventStream(true);
        useOpenAlerts();
        useAlerts({ state: "resolved" });
      },
      { wrapper },
    );
    await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThanOrEqual(2), T);
    act(() => socket().open());
    await waitFor(() => expect(qc.isFetching()).toBe(0), T);

    const lists = new Set(gets(calls, "/alerts").map((c) => c.query.toString())).size;
    expect(lists).toBe(2);

    const reads = async (frame: unknown) => {
      const n = gets(calls, "/alerts").length;
      act(() => socket().emit(frame));
      await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThan(n), T);
      await waitFor(() => expect(qc.isFetching()).toBe(0), T);
      await pause(100);
      return gets(calls, "/alerts").length - n;
    };
    expect(await reads(RAISED)).toBe(lists);
    expect(await reads(alertFrame([{ id: 1 }]))).toBe(lists);
    unmount();
  });

  it("throttles a four-page alert storm to one refresh per ALERT_PAGES_GAP_MS and removes middle-page changes", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const baseAlert = (W5["/alerts/{paged}"] as { alert: Record<string, unknown> }).alert;
      const resolved = (id: number) => ({ ...baseAlert, id, kind: "category_blocked", state: "resolved", type: "security", summary: `alert ${id}` });
      let sevenResolved = true;
      const pageMap = (cursor: string): { items: unknown[]; next_cursor: string | null } =>
        ({
          "": { items: [resolved(10), resolved(9)], next_cursor: "p2" },
          p2: { items: [resolved(8)], next_cursor: "p3" },
          p3: { items: sevenResolved ? [resolved(7)] : [], next_cursor: "p4" },
          p4: { items: [resolved(6)], next_cursor: null },
        })[cursor]!;
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/alerts",
          body: (c: Call) => (c.query.get("state") === "resolved" ? pageMap(c.query.get("cursor") ?? "") : { items: [], next_cursor: null }),
        },
      ]);
      const qc = makeQueryClient({ retry: false });
      const wrapper = ({ children }: { children: React.ReactNode }) => (
        <QueryClientProvider client={qc}>{children}</QueryClientProvider>
      );
      const { result, unmount } = renderHook(() => useAlerts({ state: "resolved" }), { wrapper });
      const readCount = () => gets(calls, "/alerts").filter((c) => c.query.get("state") === "resolved").length;
      const ids = () => result.current.data?.pages.flatMap((p) => p.items.map((a) => a.id)) ?? [];

      await waitFor(() => expect(ids()).toEqual([10, 9]), T);
      for (const expectedPages of [2, 3, 4]) {
        await act(() => result.current.fetchNextPage());
        await waitFor(() => expect(readCount()).toBe(expectedPages), T);
      }
      expect(ids()).toEqual([10, 9, 8, 7, 6]);

      // Five rapid alert events spaced 1 s apart do not trigger any immediate refetch of the 4 loaded pages.
      sevenResolved = false;
      for (let i = 0; i < 5; i++) {
        act(() => applyEvent(qc, alertFrame([{ id: 7, kind: "category_blocked" }])));
        await act(() => vi.advanceTimersByTimeAsync(1_000));
      }
      expect(readCount()).toBe(4);
      expect(ids()).toContain(7);

      // Once ALERT_PAGES_GAP_MS elapses, each of the 4 loaded pages refreshes once and alert 7 disappears from page 3.
      await act(() => vi.advanceTimersByTimeAsync(ALERT_PAGES_GAP_MS));
      await waitFor(() => expect(ids()).toEqual([10, 9, 8, 6]), T);
      expect(readCount()).toBe(8);

      // No further reads occur once the storm stops.
      await act(() => vi.advanceTimersByTimeAsync(2 * ALERT_PAGES_GAP_MS));
      expect(readCount()).toBe(8);
      unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("marks alert views and dependent lists stale without invalidating the DNSSEC queue", () => {
    const keys = [["alerts", "list"], qk.review, qk.providerStatus, qk.feedStatus, qk.config("feeds"), qk.config("feed-providers"), qk.dnssecQueue];
    for (const frame of [
      alertFrame([
        { id: 1, kind: "dnssec_bogus" },
        { id: 2, kind: "upstream_disagrees" },
      ]),
      RAISED,
      DELETED,
      { type: "alert" as const, data: null },
    ]) {
      const qc = new QueryClient();
      for (const k of keys) qc.setQueryData(k, {});
      applyEvent(qc, frame);
      expect(staleOf(qc, keys)).toEqual(keys.slice(0, -1).map((k) => k.join("/")));
    }
  });

  it("parses alert lists defensively and treats unreadable payloads as truncated", () => {
    expect(alertsOf(RAISED.data)).toEqual({ alerts: RAISED.data.alerts, truncated: true });
    expect(alertsOf(alertFrame([{ id: 3 }]).data)).toEqual({ alerts: [expect.objectContaining({ id: 3 })], truncated: false });
    expect(alertsOf({ alerts: [{ id: "3" }, null, { id: 4.5 }, { id: 5, kind: "x" }], alerts_truncated: false })).toEqual({
      alerts: [{ id: 5, kind: "x" }],
      truncated: false,
    });
    expect(alertsOf({ alerts: "no", alerts_truncated: false }).truncated).toBe(true);
    expect(alertsOf({ alerts: [] }).truncated).toBe(true);
    expect(alertsOf(null)).toEqual({ alerts: [], truncated: true });
  });
});

describe("coalesced feed_run events", () => {
  const T5 = "2026-11-23T10:00:05.000000Z";
  const T1 = "2026-11-23T10:00:01.000000Z";
  const T6 = "2026-11-23T10:00:06.000000Z";
  const file = (saved_at: string) => ({ version: "v", saved_at, content: "x", size: 1 });
  const cached = (qc: QueryClient, feeds: string[]) => {
    for (const f of feeds) qc.setQueryData(qk.manualFile(f), file(T5));
  };
  const staleFiles = (qc: QueryClient, feeds: string[]) => feeds.filter((f) => qc.getQueryState(qk.manualFile(f))?.isInvalidated);

  it("captured frames list every stored run across feeds in a single event", () => {
    const frames = W5.events.feed_run as ReturnType<typeof capturedEvent<"feed_run">>[];
    for (const f of frames) {
      expect(f.data.runs_truncated).toBe(false);
      expect(f.data.runs).toHaveLength(f.data.stored);
    }
    expect(frames.some((f) => new Set(f.data.runs.map((r) => r.feed)).size > 1)).toBe(true);
  });

  it("marks closed manual-file caches stale only for later saves or runs without a save timestamp", () => {
    const qc = new QueryClient();
    const feeds = ["a", "b", "c", "d"];
    cached(qc, feeds);
    applyEvent(
      qc,
      feedRunFrame([
        { feed: "a", run: 1, version: "w", saved_at: T6 },
        { feed: "b", run: 2, version: "v", saved_at: T5 },
        { feed: "c", run: 3, kind: "reingest", version: "u", saved_at: T1 },
        { feed: "d", run: 4, version: "w", saved_at: T6 },
        { feed: "d", run: 5, version: "u", saved_at: T1 },
        { feed: "e", run: 6 },
      ]),
    );
    expect(staleFiles(qc, feeds)).toEqual(["a", "d"]);

    const qc2 = new QueryClient();
    cached(qc2, ["a"]);
    applyEvent(qc2, feedRunFrame([{ feed: "a", run: 1 }]));
    expect(staleFiles(qc2, ["a"])).toEqual(["a"]);
  });

  it("marks every closed manual-file cache stale on truncated or unreadable frames, never an open editor", () => {
    for (const data of [
      truncatedRunFrame([{ feed: "b", run: 2, version: "v", saved_at: T5 }]).data,
      { runs: "no", runs_truncated: false },
      { runs: [] },
      null,
    ]) {
      const qc = new QueryClient();
      cached(qc, ["a", "b", "open"]);
      const stop = new QueryObserver(qc, {
        queryKey: qk.manualFile("open"),
        queryFn: () => new Promise<never>(() => {}),
        staleTime: Infinity,
      }).subscribe(() => {});
      applyEvent(qc, { type: "feed_run", data });
      expect(staleFiles(qc, ["a", "b", "open"]), JSON.stringify(data)).toEqual(["a", "b"]);
      stop();
    }
  });

  it("refetches a feed's runs only for matching feed IDs or truncated frames", async () => {
    const { calls, fixtures } = mockApi();
    const qc = makeQueryClient({ retry: false });
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    );
    const { unmount } = renderHook(
      () => {
        useEventStream(true);
        useQuery({
          queryKey: qk.feed("manual-block", "runs"),
          queryFn: ({ signal }) =>
            unwrap(client.GET("/api/ui/v1/feeds/{id}/runs", { params: { path: { id: "manual-block" } }, signal })),
        });
      },
      { wrapper },
    );
    await waitFor(() => expect(gets(calls, "/feeds/manual-block/runs").length).toBeGreaterThan(0), T);
    act(() => socket().open());
    await waitFor(() => expect(qc.isFetching()).toBe(0), T);

    const reads = () => gets(calls, "/feeds/manual-block/runs").length;
    const n = reads();
    const other = (fixtures["/feeds"] as { items: { id: string }[] }).items.find((f) => f.id !== "manual-block")!.id;
    act(() => socket().emit(feedRunFrame([{ feed: other, run: 90 }])));
    await pause(150);
    expect(reads()).toBe(n);

    act(() => socket().emit(feedRunFrame([{ feed: other, run: 91 }, { feed: "manual-block", run: 92 }])));
    await waitFor(() => expect(reads()).toBe(n + 1), T);
    await waitFor(() => expect(qc.isFetching()).toBe(0), T);

    act(() => socket().emit(truncatedRunFrame([{ feed: other, run: 93 }])));
    await waitFor(() => expect(reads()).toBe(n + 2), T);
    unmount();
  });

  it("parses run lists defensively", () => {
    expect(feedRunsOf({ runs: [{ feed: "a", run: 1 }, { run: 2 }, null, "x"], runs_truncated: false })).toEqual({
      runs: [{ feed: "a", run: 1 }],
      truncated: false,
    });
    expect(feedRunsOf({ runs: [{ feed: "a", run: 1 }] }).truncated).toBe(true);
    expect(feedRunsOf(undefined)).toEqual({ runs: [], truncated: true });
  });
});
