// Event-driven invalidation, first-open refresh, in-flight read preservation, job reports, and socket lifecycle.
import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { InfiniteQueryObserver, QueryClient, QueryClientProvider, QueryObserver, useQuery } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { W5, capturedEvent } from "@/test/core-w5";
import { alertFrame, feedRunFrame, jobFrame, truncatedAlertFrame, truncatedRunFrame, type AlertLike } from "@/test/events";
import { applyEvent, invalidateAll, invalidateFresh, keptByEvents, lancaEventOf, sessionCheck, useConnection, useEventStream, useJobReports, type UiEvent } from "@/api/events";
import { client, unwrap } from "@/api/http";
import { nextOrder } from "@/api/order";
import { qk, useAlertMutation, useAlerts, useAttention, useEntities, useFeedResolved, useFeedStatuses, useIdentity, useOpenAlerts } from "@/api/queries";
import { session, WS_SESSION_ENDED } from "@/api/session";
import { makeQueryClient } from "@/lib/query-client";
import { openSocket, reconnect, socket, sockets } from "@/test/sockets";
import type { UiEventFrame } from "@/api/types";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string, limit?: string) =>
  calls.filter((c) => c.method === "GET" && c.path === path && (limit === undefined || c.query.get("limit") === limit));
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
const later = <V,>(v: V, ms: number) => pause(ms).then(() => v);

const ALERT = (W5["/alerts/{paged}"] as { alert: AlertLike }).alert;

function makeWrapper(qc: QueryClient) {
  return function Wrapper({ children }: { children: React.ReactNode }) {
    return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  };
}

/** Opens the socket once initial reads settle, and returns how many extra reads each counter observed. */
async function openAfterReads(qc: QueryClient, counts: (() => number)[]) {
  await waitFor(() => expect(qc.isFetching()).toBe(0), T);
  const before = counts.map((n) => n());
  act(() => socket().open());
  await pause(150);
  await waitFor(() => expect(qc.isFetching()).toBe(0), T);
  return counts.map((n, i) => n() - before[i]!);
}

describe("feed and provider list invalidation", () => {
  it("invalidates feed and provider lists on feed_run and alert, and ignores unknown config events", () => {
    const qc = new QueryClient();
    const spy = vi.spyOn(qc, "invalidateQueries");
    const keys = () => spy.mock.calls.map((c) => JSON.stringify((c[0] as { queryKey?: unknown } | undefined)?.queryKey ?? null));
    for (const frame of [feedRunFrame([{ feed: "f", run: 1 }]), alertFrame([{ id: 1, kind: "feed_added" }])]) {
      spy.mockClear();
      applyEvent(qc, frame);
      expect(keys()).toEqual(expect.arrayContaining(['["config","feeds"]', '["config","feed-providers"]']));
    }
    spy.mockClear();
    applyEvent(qc, { type: "config", data: {} });
    expect(spy).not.toHaveBeenCalled();
  });

  it("refreshes an active feeds query when a feed_added alert arrives", async () => {
    let discovered = false;
    const { fixtures } = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: () => {
          const feeds = structuredClone(fixtures["/feeds"]) as { items: Record<string, unknown>[] };
          return discovered
            ? { ...feeds, items: [...feeds.items, { ...feeds.items[0], id: "hagezi-new", name: "new.txt", provider: "hagezi", system: false }] }
            : feeds;
        },
      },
    ]);
    const initialCount = (fixtures["/feeds"] as { items: unknown[] }).items.length;
    const qc = makeQueryClient({ retry: false });
    const { result, unmount } = renderHook(
      () => {
        useEventStream(true);
        return useEntities("feeds");
      },
      { wrapper: makeWrapper(qc) },
    );
    await waitFor(() => expect(result.current.data?.length).toBe(initialCount), T);
    discovered = true;
    act(() => socket().emit(alertFrame([{ id: 1, kind: "feed_added" }])));
    await waitFor(() => expect(result.current.data?.some((f) => f.id === "hagezi-new")).toBe(true), T);
    unmount();
  });

  it("parses lanca rotated events via lancaEventOf and invalidates exact LAN CA targets (settings + identity vs settings only)", () => {
    const rotated = { event: "rotated", root: "SHA256:new", previous: "SHA256:old", current: "SHA256:new" };
    expect(lancaEventOf(rotated)).toEqual(rotated);
    expect(lancaEventOf({ event: "other", root: "SHA256:new" })).toBeNull();
    expect(lancaEventOf(null)).toBeNull();

    const qcRotated = new QueryClient();
    for (const k of [qk.settings, qk.identity, qk.edges]) qcRotated.setQueryData(k, {});
    applyEvent(qcRotated, { type: "lanca", data: rotated });
    expect(qcRotated.getQueryState(qk.settings)?.isInvalidated).toBe(true);
    expect(qcRotated.getQueryState(qk.identity)?.isInvalidated).toBe(true);
    expect(qcRotated.getQueryState(qk.edges)?.isInvalidated).toBe(false);

    const qcServed = new QueryClient();
    for (const k of [qk.settings, qk.identity, qk.edges]) qcServed.setQueryData(k, {});
    applyEvent(qcServed, { type: "lanca_served", data: {} });
    expect(qcServed.getQueryState(qk.settings)?.isInvalidated).toBe(true);
    expect(qcServed.getQueryState(qk.identity)?.isInvalidated).toBe(false);
    expect(qcServed.getQueryState(qk.edges)?.isInvalidated).toBe(false);
  });
});

describe("first-open refresh and kept-fresh event map", () => {
  it("reads bundle status once more on first open", async () => {
    const { calls } = mockApi();
    const qc = makeQueryClient({ retry: false });
    const { unmount } = renderHook(
      () => {
        useEventStream(true);
        useQuery({
          queryKey: qk.bundle("block-common", "status"),
          queryFn: ({ signal }) =>
            unwrap(client.GET("/api/ui/v1/bundles/{id}/status", { params: { path: { id: "block-common" } }, signal })),
        });
      },
      { wrapper: makeWrapper(qc) },
    );
    await waitFor(() => expect(gets(calls, "/bundles/block-common/status").length).toBeGreaterThan(0), T);
    expect(await openAfterReads(qc, [() => gets(calls, "/bundles/block-common/status").length])).toEqual([1]);
    unmount();
  });

  it("reads alerts, identity, feed statuses, and manual feed metadata once more on first open, never manual file content; reconnect reads all", async () => {
    const { calls } = mockApi();
    const qc = makeQueryClient({ retry: false });
    const { unmount } = renderHook(
      () => {
        useEventStream(true);
        useIdentity();
        useOpenAlerts();
        useAlerts({ state: "resolved" });
        useFeedStatuses();
        useFeedResolved("manual-block");
        useQuery({
          queryKey: qk.feed("manual-block", "export-size"),
          queryFn: ({ signal }) =>
            unwrap(client.GET("/api/ui/v1/feeds/{id}/export-size", { params: { path: { id: "manual-block" } }, signal })),
        });
        useQuery({
          queryKey: qk.manualFile("manual-block"),
          queryFn: ({ signal }) =>
            unwrap(client.GET("/api/ui/v1/feeds/{id}/file", { params: { path: { id: "manual-block" } }, signal })),
        });
      },
      { wrapper: makeWrapper(qc) },
    );

    const badge = () => gets(calls, "/alerts", "500").length;
    const list = () => gets(calls, "/alerts", "100").length;
    const identity = () => gets(calls, "/identity").length;
    const feedStatus = () => gets(calls, "/feed-status").length;
    const feedDef = () => gets(calls, "/feeds/manual-block/resolved").length;
    const exportSize = () => gets(calls, "/feeds/manual-block/export-size").length;
    const manualFile = () => gets(calls, "/feeds/manual-block/file").length;

    await waitFor(
      () => expect([badge(), list(), identity(), feedStatus(), feedDef(), exportSize(), manualFile()]).toEqual([1, 1, 1, 1, 1, 1, 1]),
      T,
    );
    expect(await openAfterReads(qc, [badge, list, identity, feedStatus, feedDef, exportSize, manualFile])).toEqual([1, 1, 1, 1, 1, 1, 0]);
    await pause(150);
    expect([badge(), list(), feedStatus()]).toEqual([2, 2, 2]);

    const beforeReconnect = gets(calls, "/alerts").length;
    await reconnect();
    await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThan(beforeReconnect), T);
    unmount();
  });

  it("keptByEvents matches exactly the non-file queries marked stale by Core events", () => {
    const keys: (readonly unknown[])[] = [
      qk.identity,
      qk.settings,
      qk.issues,
      qk.changes,
      qk.secrets,
      qk.config("feeds"),
      qk.config("feed-providers"),
      qk.config("bundles"),
      qk.config("profiles"),
      qk.entity("feeds", "manual-block"),
      qk.entity("profiles", "kids"),
      qk.edges,
      qk.secrets,
      qk.edgeStatus("e1"),
      qk.edgeConfig("e1"),
      ["unifi", "status"],
      ["unifi", "writes", "e1"],
      ["unifi", "networks", "e1"],
      ["unifi", "bindings", "e1"],
      ["unifi", "network-policies", "e1"],
      ["unifi", "profile-usage", "all"],
      qk.pending,
      qk.alerts({ state: "open", all: true }),
      qk.alerts({ state: "open" }),
      qk.alert(7),
      qk.attention,
      qk.alertEvidence(7),
      qk.queues("2026-12-19T00:00:00Z", "2026-12-19T01:00:00Z"),
      [...qk.tempAllows, "active", "e1"],
      [...qk.dnssecResults, "all"],
      qk.dnssecQueue,
      qk.metricsRange(["queries"], "2026-11-24T00:00:00Z", "2026-11-24T01:00:00Z", "all"),
      qk.browserLists,
      qk.bundleStatus,
      qk.bundle("block-common", "status"),
      qk.bundle("block-common", "versions"),
      qk.downloadModules,
      qk.lookupModules,
      qk.presets,
      qk.providerStatus,
      qk.provider("hagezi", "status"),
      [...qk.provider("hagezi", "listing"), "prefix", "adblock/"],
      [...qk.provider("hagezi", "listing"), "q", "tif"],
      qk.provider("hagezi", "backtest"),
      qk.feedStatus,
      qk.feed("manual-block", "runs"),
      qk.feed("manual-block", "export-size"),
      qk.manualFile("manual-block"),
      qk.safety_findings_by_reference,
      ["browser-extension"],
      ["devices"],
      ["lookup-modules"],
      ["lookup-status", "p1"],
      ["logs", {}],
      qk.logRecord("record"),
      ["top", "domains", "24h", "all"],
      ["trial-results", "kids", "block-common", "24h", "all"],
    ];
    const frames: UiEvent[] = [
      truncatedAlertFrame(),
      { type: "lookup_trace", data: { records: ["record"], truncated: false } },
      { type: "log_delivery", data: { records: ["record"], truncated: false } },
      alertFrame([{ id: 7 }]),
      { type: "edge_status", data: { edge: "e1", event: "hello" } },
      { type: "temp_allow", data: { edges: [], edges_truncated: true } },
      { type: "dnssec", data: null },
      { type: "dnssec_queued", data: {} },
      { type: "lanca", data: { event: "rotated", root: "SHA256:b", previous: "SHA256:a", current: "SHA256:b" } },
      { type: "lanca_served", data: {} },
      jobFrame("bundle_build", "block-common", "end", { dropped: 3 }),
      truncatedRunFrame(),
      feedRunFrame([{ feed: "manual-block", run: 4 }]),
      { type: "bundle_version", data: {} },
    ];
    const marked = new Set<string>();
    for (const frame of frames) {
      const qc = new QueryClient();
      for (const k of keys) qc.setQueryData(k, {});
      applyEvent(qc, frame);
      for (const k of keys) if (qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated) marked.add(JSON.stringify(k));
    }
    const file = JSON.stringify(qk.manualFile("manual-block"));
    expect(marked.has(file)).toBe(true);
    expect(keys.filter((k) => keptByEvents(k)).map((k) => JSON.stringify(k))).toEqual(
      keys.map((k) => JSON.stringify(k)).filter((k) => marked.has(k) && k !== file),
    );
    expect([qk.provider("hagezi", "backtest"), qk.manualFile("manual-block"), qk.alertEvidence(7)].map((k) => keptByEvents(k))).toEqual([
      false,
      false,
      false,
    ]);
  });

  it("refreshes useAttention on first open, alert/edge_status/feed_run events, alert mutations, and reconnect", async () => {
    const { calls } = mockApi();
    const qc = makeQueryClient({ retry: false });
    const { result, unmount } = renderHook(
      () => {
        useEventStream(true);
        const attention = useAttention();
        const resolve = useAlertMutation(async () => ({ ok: true }));
        return { attention, resolve };
      },
      { wrapper: makeWrapper(qc) },
    );

    const attentionReads = () => gets(calls, "/attention").length;
    await waitFor(() => expect(result.current.attention.isSuccess).toBe(true), T);
    expect(attentionReads()).toBe(1);

    // First socket open refreshes attention once more because qk.attention is in EVENT_KEPT.
    expect(await openAfterReads(qc, [attentionReads])).toEqual([1]);

    // Routine gateway heartbeats must not trigger heavy /attention reads.
    const beforeHeartbeat = attentionReads();
    act(() => socket().emit({ type: "edge_status", data: { edge: "e1", event: "heartbeat" } }));
    await waitFor(() => expect(qc.isFetching()).toBe(0), T);
    expect(attentionReads()).toBe(beforeHeartbeat);

    // WS alert, edge lifecycle (hello/session_ended), and feed_run events refresh active attention queries.
    for (const frame of [
      alertFrame([{ id: 1, kind: "lookup_provider_auth_failed" }]),
      { type: "edge_status", data: { edge: "e1", event: "hello" } },
      feedRunFrame([{ feed: "f1", run: 1 }]),
    ]) {
      const before = attentionReads();
      act(() => socket().emit(frame));
      await waitFor(() => expect(attentionReads()).toBeGreaterThan(before), T);
      await waitFor(() => expect(qc.isFetching()).toBe(0), T);
    }

    // Alert mutations invalidate qk.attention alongside alerts.
    const beforeMutation = attentionReads();
    await act(() => result.current.resolve.mutateAsync(undefined));
    await waitFor(() => expect(attentionReads()).toBeGreaterThan(beforeMutation), T);

    // Reconnect resync refreshes attention automatically.
    const beforeReconnect = attentionReads();
    await reconnect();
    await waitFor(() => expect(attentionReads()).toBeGreaterThan(beforeReconnect), T);
    unmount();
  });
});

describe("in-flight reads under event bursts and invalidateFresh", () => {
  const until = (check: () => void) => waitFor(check, T);
  const clientWithCache = () => new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });

  function observe(qc: QueryClient, key: readonly unknown[]) {
    const answers: ((v: string) => void)[] = [];
    const failures: ((e: Error) => void)[] = [];
    const observer = new QueryObserver(qc, {
      queryKey: key,
      queryFn: () =>
        new Promise<string>((r, f) => {
          answers.push(r);
          failures.push(f);
        }),
    });
    const stop = observer.subscribe(() => {});
    return { answers, failures, stop };
  }

  it("alert events faster than a slow feeds read never starve the initial read", async () => {
    const { calls, fixtures } = mockApi([{ method: "GET", path: "/feeds", body: () => later(fixtures["/feeds"], 150) }]);
    const qc = makeQueryClient({ retry: false });
    const { result, unmount } = renderHook(
      () => {
        useEventStream(true);
        return useEntities("feeds");
      },
      { wrapper: makeWrapper(qc) },
    );
    openSocket();
    let count = 1;
    const timer = setInterval(() => act(() => socket().emit(alertFrame([{ ...ALERT, count: ++count }]))), 40);
    try {
      await waitFor(() => expect((result.current.data?.length ?? 0)).toBeGreaterThan(0), T);
    } finally {
      clearInterval(timer);
    }
    await waitFor(() => expect(gets(calls, "/feeds").length).toBeGreaterThan(1), T);
    unmount();
  });

  it("lets an in-flight initial read or refetch land, then performs one trailing read", async () => {
    const qc = clientWithCache();
    const key = ["dnssec-queue"];
    const { answers, stop } = observe(qc, key);
    await until(() => expect(answers).toHaveLength(1));
    for (let i = 0; i < 3; i++) invalidateFresh(qc, { queryKey: key });
    await pause(20);
    expect(answers).toHaveLength(1);
    answers[0]!("first");
    await until(() => expect(qc.getQueryData(key)).toBe("first"));
    await until(() => expect(answers).toHaveLength(2));

    invalidateFresh(qc, { queryKey: key });
    invalidateFresh(qc, { queryKey: key });
    await pause(20);
    expect(answers).toHaveLength(2);
    answers[1]!("second");
    await until(() => expect(qc.getQueryData(key)).toBe("second"));
    await until(() => expect(answers).toHaveLength(3));
    answers[2]!("third");
    await until(() => expect(qc.getQueryData(key)).toBe("third"));
    await pause(20);
    expect(answers).toHaveLength(3);
    expect(qc.getQueryState(key)?.isInvalidated).toBe(false);

    invalidateFresh(qc, { queryKey: key });
    await until(() => expect(answers).toHaveLength(4));
    stop();
  });

  it("reads each matched query once per event even when several invalidation filters overlap", async () => {
    const cases: [UiEventFrame, (readonly unknown[])[]][] = [
      [{ type: "edge_status", data: { edge: "e1", event: "heartbeat" } }, [qk.edges, qk.edgeStatus("e1")]],
      [capturedEvent("feed_run"), [qk.providerStatus, qk.config("feed-providers")]],
    ];
    for (const [frame, keys] of cases) {
      const qc = clientWithCache();
      const shown = keys.map((key) => ({ key, ...observe(qc, key) }));
      for (const s of shown) await until(() => expect(s.answers).toHaveLength(1));
      for (const s of shown) s.answers[0]!("first");
      for (const s of shown) await until(() => expect(qc.getQueryData(s.key)).toBe("first"));
      applyEvent(qc, frame);
      for (const s of shown) await until(() => expect(s.answers).toHaveLength(2));
      for (const s of shown) s.answers[1]!("second");
      for (const s of shown) await until(() => expect(qc.getQueryData(s.key)).toBe("second"));
      await pause(20);
      for (const s of shown) expect(s.answers.length, `${frame.type} -> ${s.key.join("/")}`).toBe(2);
      for (const s of shown) s.stop();
    }
  });

  it("lets an in-flight Load more land, then re-reads every loaded page from fresh cursors", async () => {
    const qc = clientWithCache();
    const key = qk.alertEvidence(4);
    const reads: { cursor: string | undefined; answer: (p: { items: string[]; next_cursor: string | null }) => void }[] = [];
    const observer = new InfiniteQueryObserver(qc, {
      queryKey: key,
      queryFn: ({ pageParam }) => new Promise<{ items: string[]; next_cursor: string | null }>((r) => reads.push({ cursor: pageParam, answer: r })),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (p) => p.next_cursor ?? undefined,
    });
    const stop = observer.subscribe(() => {});
    await until(() => expect(reads).toHaveLength(1));
    reads[0]!.answer({ items: ["a"], next_cursor: "c1" });
    await until(() => expect(qc.getQueryState(key)?.fetchStatus).toBe("idle"));

    void observer.fetchNextPage();
    await until(() => expect(reads).toHaveLength(2));
    invalidateFresh(qc, { queryKey: key, exact: true });
    await pause(20);
    expect(reads).toHaveLength(2);
    reads[1]!.answer({ items: ["b"], next_cursor: null });

    await until(() => expect(reads).toHaveLength(3));
    expect(reads[2]!.cursor).toBeUndefined();
    reads[2]!.answer({ items: ["new", "a"], next_cursor: "c2" });
    await until(() => expect(reads).toHaveLength(4));
    expect(reads[3]!.cursor).toBe("c2");
    reads[3]!.answer({ items: ["b"], next_cursor: null });
    await until(() =>
      expect((qc.getQueryData(key) as { pages: { items: string[] }[] }).pages.map((p) => p.items)).toEqual([["new", "a"], ["b"]]),
    );
    stop();
  });

  it("follows a failed in-flight read with one trailing read", async () => {
    const qc = clientWithCache();
    const key = ["settings"];
    const { answers, failures, stop } = observe(qc, key);
    await until(() => expect(answers).toHaveLength(1));
    invalidateFresh(qc, { queryKey: key });
    failures[0]!(new Error("Failed to fetch"));
    await until(() => expect(answers).toHaveLength(2));
    answers[1]!("after");
    await until(() => expect(qc.getQueryData(key)).toBe("after"));
    stop();
  });

  it("skips a trailing read when a newer refetch already replaced the read during which the event arrived", async () => {
    const qc = clientWithCache();
    const key = ["settings"];
    const { answers, stop } = observe(qc, key);
    await until(() => expect(answers).toHaveLength(1));
    answers[0]!("first");
    await until(() => expect(qc.getQueryData(key)).toBe("first"));
    void qc.refetchQueries({ queryKey: key });
    await until(() => expect(answers).toHaveLength(2));
    invalidateFresh(qc, { queryKey: key });
    invalidateAll(qc);
    await until(() => expect(answers).toHaveLength(3));
    answers[2]!("newest");
    await until(() => expect(qc.getQueryData(key)).toBe("newest"));
    await pause(20);
    expect(answers).toHaveLength(3);
    expect(qc.getQueryState(key)?.isInvalidated).toBe(false);
    stop();
  });
});

describe("event socket lifecycle, session confirmation, and reconnect suppression", () => {
  const closeWith = (code?: number) => {
    const fn: ((e?: { code: number }) => void) | null = socket().onclose;
    fn?.(code === undefined ? undefined : { code });
  };

  it("reports open while mounted, resets to closed on unmount, and opens no socket when disabled", () => {
    mockApi();
    const qc = makeQueryClient({ retry: false });
    const before = sockets().length;
    const disabled = renderHook(() => useEventStream(false), { wrapper: makeWrapper(qc) });
    expect(sockets()).toHaveLength(before);
    disabled.unmount();

    const { unmount } = renderHook(() => useEventStream(true), { wrapper: makeWrapper(qc) });
    expect(sockets()).toHaveLength(before + 1);
    openSocket();
    expect(renderHook(() => useConnection()).result.current).toBe("open");
    unmount();
    expect(renderHook(() => useConnection()).result.current).toBe("closed");
  });

  it("confirms session on 4401 close, marks session expired on 401, and suppresses reconnect", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/session",
          status: 401,
          body: { error: { code: "session_expired", message: "session expired" } },
        },
      ]);
      const qc = makeQueryClient({ retry: false });
      qc.setQueryData(qk.session, { authenticated: true });
      const { unmount } = renderHook(() => useEventStream(true), { wrapper: makeWrapper(qc) });
      openSocket();
      const countAtOpen = sockets().length;

      act(() => closeWith(WS_SESSION_ENDED));
      await waitFor(() => expect(session.get()).toBe("expired"), T);
      const sessionCalls = gets(calls, "/session");
      expect(sessionCalls.some((c) => c.query.get("activity") === "false")).toBe(true);

      await act(() => vi.advanceTimersByTimeAsync(5_000));
      expect(sockets()).toHaveLength(countAtOpen);
      unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("confirms session on abnormal close (1006), populates qk.session on 200, and reconnects after backoff", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const view = {
        id: "sess-1",
        user: "admin",
        provider: "local",
        created_at: "2026-12-19T00:00:00Z",
        expires_at: "2026-12-20T00:00:00Z",
        idle_timeout_s: 3600,
      };
      const { calls } = mockApi([{ method: "GET", path: "/session", body: view }]);
      const qc = makeQueryClient({ retry: false });
      qc.setQueryData(qk.session, { ...view, id: "sess-0" });
      const { unmount } = renderHook(() => useEventStream(true), { wrapper: makeWrapper(qc) });
      openSocket();
      const countAtOpen = sockets().length;

      act(() => closeWith(1006));
      await waitFor(() => expect(qc.getQueryData(qk.session)).toEqual(view), T);
      expect(gets(calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true);

      await act(() => vi.advanceTimersByTimeAsync(1_200));
      expect(sockets()).toHaveLength(countAtOpen + 1);
      unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("aborts a stalled session confirmation after sessionCheck.timeoutMs and still reconnects", async () => {
    const prevTimeout = sessionCheck.timeoutMs;
    sessionCheck.timeoutMs = 50;
    const { fetchMock } = mockApi();
    let sessionChecks = 0;
    let aborted = false;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/session")) {
        sessionChecks += 1;
        return new Promise<Response>((_, reject) => {
          req.signal.addEventListener("abort", () => {
            aborted = true;
            reject(new DOMException("aborted", "AbortError"));
          });
        });
      }
      return fetchMock(req);
    });
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const qc = makeQueryClient({ retry: false });
      qc.setQueryData(qk.session, { authenticated: true });
      const { unmount } = renderHook(() => useEventStream(true), { wrapper: makeWrapper(qc) });
      // Closing with a normal code (1000) before opening (!opened) still triggers session confirmation.
      const countAtStart = sockets().length;
      act(() => closeWith(1000));
      await waitFor(() => expect(sessionChecks).toBe(1), T);

      await act(() => vi.advanceTimersByTimeAsync(80));
      expect(aborted).toBe(true);
      expect(session.get()).toBe("ok");

      await act(() => vi.advanceTimersByTimeAsync(1_200));
      expect(sockets()).toHaveLength(countAtStart + 1);
      unmount();
    } finally {
      vi.useRealTimers();
      sessionCheck.timeoutMs = prevTimeout;
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("recovers missing qk.session on open without activity, and skips extra check when session is already cached", async () => {
    const view = {
      id: "sess-2",
      user: "admin",
      provider: "local",
      created_at: "2026-12-19T00:00:00Z",
      expires_at: "2026-12-20T00:00:00Z",
      idle_timeout_s: 3600,
    };
    const { calls } = mockApi([{ method: "GET", path: "/session", body: view }]);
    const qcEmpty = makeQueryClient({ retry: false });
    const h1 = renderHook(() => useEventStream(true), { wrapper: makeWrapper(qcEmpty) });
    openSocket();
    await waitFor(() => expect(qcEmpty.getQueryData(qk.session)).toEqual(view), T);
    expect(gets(calls, "/session")).toHaveLength(1);
    expect(gets(calls, "/session")[0]!.query.get("activity")).toBe("false");
    h1.unmount();

    const beforeCached = gets(calls, "/session").length;
    const qcCached = makeQueryClient({ retry: false });
    qcCached.setQueryData(qk.session, view);
    const h2 = renderHook(() => useEventStream(true), { wrapper: makeWrapper(qcCached) });
    openSocket();
    await pause(80);
    expect(gets(calls, "/session")).toHaveLength(beforeCached);
    h2.unmount();
  });
});

describe("job event invalidation and report retention", () => {
  it("invalidates targeted bundle status, and refreshes all statuses on dropped > 0", () => {
    const qcBuild = new QueryClient();
    qcBuild.setQueryData(qk.bundle("block-common", "status"), { x: 1 });
    qcBuild.setQueryData(qk.bundle("other", "status"), { x: 1 });
    applyEvent(qcBuild, jobFrame("bundle_build", "block-common", "end"));
    expect(qcBuild.getQueryState(qk.bundle("block-common", "status"))?.isInvalidated).toBe(true);
    expect(qcBuild.getQueryState(qk.bundle("other", "status"))?.isInvalidated).toBe(false);

    const qcDrop = new QueryClient();
    const keys = [
      qk.bundle("other", "status"),
      qk.bundleStatus,
      qk.feedStatus,
      qk.feed("f", "status"),
      qk.feed("f", "runs"),
      qk.providerStatus,
      qk.provider("p", "status"),
    ];
    const untouched = [qk.bundle("other", "versions"), qk.edgeStatus("e1")];
    for (const k of [...keys, ...untouched]) qcDrop.setQueryData(k, { x: 1 });

    applyEvent(qcDrop, jobFrame("feed_ingest", "x", "end"));
    expect(keys.some((k) => qcDrop.getQueryState(k)?.isInvalidated)).toBe(false);

    applyEvent(qcDrop, jobFrame("feed_ingest", "x", "end", { dropped: 1 }));
    for (const k of keys) expect(qcDrop.getQueryState(k)?.isInvalidated, JSON.stringify(k)).toBe(true);
    for (const k of untouched) expect(qcDrop.getQueryState(k)?.isInvalidated, JSON.stringify(k)).toBe(false);
  });

  it("retains at most 50 job reports per job key, keeping the latest report at the end", () => {
    mockApi();
    const qc = new QueryClient();
    const since = nextOrder();
    const { result, unmount } = renderHook(
      () => {
        useEventStream(true);
        return useJobReports(since, (j) => j.kind === "bundle_build");
      },
      { wrapper: makeWrapper(qc) },
    );
    openSocket();

    act(() => {
      for (let i = 0; i < 60; i++) {
        socket().emit(jobFrame("bundle_build", `b-${i}`, "start"));
      }
      // Update an already-retained job (b-30) and verify it moves to the end without duplicating.
      socket().emit(jobFrame("bundle_build", "b-30", "end"));
    });

    const jobIds = result.current.map((r) => r.job);
    expect(result.current).toHaveLength(50);
    expect(new Set(jobIds).size).toBe(50);
    expect(jobIds).not.toContain("bundle_build:b-5");
    expect(jobIds.filter((j) => j === "bundle_build:b-30")).toHaveLength(1);
    expect(result.current.at(-1)?.job).toBe("bundle_build:b-30");
    expect(result.current.at(-1)?.phase).toBe("end");
    unmount();
  });
});
