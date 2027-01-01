import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { onlineManager } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as http from "@/api/http";
import { session } from "@/api/session";
import { shownFilters } from "@/test/address";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { localTime, parseRangeSearchOptional, presetRange } from "../../console/time-span";
import { readLiveQueryWindow } from "./queries";
import { baseQueryRoutes, makeLog, makeTotals, renderLive } from "./queries-test-helpers";

function baseRoutes(extra: Route[] = []): Route[] {
  return baseQueryRoutes(extra, {
    prependExtra: true,
    edges: [
      {
        id: "e-home",
        name: "Home gateway",
        status: { edge: "e-home", online: true, last_seen: "2026-11-24T02:00:00Z", conditions: [] },
      },
      {
        id: "e-office",
        name: "Office gateway",
        status: { edge: "e-office", online: true, last_seen: "2026-11-24T02:00:00Z", conditions: [] },
      },
    ],
    profiles: [
      { id: "family", name: "Family", dns_name: "family", trial_bundles: ["trial-strict"] },
      { id: "guest", name: "Guest", dns_name: "guest" },
    ],
    bundles: [
      { id: "block-common", name: "Block common", purpose: "block", feeds: [] },
      { id: "trial-strict", name: "Trial strict", purpose: "block", feeds: [] },
      { id: "ended-trial", name: "Ended strict", purpose: "block", feeds: [] },
    ],
    knownDevices: [
      { id: "dev-tablet", edge: "e-home", mac: "aa:bb:cc:dd:ee:01", name: "Family tablet", unifi_device: false },
      { id: "dev-shared", edge: "e-home", mac: "aa:bb:cc:dd:ee:02", name: null, unifi_device: false },
      { id: "dev-shared", edge: "e-home", mac: "aa:bb:cc:dd:ee:02", name: "Apple TV", unifi_device: false },
      { id: "dev-shared", edge: "e-office", mac: "aa:bb:cc:dd:ee:03", name: "Conference TV", unifi_device: false },
    ],
  });
}

function setupHeldExport(logId: string, qname: string) {
  const saveSpy = vi.spyOn(http, "saveBlob").mockImplementation(() => undefined);
  const held = deferred<unknown>();
  const exportSignals: AbortSignal[] = [];

  mockApi(
    baseRoutes([
      {
        method: "GET",
        path: "/logs",
        body: (c: Call) => {
          if (c.query.get("limit") === "500") return held.promise;
          return { items: [makeLog({ id: logId, qname, decision: "allow" })], next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
      },
    ]),
  );
  const baseFetch = globalThis.fetch;
  vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    const signal = input instanceof Request ? input.signal : init?.signal;
    if (url.includes("/logs?") && url.includes("limit=500") && signal) {
      exportSignals.push(signal);
    }
    return baseFetch(input, init);
  });
  return { saveSpy, held, exportSignals };
}

function setupFollowClockLogs(logId: string, qname: string) {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));
  mockApi(
    baseRoutes([
      {
        method: "GET",
        path: "/logs",
        body: { items: [makeLog({ id: logId, qname, decision: "allow" })], next_cursor: null },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
      },
    ]),
  );
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("Queries pagination retry and transient Follow coherence (#1243)", () => {
  it("keeps decision filters usable and waits for each count before showing zero", async () => {
    const logs = deferred<unknown>();
    const totals = deferred<unknown>();
    const from = "2026-11-24T00:00:00Z";
    const to = "2026-11-24T02:00:00Z";
    mockApi(baseRoutes([
      { method: "GET", path: "/logs", body: () => logs.promise },
      { method: "GET", path: "/logs/totals", body: () => totals.promise },
    ]));
    renderLive(`/queries?from=${from}&to=${to}`);
    const filters = await screen.findByRole("group", { name: "Filter by decision" });
    expect(within(filters).getByText("Loading query total…")).toBeInTheDocument();
    expect(filters).not.toHaveTextContent("0");
    expect(screen.getByText("Loading result count…")).toBeInTheDocument();
    expect(screen.queryByText(/Showing 0 queries/)).not.toBeInTheDocument();
    fireEvent.click(within(filters).getByRole("button", { name: /blocked/i }));
    expect(within(filters).getByRole("button", { name: /allowed/i })).toHaveAttribute("aria-pressed", "false");

    totals.resolve(makeTotals(from, to, { block: 0 }));
    expect(await within(filters).findByRole("button", { name: "0 blocked" })).toBeInTheDocument();
    expect(screen.getByText("Loading result count…")).toBeInTheDocument();
    logs.resolve({ items: [], next_cursor: null });
    expect(await screen.findByText("Showing 0 queries")).toBeInTheDocument();
  });

  it("retries a failed next page at its cursor without refetching page 1, and preserves first-page retry", async () => {
    const cursors: (string | null)[] = [];
    let failInitial = true;
    let failCursor = true;

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            const cur = c.query.get("cursor");
            cursors.push(cur);
            if (!cur && failInitial) {
              failInitial = false;
              return reply(503, { error: { code: "unavailable", message: "initial outage" } });
            }
            if (cur === "cur-2" && failCursor) {
              failCursor = false;
              return reply(503, { error: { code: "unavailable", message: "page 2 outage" } });
            }
            if (cur === "cur-2") {
              return {
                items: [makeLog({ id: "q-3", qname: "third.example", decision: "allow" })],
                next_cursor: null,
              };
            }
            return {
              items: [
                makeLog({ id: "q-1", qname: "first.example", decision: "allow" }),
                makeLog({ id: "q-2", qname: "second.example", decision: "block" }),
              ],
              next_cursor: "cur-2",
            };
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
        },
      ]),
    );

    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z");

    // Ordinary first-page retry works.
    expect(await screen.findByText(/initial outage/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("first.example")).toBeInTheDocument();
    expect(screen.getByText("second.example")).toBeInTheDocument();

    // Load more fails on cur-2; earlier rows remain visible.
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByText(/page 2 outage/i)).toBeInTheDocument();
    expect(screen.getByText("first.example")).toBeInTheDocument();
    expect(screen.getByText("second.example")).toBeInTheDocument();

    // Retry fetches cur-2 directly instead of restarting from the initial page.
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("third.example")).toBeInTheDocument();
    expect(screen.getAllByText("first.example")).toHaveLength(1);
    expect(screen.getAllByText("second.example")).toHaveLength(1);
    expect(cursors).toEqual([null, null, "cur-2", "cur-2"]);
  });

  it("keeps the count and Load more in place while Follow reads the next window", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));
    let held = false;
    let release = () => {};
    const answer = new Promise<void>((resolve) => {
      release = resolve;
    });
    let reads = 0;
    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: async () => {
            reads += 1;
            if (held) await answer;
            return { items: [makeLog({ id: "q-1", qname: "steady.example", decision: "allow" })], next_cursor: "page-2" };
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) =>
            makeTotals(c.query.get("from")!, c.query.get("to")!, { allow: 5, block: 2, refused: 0, servfail: 0, rewrite: 0 }),
        },
      ]),
    );
    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z");
    expect(await screen.findByText("Showing 1 query (more available)")).toBeInTheDocument();

    held = true;
    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
    const before = reads;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    await waitFor(() => expect(reads).toBeGreaterThan(before));
    // The next window is still on its way.
    expect(screen.getByText("Showing 1 query (more available)")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Load more" })).toHaveAttribute("aria-busy", "false");
    await act(async () => release());
  });

  it("preserves coherent stale rows and totals across separate Follow tick failures, recovers, and never leaks across scope or session changes", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    let logsMode: "ok0" | "fail" | "ok2" | "ok3" | "block-fail" = "ok0";
    let totalsMode: "ok0" | "ok1-unrelated" | "fail" | "ok3" = "ok0";

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            if (c.query.get("decision") === "block" && logsMode === "block-fail") {
              return reply(503, { error: { code: "unavailable", message: "blocked scope failed" } });
            }
            if (logsMode === "fail") {
              return reply(503, { error: { code: "unavailable", message: "rows tick failed" } });
            }
            if (logsMode === "ok2") {
              return {
                items: [makeLog({ id: "q-t2", qname: "tick2.example", decision: "allow" })],
                next_cursor: null,
              };
            }
            if (logsMode === "ok3") {
              return {
                items: [makeLog({ id: "q-t3", qname: "recovered.example", decision: "allow" })],
                next_cursor: null,
              };
            }
            if (c.query.get("cursor") === "cur-follow-2") {
              return {
                items: [makeLog({ id: "q-t0-p2", qname: "stable-t0-page2.example", decision: "allow" })],
                next_cursor: null,
              };
            }
            return {
              items: [makeLog({ id: "q-t0", qname: "stable-t0.example", decision: "allow" })],
              next_cursor: "cur-follow-2",
            };
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => {
            const from = c.query.get("from") ?? "2026-11-24T01:00:00Z";
            const to = c.query.get("to") ?? "2026-11-24T02:00:00Z";
            if (totalsMode === "fail") {
              return reply(503, { error: { code: "unavailable", message: "totals tick failed" } });
            }
            if (totalsMode === "ok1-unrelated") {
              return makeTotals(from, to, { allow: 99, block: 0, refused: 0, servfail: 0, rewrite: 0 });
            }
            if (totalsMode === "ok3") {
              return makeTotals(from, to, { allow: 12, block: 0, refused: 0, servfail: 0, rewrite: 0 });
            }
            return makeTotals(from, to, { allow: 5, block: 2, refused: 0, servfail: 0, rewrite: 0 });
          },
        },
      ]),
    );

    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z");
    expect(await screen.findByText("stable-t0.example")).toBeInTheDocument();
    const chartTotal = () => document.querySelector(".chart-total");
    await waitFor(() => expect(chartTotal()).toHaveTextContent("7"));

    const followSwitch = screen.getByRole("switch", { name: "Follow" });
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");

    // Tick 1: rows fail while totals succeed with 99 -> keep coherent t0 rows AND t0 totals (7, not 99).
    logsMode = "fail";
    totalsMode = "ok1-unrelated";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(await screen.findByText("Follow refresh failed — showing stale results")).toBeInTheDocument();
    expect(screen.getByText("stable-t0.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("7");
    expect(chartTotal()).not.toHaveTextContent("99");

    // Tick 2: rows succeed with tick2.example while totals fail -> keep coherent t0 pair (never mix tick2 rows with t0 totals).
    logsMode = "ok2";
    totalsMode = "fail";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(await screen.findByText(/totals tick failed/i)).toBeInTheDocument();
    expect(screen.getByText("stable-t0.example")).toBeInTheDocument();
    expect(screen.queryByText("tick2.example")).not.toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("7");

    // Tick 3: both succeed -> clears stale banner and renders recovered rows and totals.
    logsMode = "ok3";
    totalsMode = "ok3";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(await screen.findByText("recovered.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("12"));
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();

    // Scope change while failing must NOT keep stale rows from the previous filter scope.
    logsMode = "block-fail";
    const blockedToggle = screen.getByRole("button", { name: /blocked/i });
    fireEvent.click(blockedToggle);
    expect(await screen.findByText(/blocked scope failed/i)).toBeInTheDocument();
    expect(screen.queryByText("recovered.example")).not.toBeInTheDocument();

    // Return to clean scope, verify manual pause while paging keeps page 2 intact.
    logsMode = "ok0";
    fireEvent.click(blockedToggle);
    expect(await screen.findByText("stable-t0.example")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    expect(followSwitch).toHaveAttribute("aria-checked", "false");

    // Session expiry while Follow has a stale snapshot clears stale rows so they cannot leak across sessions.
    fireEvent.click(followSwitch);
    logsMode = "fail";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(await screen.findByText("Follow refresh failed — showing stale results")).toBeInTheDocument();
    act(() => {
      session.set("expired");
    });
    await waitFor(() =>
      expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument(),
    );
  });

  it("surfaces Follow 5xx and connection failures promptly under production retries, recovers automatically and via Retry, and drops stale data on scope change (#1426)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    type LogsMode =
      | "ok0"
      | "fail-503"
      | "fail-conn"
      | "ok-retry-logs"
      | "ok-retry-totals"
      | "ok-retry-both"
      | "ok-unmatched"
      | "ok-auto"
      | "block-503";
    type TotalsMode = "ok0" | "fail-503" | "fail-conn" | "ok-99" | "ok-21" | "ok-33" | "ok-15" | "ok-42";
    let logsMode: LogsMode = "ok0";
    let totalsMode: TotalsMode = "ok0";
    let logCalls = 0;
    let totalCalls = 0;

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            logCalls += 1;
            if (c.query.get("decision") === "block" && logsMode === "block-503") {
              return reply(503, { error: { code: "unavailable", message: "blocked scope failed" } });
            }
            if (logsMode === "fail-503") {
              return reply(503, { error: { code: "unavailable", message: "rows service unavailable" } });
            }
            if (logsMode === "fail-conn") {
              throw new TypeError("Failed to fetch rows");
            }
            if (logsMode === "ok-retry-logs") {
              return { items: [makeLog({ id: "q-rl", qname: "retry-logs.example", decision: "allow" })], next_cursor: null };
            }
            if (logsMode === "ok-retry-totals") {
              return { items: [makeLog({ id: "q-rt", qname: "retry-totals.example", decision: "allow" })], next_cursor: null };
            }
            if (logsMode === "ok-retry-both") {
              return { items: [makeLog({ id: "q-rb", qname: "retry-both.example", decision: "allow" })], next_cursor: null };
            }
            if (logsMode === "ok-unmatched") {
              return { items: [makeLog({ id: "q-u", qname: "unmatched-tick.example", decision: "allow" })], next_cursor: null };
            }
            if (logsMode === "ok-auto") {
              return { items: [makeLog({ id: "q-a", qname: "auto-recovered.example", decision: "allow" })], next_cursor: null };
            }
            return { items: [makeLog({ id: "q-0", qname: "stable-t0.example", decision: "allow" })], next_cursor: null };
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => {
            totalCalls += 1;
            const from = c.query.get("from") ?? "2026-11-24T01:00:00Z";
            const to = c.query.get("to") ?? "2026-11-24T02:00:00Z";
            if (totalsMode === "fail-503") {
              return reply(503, { error: { code: "unavailable", message: "totals service unavailable" } });
            }
            if (totalsMode === "fail-conn") {
              throw new TypeError("Failed to fetch totals");
            }
            const countsByMode: Record<Exclude<TotalsMode, "fail-503" | "fail-conn">, { allow: number; block: number }> = {
              ok0: { allow: 5, block: 2 },
              "ok-99": { allow: 99, block: 0 },
              "ok-21": { allow: 21, block: 0 },
              "ok-33": { allow: 33, block: 0 },
              "ok-15": { allow: 15, block: 0 },
              "ok-42": { allow: 42, block: 0 },
            };
            const counts = countsByMode[totalsMode];
            return makeTotals(from, to, { ...counts, refused: 0, servfail: 0, rewrite: 0 });
          },
        },
      ]),
    );

    const { qc } = renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z", { retry: true });
    expect(await screen.findByText("stable-t0.example")).toBeInTheDocument();
    const chartTotal = () => document.querySelector(".chart-total");
    await waitFor(() => expect(chartTotal()).toHaveTextContent("7"));

    const followSwitch = screen.getByRole("switch", { name: "Follow" });
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    // Let any initial snap-to-now fetch settle before injecting errors (avoids flakiness on slow hosts).
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await waitFor(() => expect(qc.isFetching()).toBe(0));

    const settledParams = shownFilters();
    const expectedFromIso = new Date(settledParams.get("from") ?? "").toISOString();
    const expectedToIso = new Date(settledParams.get("to") ?? "").toISOString();

    // 1. Both endpoints fail with 503 across multiple ticks: stale banner surfaces immediately with exact t0 bounds and 1 request/endpoint/tick.
    logsMode = "fail-503";
    totalsMode = "fail-503";
    const logsBeforeTick1 = logCalls;
    const totalsBeforeTick1 = totalCalls;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    const staleTitle = await screen.findByText("Follow refresh failed — showing stale results");
    const staleAlert = staleTitle.closest('[role="alert"]') as HTMLElement;
    expect(staleAlert).toHaveTextContent(/rows service unavailable/i);
    expect(staleAlert).toHaveTextContent(/totals service unavailable/i);
    expect(staleAlert).toHaveTextContent(/Showing last successful results for/i);
    const boundIsos = Array.from(staleAlert.querySelectorAll("time"), (el) => el.getAttribute("datetime"));
    expect(boundIsos).toEqual([expectedFromIso, expectedToIso]);
    expect(screen.getByText("stable-t0.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("7");
    expect(logCalls - logsBeforeTick1).toBe(1);
    expect(totalCalls - totalsBeforeTick1).toBe(1);

    // Tick 2 still failing 503: stays on coherent t0 results & bounds without background retry buildup.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(screen.getByText("Follow refresh failed — showing stale results")).toBeInTheDocument();
    expect(screen.getByText("stable-t0.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("7");
    expect(logCalls - logsBeforeTick1).toBe(2);
    expect(totalCalls - totalsBeforeTick1).toBe(2);

    // Manual Retry when BOTH endpoints failed refetches both and recovers immediately.
    logsMode = "ok-retry-both";
    totalsMode = "ok-33";
    const logsBeforeBothRetry = logCalls;
    const totalsBeforeBothRetry = totalCalls;
    fireEvent.click(within(staleAlert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("retry-both.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("33"));
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();
    expect(logCalls - logsBeforeBothRetry).toBe(1);
    expect(totalCalls - totalsBeforeBothRetry).toBe(1);

    // 2. Rows-only 503 while totals return 99: keep coherent snapshot (33), then manual Retry recovers rows only.
    logsMode = "fail-503";
    totalsMode = "ok-99";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    const rowsOnlyAlert = (await screen.findByText("Follow refresh failed — showing stale results")).closest(
      '[role="alert"]',
    ) as HTMLElement;
    expect(screen.getByText("retry-both.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("33");
    expect(chartTotal()).not.toHaveTextContent("99");

    logsMode = "ok-retry-logs";
    const totalsBeforeRowsRetry = totalCalls;
    fireEvent.click(within(rowsOnlyAlert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("retry-logs.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("99"));
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();
    expect(totalCalls).toBe(totalsBeforeRowsRetry);

    // 3. Totals-only 503 while rows return retry-totals.example: keep coherent pair, then manual Retry recovers totals only.
    logsMode = "ok-retry-totals";
    totalsMode = "fail-503";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    const totalsOnlyAlert = (await screen.findByText("Follow refresh failed — showing stale results")).closest(
      '[role="alert"]',
    ) as HTMLElement;
    expect(totalsOnlyAlert).toHaveTextContent(/totals service unavailable/i);
    expect(screen.getByText("retry-logs.example")).toBeInTheDocument();
    expect(screen.queryByText("retry-totals.example")).not.toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("99");

    totalsMode = "ok-21";
    const logsBeforeTotalsRetry = logCalls;
    fireEvent.click(within(totalsOnlyAlert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("retry-totals.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("21"));
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();
    expect(logCalls).toBe(logsBeforeTotalsRetry);

    // 4. Totals-only connection error while rows return unmatched-tick.example: keep coherent pair, then automatic recovery on next tick.
    const totalsBeforeConn = totalCalls;
    logsMode = "ok-unmatched";
    totalsMode = "fail-conn";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    // Core gave no answer: the shell's notice says so, and the page adds none of its own.
    expect(await screen.findByText("Picket Core can't be reached")).toBeInTheDocument();
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();
    expect(screen.getByText("retry-totals.example")).toBeInTheDocument();
    expect(screen.queryByText("unmatched-tick.example")).not.toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("21");
    // The rows were answered, so the failed totals are read once more at most.
    expect(totalCalls - totalsBeforeConn).toBeLessThanOrEqual(2);

    logsMode = "ok-auto";
    totalsMode = "ok-15";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(await screen.findByText("auto-recovered.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("15"));
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();

    // 5. Rows-only connection error, then changing filter scope must drop stale results immediately.
    logsMode = "fail-conn";
    totalsMode = "ok-42";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(await screen.findByText("Picket Core can't be reached")).toBeInTheDocument();
    expect(screen.getByText("auto-recovered.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("15");

    logsMode = "block-503";
    fireEvent.click(screen.getByRole("button", { name: /blocked/i }));
    expect(await screen.findByText(/blocked scope failed/i)).toBeInTheDocument();
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();
    expect(screen.queryByText("auto-recovered.example")).not.toBeInTheDocument();
  });

  it("preserves ordinary production retries outside Follow (initial load and after turning Follow off) without retrying 4xx (#1426)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    let logAttempts = 0;
    let totalAttempts = 0;
    let mode: "initial" | "after-follow-off" | "client-400" = "initial";
    let afterOffAttempts = 0;

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            logAttempts += 1;
            if (mode === "client-400" && c.query.get("decision")?.includes("block")) {
              return reply(400, { error: { code: "invalid", message: "bad filter" } });
            }
            if (mode === "after-follow-off" && c.query.get("decision") === "allow") {
              afterOffAttempts += 1;
              if (afterOffAttempts <= 2) {
                return reply(503, { error: { code: "unavailable", message: "transient after pause" } });
              }
              return {
                items: [makeLog({ id: "q-after", qname: "retried-after-pause.example", decision: "allow" })],
                next_cursor: null,
              };
            }
            if (mode === "initial") {
              if (logAttempts === 1) {
                return reply(503, { error: { code: "unavailable", message: "transient 503" } });
              }
              if (logAttempts === 2) {
                throw new TypeError("connection reset");
              }
            }
            return {
              items: [makeLog({ id: "q-ok", qname: "retried-outside-follow.example", decision: "allow" })],
              next_cursor: null,
            };
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => {
            totalAttempts += 1;
            const from = c.query.get("from") ?? "2026-11-24T01:00:00Z";
            const to = c.query.get("to") ?? "2026-11-24T02:00:00Z";
            if (mode === "initial") {
              if (totalAttempts === 1) {
                return reply(503, { error: { code: "unavailable", message: "transient totals 503" } });
              }
              if (totalAttempts === 2) {
                throw new TypeError("totals connection reset");
              }
            }
            return makeTotals(from, to, { allow: 11, block: 0, refused: 0, servfail: 0, rewrite: 0 });
          },
        },
      ]),
    );

    const { qc } = renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z", { retry: true });

    // Advance past 1s + 2s default exponential retry delays while Follow is OFF.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_000);
    });

    expect(await screen.findByText("retried-outside-follow.example")).toBeInTheDocument();
    const chartTotal = () => document.querySelector(".chart-total");
    await waitFor(() => expect(chartTotal()).toHaveTextContent("11"));
    expect(logAttempts).toBe(3);
    expect(totalAttempts).toBe(3);

    // Toggle Follow ON then OFF -> ordinary 5xx retries are restored once Follow is off.
    const followSwitch = screen.getByRole("switch", { name: "Follow" });
    fireEvent.click(followSwitch);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await waitFor(() => expect(qc.isFetching()).toBe(0));
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "false");

    mode = "after-follow-off";
    fireEvent.click(screen.getByRole("button", { name: /allowed/i }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_000);
    });
    expect(await screen.findByText("retried-after-pause.example")).toBeInTheDocument();
    expect(afterOffAttempts).toBe(3);

    // 4xx outside Follow must still NOT retry (makeQueryClient policy preserved).
    mode = "client-400";
    const before400 = logAttempts;
    fireEvent.click(screen.getByRole("button", { name: /blocked/i }));
    expect(await screen.findByText(/bad filter/i)).toBeInTheDocument();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_500);
    });
    expect(logAttempts - before400).toBe(1);
  });

  it("avoids overlapping Follow refreshes during slow ticks or manual Retry and keeps stale results coherent until both settle (#1426)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    let phase: "ok0" | "fail1" | "slow2" | "fail-both" | "slow-retry" = "ok0";
    let slowLogCalls = 0;
    let slowTotalCalls = 0;
    let retryLogCalls = 0;
    let retryTotalCalls = 0;
    const heldLogs = deferred<unknown>();
    const heldTotals = deferred<unknown>();
    const heldRetryLogs = deferred<unknown>();
    const heldRetryTotals = deferred<unknown>();

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: () => {
            if (phase === "fail1" || phase === "fail-both") {
              return reply(503, { error: { code: "unavailable", message: "tick rows failed" } });
            }
            if (phase === "slow2") {
              slowLogCalls += 1;
              return heldLogs.promise;
            }
            if (phase === "slow-retry") {
              retryLogCalls += 1;
              return heldRetryLogs.promise;
            }
            return { items: [makeLog({ id: "q-s0", qname: "stable-t0.example", decision: "allow" })], next_cursor: null };
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => {
            const from = c.query.get("from") ?? "2026-11-24T01:00:00Z";
            const to = c.query.get("to") ?? "2026-11-24T02:00:00Z";
            if (phase === "fail-both") {
              return reply(503, { error: { code: "unavailable", message: "tick totals failed" } });
            }
            if (phase === "fail1") {
              return makeTotals(from, to, { allow: 99, block: 0, refused: 0, servfail: 0, rewrite: 0 });
            }
            if (phase === "slow2") {
              slowTotalCalls += 1;
              return heldTotals.promise;
            }
            if (phase === "slow-retry") {
              retryTotalCalls += 1;
              return heldRetryTotals.promise;
            }
            return makeTotals(from, to, { allow: 5, block: 2, refused: 0, servfail: 0, rewrite: 0 });
          },
        },
      ]),
    );

    const { qc } = renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z", { retry: true });
    expect(await screen.findByText("stable-t0.example")).toBeInTheDocument();
    const chartTotal = () => document.querySelector(".chart-total");
    await waitFor(() => expect(chartTotal()).toHaveTextContent("7"));

    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await waitFor(() => expect(qc.isFetching()).toBe(0));

    // Tick 1 fails rows while totals return 99 -> stale banner + t0 snapshot shown.
    phase = "fail1";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(await screen.findByText("Follow refresh failed — showing stale results")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("7");

    // Tick 2 starts slow requests: stale snapshot & banner stay intact (no blanking or 99 flash) and Retry is disabled while fetching.
    phase = "slow2";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(slowLogCalls).toBe(1);
    expect(slowTotalCalls).toBe(1);
    const staleAlert = screen.getByText("Follow refresh failed — showing stale results").closest('[role="alert"]') as HTMLElement;
    expect(within(staleAlert).getByRole("button", { name: "Retry" })).toBeDisabled();
    expect(screen.getByText("stable-t0.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("7");

    // Even after totals settle and TanStack delivers the 88 result, UI keeps coherent t0 totals (7) until logs settle too.
    const slowParams = shownFilters();
    await act(async () => {
      heldTotals.resolve(
        makeTotals(
          slowParams.get("from") ?? "2026-11-24T01:00:06Z",
          slowParams.get("to") ?? "2026-11-24T02:00:06Z",
          { allow: 88, block: 0, refused: 0, servfail: 0, rewrite: 0 },
        ),
      );
      await vi.advanceTimersByTimeAsync(0);
    });
    await waitFor(() => {
      const activeTotals = qc.getQueryCache().findAll({ queryKey: ["logs", "totals"], type: "active" });
      expect(activeTotals[0]?.state.status).toBe("success");
    });
    expect(screen.getByText("stable-t0.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("7");

    // Another 3s tick fires while logs are still in flight -> must NOT fire overlapping requests.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(slowLogCalls).toBe(1);
    expect(slowTotalCalls).toBe(1);

    // When logs finally settle, UI recovers atomically to slow2 rows and totals.
    await act(async () => {
      heldLogs.resolve({ items: [makeLog({ id: "q-s2", qname: "slow-recovered.example", decision: "allow" })], next_cursor: null });
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(await screen.findByText("slow-recovered.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("88"));
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();

    // A Follow tick must also wait while a manual Retry is in flight (zero overlapping calls).
    phase = "fail-both";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    const retryAlert = (await screen.findByText("Follow refresh failed — showing stale results")).closest(
      '[role="alert"]',
    ) as HTMLElement;
    phase = "slow-retry";
    fireEvent.click(within(retryAlert).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(retryLogCalls).toBe(1));
    await waitFor(() => expect(retryTotalCalls).toBe(1));
    expect(within(retryAlert).getByRole("button", { name: "Retry" })).toBeDisabled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(retryLogCalls).toBe(1);
    expect(retryTotalCalls).toBe(1);

    const retryParams = shownFilters();
    await act(async () => {
      heldRetryLogs.resolve({ items: [makeLog({ id: "q-sr", qname: "retry-settled.example", decision: "allow" })], next_cursor: null });
      heldRetryTotals.resolve(
        makeTotals(
          retryParams.get("from") ?? "2026-11-24T01:00:12Z",
          retryParams.get("to") ?? "2026-11-24T02:00:12Z",
          { allow: 64, block: 0, refused: 0, servfail: 0, rewrite: 0 },
        ),
      );
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(await screen.findByText("retry-settled.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("64"));
    expect(screen.queryByText("Follow refresh failed — showing stale results")).not.toBeInTheDocument();
  });
});

describe("Queries Follow while the browser is offline (#1436)", () => {
  afterEach(() => {
    onlineManager.setOnline(true);
  });

  function setupOfflineFollow() {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));
    const state = {
      rows: "verified.example",
      allow: 40,
      heldTotals: null as ReturnType<typeof deferred<unknown>> | null,
      logCalls: 0,
      totalCalls: 0,
      inFlight: { logs: 0, totals: 0 },
      overlaps: 0,
    };
    const track = async (endpoint: "logs" | "totals", answer: () => unknown) => {
      state.inFlight[endpoint] += 1;
      if (state.inFlight[endpoint] > 1) state.overlaps += 1;
      try {
        return await answer();
      } finally {
        state.inFlight[endpoint] -= 1;
      }
    };
    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: () => {
            state.logCalls += 1;
            return track("logs", () => ({
              items: [makeLog({ id: `q-${state.rows}`, qname: state.rows, decision: "allow" })],
              next_cursor: null,
            }));
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => {
            state.totalCalls += 1;
            const totals = makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? "", {
              allow: state.allow,
              block: 2,
              refused: 0,
              servfail: 0,
              rewrite: 0,
            });
            const held = state.heldTotals;
            return track("totals", () => (held ? held.promise.then(() => totals) : totals));
          },
        },
      ]),
    );
    return state;
  }

  async function startFollow(retry: boolean) {
    const { qc } = renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z", { retry });
    expect(await screen.findByText("verified.example")).toBeInTheDocument();
    await waitFor(() => expect(document.querySelector(".chart-total")).toHaveTextContent("42"));
    const followSwitch = screen.getByRole("switch", { name: "Follow" });
    fireEvent.click(followSwitch);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await waitFor(() => expect(qc.isFetching()).toBe(0));
    return { qc, followSwitch };
  }

  const offlineTitle = "Follow cannot refresh offline — showing stale results";
  const chartTotal = () => document.querySelector(".chart-total");

  const urlTo = () => shownFilters().get("to");

  /** Goes offline for three Follow ticks and returns the window's end after the first and the last. */
  async function goOfflineForThreeTicks() {
    act(() => {
      onlineManager.setOnline(false);
    });
    const ends: (string | null)[] = [];
    for (let tick = 0; tick < 3; tick += 1) {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3_000);
      });
      ends.push(urlTo());
    }
    return { first: ends[0], last: ends[2] };
  }

  it("keeps the last verified rows, totals and bounds marked offline, resumes one request per endpoint and clears only after both succeed", async () => {
    const state = setupOfflineFollow();
    await startFollow(true);
    const verified = shownFilters();
    const verifiedFrom = new Date(verified.get("from") ?? "").toISOString();
    const verifiedTo = new Date(verified.get("to") ?? "").toISOString();
    const before = { logs: state.logCalls, totals: state.totalCalls };

    const ends = await goOfflineForThreeTicks();
    const alert = (await screen.findByText(offlineTitle)).closest('[role="alert"]') as HTMLElement;
    expect(alert).toHaveTextContent(/back online/i);
    expect(Array.from(alert.querySelectorAll("time"), (el) => el.getAttribute("datetime"))).toEqual([
      verifiedFrom,
      verifiedTo,
    ]);
    expect(within(alert).getByRole("button", { name: "Retry" })).toBeDisabled();
    expect(screen.getByText("verified.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("42");
    expect(state.logCalls).toBe(before.logs);
    expect(state.totalCalls).toBe(before.totals);
    // Follow stops advancing after the first paused tick instead of moving the window every 3 seconds.
    expect(ends.first).not.toBe(verified.get("to"));
    expect(ends.last).toBe(ends.first);

    // Reconnect while totals are slow: new rows alone must not replace the verified pair.
    state.rows = "reconnected.example";
    state.allow = 60;
    state.heldTotals = deferred<unknown>();
    const held = state.heldTotals;
    act(() => {
      onlineManager.setOnline(true);
    });
    await waitFor(() => expect(state.totalCalls).toBe(before.totals + 1));
    expect(state.logCalls).toBe(before.logs + 1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6_000);
    });
    expect(screen.getByText(offlineTitle)).toBeInTheDocument();
    expect(screen.getByText("verified.example")).toBeInTheDocument();
    expect(screen.queryByText("reconnected.example")).not.toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("42");
    expect(state.logCalls).toBe(before.logs + 1);
    expect(state.totalCalls).toBe(before.totals + 1);

    state.heldTotals = null;
    await act(async () => {
      held.resolve(undefined);
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(await screen.findByText("reconnected.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("62"));
    expect(screen.queryByText(offlineTitle)).not.toBeInTheDocument();
    expect(state.overlaps).toBe(0);
  });

  it("never reuses an offline snapshot across a scope or session change", async () => {
    setupOfflineFollow();
    await startFollow(true);

    await goOfflineForThreeTicks();
    expect(await screen.findByText(offlineTitle)).toBeInTheDocument();
    // The decision filter changes the list scope only; the paused totals read must not show the old totals either.
    const blockedToggle = screen.getByRole("button", { name: /blocked/i });
    fireEvent.click(blockedToggle);
    await waitFor(() => expect(screen.queryByText(offlineTitle)).not.toBeInTheDocument());
    expect(screen.queryByText("verified.example")).not.toBeInTheDocument();
    expect(screen.queryByText(/Showing last successful results/i)).not.toBeInTheDocument();
    expect(chartTotal()).not.toHaveTextContent("42");
    // Returning to the original scope while still offline does not bring the dropped results back.
    fireEvent.click(screen.getByRole("button", { name: /blocked/i }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(screen.queryByText("verified.example")).not.toBeInTheDocument();
    expect(chartTotal()).not.toHaveTextContent("42");
    expect(screen.queryByText(offlineTitle)).not.toBeInTheDocument();

    act(() => {
      onlineManager.setOnline(true);
    });
    expect(await screen.findByText("verified.example")).toBeInTheDocument();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });

    await goOfflineForThreeTicks();
    expect(await screen.findByText(offlineTitle)).toBeInTheDocument();
    act(() => {
      session.set("expired");
    });
    await waitFor(() => expect(screen.queryByText(offlineTitle)).not.toBeInTheDocument());
    expect(screen.queryByText("verified.example")).not.toBeInTheDocument();
  });

  it("marks the verified window when its own refetch pauses offline and resumes it once on reconnect", async () => {
    const state = setupOfflineFollow();
    const { qc } = await startFollow(true);
    const verified = shownFilters();
    const before = { logs: state.logCalls, totals: state.totalCalls };

    act(() => {
      onlineManager.setOnline(false);
    });
    // An event or focus refetch of the verified window pauses instead of failing.
    act(() => {
      void qc.invalidateQueries({ queryKey: ["logs"] });
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(9_000);
    });
    const alert = (await screen.findByText(offlineTitle)).closest('[role="alert"]') as HTMLElement;
    expect(Array.from(alert.querySelectorAll("time"), (el) => el.getAttribute("datetime"))).toEqual([
      new Date(verified.get("from") ?? "").toISOString(),
      new Date(verified.get("to") ?? "").toISOString(),
    ]);
    expect(screen.getByText("verified.example")).toBeInTheDocument();
    expect(chartTotal()).toHaveTextContent("42");
    expect(urlTo()).toBe(verified.get("to"));
    expect(state.logCalls).toBe(before.logs);

    state.rows = "refetched.example";
    act(() => {
      onlineManager.setOnline(true);
    });
    expect(await screen.findByText("refetched.example")).toBeInTheDocument();
    expect(screen.queryByText(offlineTitle)).not.toBeInTheDocument();
    expect(state.logCalls).toBe(before.logs + 1);
    expect(state.totalCalls).toBe(before.totals + 1);
    expect(state.overlaps).toBe(0);
  });

  it("leaves offline reads outside Follow to the ordinary retry and reconnect behaviour", async () => {
    const state = setupOfflineFollow();
    const { followSwitch } = await startFollow(true);
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "false");
    const before = { logs: state.logCalls, totals: state.totalCalls };
    const url = shownFilters().toString();

    await goOfflineForThreeTicks();
    expect(shownFilters().toString()).toBe(url);
    expect(screen.queryByText(offlineTitle)).not.toBeInTheDocument();
    expect(screen.getByText("verified.example")).toBeInTheDocument();

    state.rows = "manual.example";
    fireEvent.click(screen.getByRole("button", { name: /blocked/i }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(state.logCalls).toBe(before.logs);
    expect(screen.queryByText(offlineTitle)).not.toBeInTheDocument();

    act(() => {
      onlineManager.setOnline(true);
    });
    expect(await screen.findByText("manual.example")).toBeInTheDocument();
    expect(state.logCalls).toBe(before.logs + 1);
    expect(state.overlaps).toBe(0);
  });
});

describe("Queries Follow when a list or totals read stalls (#1521)", () => {
  type Endpoint = "logs" | "totals";
  /** Where the answer stops: before its headers, or in the body of a 200 or a 503. */
  type Stage = "headers" | "success body" | "error body";
  interface StalledRead {
    endpoint: Endpoint;
    signal: AbortSignal;
    /** Lets the rest of a stalled body arrive (a late answer). */
    finish: (text: string) => void;
  }

  const staleTitle = "Follow refresh failed — showing stale results";
  const chartTotal = () => document.querySelector(".chart-total");
  const urlTo = () => shownFilters().get("to");
  const abortReason = (signal: AbortSignal): Error => {
    const reason: unknown = signal.reason;
    return reason instanceof Error ? reason : new DOMException("The operation was aborted.", "AbortError");
  };

  function stalledAnswer(stall: { endpoint: Endpoint; stage: Stage }, signal: AbortSignal, stalled: StalledRead[]) {
    if (stall.stage === "headers") {
      // Like fetch, a request still waiting for its headers fails when its signal aborts.
      stalled.push({ endpoint: stall.endpoint, signal, finish: () => undefined });
      return new Promise<Response>((_, reject) => {
        signal.addEventListener("abort", () => {
          reject(abortReason(signal));
        });
      });
    }
    // Headers arrive, then the body stops. Like fetch, aborting the request errors the body.
    let finish: (text: string) => void = () => undefined;
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        signal.addEventListener("abort", () => {
          c.error(abortReason(signal));
        });
        finish = (text) => {
          if (signal.aborted) return;
          c.enqueue(new TextEncoder().encode(text));
          c.close();
        };
      },
    });
    stalled.push({ endpoint: stall.endpoint, signal, finish: (text) => finish(text) });
    return Promise.resolve(
      new Response(body, {
        status: stall.stage === "error body" ? 503 : 200,
        headers: { "content-type": "application/json" },
      }),
    );
  }

  function setupStallingFollow() {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));
    const state = {
      rows: "verified.example",
      allow: 40,
      stall: null as { endpoint: Endpoint; stage: Stage } | null,
      calls: { logs: 0, totals: 0 },
      stalled: [] as StalledRead[],
    };
    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: () => ({ items: [makeLog({ id: `q-${state.rows}`, qname: state.rows, decision: "allow" })], next_cursor: null }),
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) =>
            makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? "", {
              allow: state.allow,
              block: 2,
              refused: 0,
              servfail: 0,
              rewrite: 0,
            }),
        },
      ]),
    );
    const baseFetch = globalThis.fetch;
    vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const path = new URL(req.url).pathname;
      let endpoint: Endpoint | null = null;
      if (path === "/api/ui/v1/logs") endpoint = "logs";
      else if (path === "/api/ui/v1/logs/totals") endpoint = "totals";
      if (endpoint === null) return baseFetch(input, init);
      state.calls[endpoint] += 1;
      const stall = state.stall;
      if (stall !== null && stall.endpoint === endpoint) return stalledAnswer(stall, req.signal, state.stalled);
      return baseFetch(input, init);
    });
    return state;
  }

  async function startFollow() {
    const { qc } = renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z", { retry: true });
    expect(await screen.findByText("verified.example")).toBeInTheDocument();
    await waitFor(() => expect(chartTotal()).toHaveTextContent("42"));
    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await waitFor(() => expect(qc.isFetching()).toBe(0));
  }

  const cases: [Endpoint, Stage][] = [
    ["logs", "headers"],
    ["logs", "success body"],
    ["logs", "error body"],
    ["totals", "headers"],
    ["totals", "success body"],
    ["totals", "error body"],
  ];

  it.each(cases)(
    "fails a %s read stalled at its %s after the Follow read limit, keeps the verified window marked stale and recovers on the next tick",
    async (endpoint, stage) => {
      const state = setupStallingFollow();
      await startFollow();
      const verified = shownFilters();
      const before = { ...state.calls };

      // The next tick's read of one endpoint stalls; the other answers.
      state.stall = { endpoint, stage };
      state.rows = "unverified.example";
      state.allow = 70;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3_000);
      });
      expect(state.stalled).toHaveLength(1);
      const stalledRead = state.stalled[0]!;
      const stalledTo = urlTo();
      expect(stalledTo).not.toBe(verified.get("to"));

      // A slow read may span Follow ticks: nothing fails yet and no read overlaps it.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(9_000);
      });
      expect(stalledRead.signal.aborted).toBe(false);
      expect(screen.queryByText(staleTitle)).not.toBeInTheDocument();
      expect(state.calls).toEqual({ logs: before.logs + 1, totals: before.totals + 1 });
      expect(urlTo()).toBe(stalledTo);

      // Past the limit the stalled read is cancelled and fails like any other Follow refresh. Real
      // time also moves the clock here, so a later tick may already have sent another stalled read:
      // nothing below depends on how many ticks have passed.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(22_000);
      });
      expect(stalledRead.signal.aborted).toBe(true);
      const alert = (await screen.findByText(staleTitle)).closest('[role="alert"]') as HTMLElement;
      expect(alert).toHaveTextContent(endpoint === "logs" ? "Queries:" : "Totals:");
      expect(alert).toHaveTextContent(/did not finish answering within 30 seconds/);
      expect(Array.from(alert.querySelectorAll("time"), (el) => el.getAttribute("datetime"))).toEqual([
        new Date(verified.get("from") ?? "").toISOString(),
        new Date(verified.get("to") ?? "").toISOString(),
      ]);
      expect(screen.getByText("verified.example")).toBeInTheDocument();
      expect(screen.queryByText("unverified.example")).not.toBeInTheDocument();
      expect(chartTotal()).toHaveTextContent("42");

      // A later tick reads the current window again and clears the notice once both reads succeed.
      // Running past one more limit also ends a stalled read a late tick may have sent.
      state.stall = null;
      state.rows = "recovered.example";
      state.allow = 80;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(36_000);
      });
      expect(await screen.findByText("recovered.example")).toBeInTheDocument();
      await waitFor(() => expect(chartTotal()).toHaveTextContent("82"));
      expect(screen.queryByText(staleTitle)).not.toBeInTheDocument();
      // Every stalled read was cancelled, so none can land later.
      expect(state.stalled.every((read) => read.signal.aborted)).toBe(true);
    },
  );

  it("cancels a stalled read on a scope change, so its late answer never reaches the new scope", async () => {
    const state = setupStallingFollow();
    await startFollow();

    state.stall = { endpoint: "logs", stage: "success body" };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(state.stalled).toHaveLength(1);
    const stalledRead = state.stalled[0]!;

    state.stall = null;
    state.rows = "blocked-scope.example";
    fireEvent.click(screen.getByRole("button", { name: /blocked/i }));
    // Cancelling the read also ends its body, so its answer can never reach the new scope.
    await waitFor(() => expect(stalledRead.signal.aborted).toBe(true));
    expect(await screen.findByText("blocked-scope.example")).toBeInTheDocument();
    expect(screen.queryByText(staleTitle)).not.toBeInTheDocument();
  });

  it("does not time a Follow read while it waits offline to be sent", async () => {
    const state = setupStallingFollow();
    await startFollow();
    try {
      act(() => {
        onlineManager.setOnline(false);
      });
      // Longer than the read limit: the paused read was never sent, so it has not stalled.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(45_000);
      });
      expect(screen.queryByText(staleTitle)).not.toBeInTheDocument();

      state.rows = "back-online.example";
      act(() => {
        onlineManager.setOnline(true);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3_000);
      });
      expect(await screen.findByText("back-online.example")).toBeInTheDocument();
      expect(screen.queryByText(staleTitle)).not.toBeInTheDocument();
    } finally {
      onlineManager.setOnline(true);
    }
  });

  it.each<Endpoint>(["logs", "totals"])(
    "bounds a stalled ordinary %s read when Follow is switched on for the same window",
    async (endpoint) => {
      const state = setupStallingFollow();
      state.stall = { endpoint, stage: "success body" };
      const { qc } = renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z", {
        retry: true,
      });
      await waitFor(() => expect(state.stalled).toHaveLength(1));
      const other: Endpoint = endpoint === "logs" ? "totals" : "logs";
      // The other endpoint has answered: only the stalled read is still out.
      if (other === "logs") expect(await screen.findByText("verified.example")).toBeInTheDocument();
      else await waitFor(() => expect(chartTotal()).toHaveTextContent("42"));
      await waitFor(() => expect(qc.isFetching()).toBe(1));

      // Within the same second, Follow's first window is the one the stalled read is for.
      vi.setSystemTime(Date.parse("2026-11-24T02:00:00.500Z"));
      fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      // The unbounded read is cancelled before the window is read again, bounded; the other
      // endpoint's answer for the window stands.
      await waitFor(() => expect(state.stalled).toHaveLength(2));
      expect(state.stalled[0]!.signal.aborted).toBe(true);
      expect(state.calls).toEqual({ [endpoint]: 2, [other]: 1 });

      // While the bounded read is slow, Follow's ticks wait for it.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(9_000);
      });
      expect(state.stalled[1]!.signal.aborted).toBe(false);
      expect(urlTo()).toBe("2026-11-24T02:00:00Z");

      // Past the limit the bounded read fails, so Follow's ticks go on and a later one recovers.
      state.stall = null;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(30_000);
      });
      expect(state.stalled[1]!.signal.aborted).toBe(true);
      expect(state.stalled[1]!.signal.reason).toMatchObject({ code: "stalled" });
      expect(await screen.findByText("verified.example")).toBeInTheDocument();
      await waitFor(() => expect(chartTotal()).toHaveTextContent("42"));
      expect(urlTo()).not.toBe("2026-11-24T02:00:00Z");
    },
  );

  it("leaves reads outside Follow unbounded", async () => {
    const state = setupStallingFollow();
    state.stall = { endpoint: "logs", stage: "success body" };
    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z", { retry: true });
    await waitFor(() => expect(state.stalled).toHaveLength(1));

    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(state.stalled[0]!.signal.aborted).toBe(false);
    expect(state.calls.logs).toBe(1);
    expect(screen.queryByText("verified.example")).not.toBeInTheDocument();

    await act(async () => {
      state.stalled[0]!.finish(
        JSON.stringify({ items: [makeLog({ id: "q-slow", qname: "slow.example", decision: "allow" })], next_cursor: null }),
      );
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(await screen.findByText("slow.example")).toBeInTheDocument();
  });
});

describe("Queries export cancellation, partial reporting, and click-time stability (#1244)", () => {
  it("aborts in-flight export on unmount and prevents late saveBlob even if a response wins the race", async () => {
    const { saveSpy, held, exportSignals } = setupHeldExport("q-e1", "exp.example");

    const view = renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z");
    expect(await screen.findByText("exp.example")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Export matching queries/i }));
    await waitFor(() => expect(exportSignals.length).toBeGreaterThanOrEqual(1));

    view.unmount();
    expect(exportSignals[0]?.aborted).toBe(true);

    // Even if the underlying promise resolves after unmount, saveBlob must never run.
    await act(async () => {
      held.resolve({ items: [makeLog({ id: "q-late", qname: "late.example", decision: "allow" })], next_cursor: null });
      await Promise.resolve();
    });
    expect(saveSpy).not.toHaveBeenCalled();
  });

  it("stops export on session expiry without saving or leaving a stale error", async () => {
    const { saveSpy, held, exportSignals } = setupHeldExport("q-s1", "sess.example");

    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z");
    expect(await screen.findByText("sess.example")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Export matching queries/i }));
    await waitFor(() => expect(exportSignals.length).toBeGreaterThanOrEqual(1));

    act(() => {
      session.set("expired");
    });
    await waitFor(() => expect(exportSignals[0]?.aborted).toBe(true));

    await act(async () => {
      held.reject(new Error("late failure after expiry"));
      await Promise.resolve();
    });
    expect(saveSpy).not.toHaveBeenCalled();
    expect(screen.queryByText(/late failure after expiry/i)).not.toBeInTheDocument();

    // Re-signing in as the same account recovers with Export enabled and no stale error or notice.
    act(() => {
      session.set("ok");
    });
    const exportBtn = await screen.findByRole("button", { name: /Export matching queries/i });
    expect(exportBtn).toBeEnabled();
    expect(screen.queryByText(/Could not export queries/i)).not.toBeInTheDocument();
  });

  it("distinguishes an exact 10th page from over-cap truncation, keeps click-time bounds across Follow ticks, and handles concurrent errors + retry", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    const savedPayloads: { truncated: boolean; next_cursor?: string; items: unknown[] }[] = [];
    vi.spyOn(http, "saveBlob").mockImplementation((blob) => {
      void blob.text().then((txt) => {
        const parsed: unknown = JSON.parse(txt);
        if (
          parsed &&
          typeof parsed === "object" &&
          "truncated" in parsed &&
          typeof parsed.truncated === "boolean" &&
          "items" in parsed &&
          Array.isArray(parsed.items)
        ) {
          const nextCursor =
            "next_cursor" in parsed && typeof parsed.next_cursor === "string" ? parsed.next_cursor : undefined;
          savedPayloads.push({ truncated: parsed.truncated, next_cursor: nextCursor, items: parsed.items });
        }
      });
    });

    let exportMode: "exact10" | "over10" | "concurrent-fail" | "follow-snapshot" = "exact10";
    const page1Held = deferred<unknown>();
    const exportBounds: { from: string | null; to: string | null; cursor: string | null }[] = [];

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => {
            if (c.query.get("limit") !== "500") {
              return { items: [makeLog({ id: "q-v", qname: "visible.example", decision: "allow" })], next_cursor: null };
            }
            const cursor = c.query.get("cursor");
            exportBounds.push({ from: c.query.get("from"), to: c.query.get("to"), cursor });
            if (exportMode === "concurrent-fail") {
              return reply(503, { error: { code: "unavailable", message: "export logs failed" } });
            }
            if (exportMode === "follow-snapshot") {
              if (!cursor) return page1Held.promise;
              return {
                items: [makeLog({ id: "q-f2", qname: "snap2.example", decision: "allow" })],
                next_cursor: null,
              };
            }
            const page = cursor ? Number(cursor.replace("p", "")) : 1;
            const isLast = page === 10;
            return {
              items: [
                makeLog({ id: `q-${page}-a`, qname: `p${page}a.example`, decision: "allow" }),
                makeLog({ id: `q-${page}-b`, qname: `p${page}b.example`, decision: "block" }),
              ],
              next_cursor: isLast ? (exportMode === "over10" ? "p11" : null) : `p${page + 1}`,
            };
          },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => {
            if (exportMode === "concurrent-fail") {
              return reply(503, { error: { code: "unavailable", message: "export totals failed" } });
            }
            return makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? "");
          },
        },
      ]),
    );

    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z");
    expect(await screen.findByText("visible.example")).toBeInTheDocument();

    // 1. Exact 10 pages ending with next_cursor === null -> truncated: false, no next_cursor, and NO partial notice.
    fireEvent.click(screen.getByRole("button", { name: /Export matching queries/i }));
    await waitFor(() => expect(savedPayloads).toHaveLength(1));
    expect(savedPayloads[0]?.truncated).toBe(false);
    expect(savedPayloads[0]?.next_cursor).toBeUndefined();
    expect(savedPayloads[0]?.items).toHaveLength(20);
    expect(screen.queryByText("Partial query export")).not.toBeInTheDocument();

    // 2. Over 10 pages (page 10 still has next_cursor "p11") -> truncated: true + next_cursor + UI partial notice with exact count and cursor.
    exportMode = "over10";
    fireEvent.click(screen.getByRole("button", { name: /Export matching queries/i }));
    await waitFor(() => expect(savedPayloads).toHaveLength(2));
    expect(savedPayloads[1]?.truncated).toBe(true);
    expect(savedPayloads[1]?.next_cursor).toBe("p11");
    expect(savedPayloads[1]?.items).toHaveLength(20);
    expect(await screen.findByText("Partial query export")).toBeInTheDocument();
    expect(screen.getByText(/Exported 20 queries\. More matching queries remain/i)).toBeInTheDocument();
    expect(screen.getByText("p11")).toBeInTheDocument();

    // 3. Concurrent totals + first-page failure surfaces error, then retry succeeds and clears it.
    exportMode = "concurrent-fail";
    fireEvent.click(screen.getByRole("button", { name: /Export matching queries/i }));
    expect(await screen.findByText(/export (logs|totals) failed/i)).toBeInTheDocument();
    exportMode = "exact10";
    fireEvent.click(screen.getByRole("button", { name: /Export matching queries/i }));
    await waitFor(() => expect(savedPayloads).toHaveLength(3));
    expect(screen.queryByText(/export (logs|totals) failed/i)).not.toBeInTheDocument();

    // 4. Click-time bounds stay stable across Follow ticks during a multi-page export.
    exportBounds.length = 0;
    exportMode = "follow-snapshot";
    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
    fireEvent.click(screen.getByRole("button", { name: /Export matching queries/i }));
    await waitFor(() => expect(exportBounds).toHaveLength(1));
    const clickFrom = exportBounds[0]?.from;
    const clickTo = exportBounds[0]?.to;

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(shownFilters().get("to")).toBe("2026-11-24T02:00:03Z");

    await act(async () => {
      page1Held.resolve({
        items: [makeLog({ id: "q-f1", qname: "snap1.example", decision: "allow" })],
        next_cursor: "p2",
      });
      await Promise.resolve();
    });
    await waitFor(() => expect(savedPayloads).toHaveLength(4));
    expect(exportBounds).toHaveLength(2);
    expect(exportBounds[1]?.from).toBe(clickFrom);
    expect(exportBounds[1]?.to).toBe(clickTo);
  });
});

describe("Queries gateway-disambiguated devices, single-choice fields, and trial-only filter (#1245)", () => {
  it("preserves gateway identity for colliding device IDs, takes several devices and one trial, and limits Trials to active trials", async () => {
    const saveSpy = vi.spyOn(http, "saveBlob").mockImplementation(() => undefined);
    const api = mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: (c: Call) => ({
            items: [
              makeLog({
                id: `q-${c.query.get("cursor") ?? "1"}`,
                qname: "scoped.example",
                decision: "allow",
                edge: c.query.get("edge") ?? "e-home",
              }),
            ],
            next_cursor: c.query.get("cursor") || c.query.get("limit") === "500" ? null : "cur-next",
          }),
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
        },
      ]),
    );

    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z");
    expect(await screen.findByText("scoped.example")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^Filter/i }));
    const deviceGroup = await screen.findByLabelText("Filter by device");
    expect(within(deviceGroup).queryByText("Choose one")).toBeNull();
    expect(deviceGroup.querySelector(".multi-check")).not.toBeNull();

    // Same-device duplicate on e-home is deduplicated, while colliding dev-shared on both gateways stays distinct.
    expect(within(deviceGroup).getAllByRole("button", { name: "Apple TV (Home gateway)" })).toHaveLength(1);
    expect(within(deviceGroup).getByRole("button", { name: "Conference TV (Office gateway)" })).toBeInTheDocument();
    expect(within(deviceGroup).getByRole("button", { name: "Family tablet" })).toBeInTheDocument();

    // Trials filter shows only active trial bundles, not regular block bundles or ended trials.
    fireEvent.click(screen.getByRole("button", { name: /^Trials/i }));
    const trialGroup = await screen.findByLabelText("Filter by trial");
    expect(within(trialGroup).getByText("Choose one")).toBeInTheDocument();
    expect(trialGroup.querySelector(".multi-check")).toBeNull();
    expect(within(trialGroup).getByRole("button", { name: "Trial strict" })).toBeInTheDocument();
    expect(within(trialGroup).queryByRole("button", { name: "Block common" })).not.toBeInTheDocument();
    expect(within(trialGroup).queryByRole("button", { name: "Ended strict" })).not.toBeInTheDocument();

    // Select colliding device on Office gateway -> URL, chips, rows, totals, paging and export all carry edge+device.
    fireEvent.click(screen.getByRole("button", { name: /^Devices/i }));
    const activeDeviceGroup = await screen.findByLabelText("Filter by device");
    fireEvent.click(within(activeDeviceGroup).getByRole("button", { name: "Conference TV (Office gateway)" }));
    await waitFor(() => {
      const p = shownFilters();
      expect(p.get("gateway")).toBe("e-office");
      expect(p.get("device")).toBe("dev-shared");
    });
    expect(
      screen.getByRole("button", { name: /Clear device filter Conference TV \(Office gateway\)/i }),
    ).toBeInTheDocument();
    expect(
      screen.getAllByRole("button", { name: /Clear gateway filter Office gateway/i }).length,
    ).toBeGreaterThanOrEqual(1);

    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    await waitFor(() =>
      expect(
        api.calls.some(
          (c) =>
            c.path === "/logs" &&
            c.query.get("cursor") === "cur-next" &&
            c.query.get("edge") === "e-office" &&
            c.query.get("device") === "dev-shared",
        ),
      ).toBe(true),
    );
    fireEvent.click(screen.getByRole("button", { name: /Export matching queries/i }));
    await waitFor(() => expect(saveSpy).toHaveBeenCalledTimes(1));
    expect(
      api.calls.some(
        (c) =>
          c.path === "/logs" &&
          c.query.get("limit") === "500" &&
          c.query.get("edge") === "e-office" &&
          c.query.get("device") === "dev-shared",
      ),
    ).toBe(true);
    expect(
      api.calls.some(
        (c) =>
          c.path === "/logs/totals" &&
          c.query.get("edge") === "e-office" &&
          c.query.get("device") === "dev-shared",
      ),
    ).toBe(true);

    // Clearing the gateway chip while an ambiguous device is active also clears the ambiguous device.
    fireEvent.click(screen.getAllByRole("button", { name: /Clear gateway filter Office gateway/i })[0]!);
    await waitFor(() => {
      const p = shownFilters();
      expect(p.get("gateway")).toBeNull();
      expect(p.get("device")).toBeNull();
    });

    // One request names one gateway. A device whose ID another gateway uses too can't stay beside one of another gateway.
    fireEvent.click(screen.getByRole("button", { name: /^Filter/i }));
    const deviceGroup2 = await screen.findByLabelText("Filter by device");
    fireEvent.click(within(deviceGroup2).getByRole("button", { name: "Conference TV (Office gateway)" }));
    await waitFor(() => expect(shownFilters().get("gateway")).toBe("e-office"));
    fireEvent.click(within(deviceGroup2).getByRole("button", { name: "Family tablet" }));
    await waitFor(() => {
      const p = shownFilters();
      expect(p.get("gateway")).toBeNull();
      expect(p.get("device")).toBe("dev-tablet");
    });

    // Several profiles go to Core as one list, and each has a chip of its own.
    const values = (name: string) => shownFilters().get(name);
    fireEvent.click(screen.getByRole("button", { name: /^Profiles/ }));
    const profiles = within(await screen.findByLabelText("Filter by profile")).getAllByRole("button").slice(1, 3);
    for (const option of profiles) fireEvent.click(option);
    await waitFor(() => expect(values("profile")?.split(",")).toHaveLength(2));
    const both = values("profile");
    await waitFor(() => expect(api.calls.some((c) => c.path === "/logs" && c.query.get("profile") === both)).toBe(true));
    const chips = screen.getAllByRole("button", { name: /Clear profile filter/ });
    expect(chips).toHaveLength(2);
    fireEvent.click(chips[0]!);
    await waitFor(() => expect(values("profile")).toBe(both?.split(",")[1]));

    // The gateway is a choice of its own, and ends what was chosen on another one.
    fireEvent.click(screen.getByRole("button", { name: /^Filter/i }));
    fireEvent.click(await screen.findByRole("button", { name: /^Gateways/ }));
    fireEvent.click(within(await screen.findByLabelText("Filter by gateway")).getByRole("button", { name: "Office gateway" }));
    await waitFor(() => expect(values("gateway")).toBe("e-office"));
    expect(values("device")).toBeNull();
  });

  it("filters by several networks, keeps one that UniFi no longer lists, and clears each on its own", async () => {
    const api = mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/unifi/networks",
          body: [
            { purpose: "corporate", enabled: true, id: "net-kids", edge: "e-home", name: "Kids" },
            { purpose: "corporate", enabled: true, id: "net-shared", edge: "e-home", name: "Guests" },
            { purpose: "corporate", enabled: true, id: "net-shared", edge: "e-office", name: "Visitors" },
          ],
        },
        { method: "GET", path: "/logs", body: { items: [makeLog({ id: "q-net", qname: "net.example", decision: "allow" })], next_cursor: null } },
        { method: "GET", path: "/logs/totals", body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? "") },
      ]),
    );
    renderLive("/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z&network=net-gone");
    expect(await screen.findByText("net.example")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Clear network filter net-gone" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^Filter/i }));
    fireEvent.click(await screen.findByRole("button", { name: /^Networks/ }));
    const group = within(await screen.findByLabelText("Filter by network"));
    expect(group.getByRole("button", { name: "net-gone" })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(group.getByRole("button", { name: "Guests, Visitors (Home gateway, Office gateway)" }));
    await waitFor(() => expect(shownFilters().get("network")).toBe("net-gone,net-shared"));
    for (const path of ["/logs", "/logs/totals"]) {
      await waitFor(() => expect(api.calls.some((c) => c.path === path && c.query.get("network") === "net-gone,net-shared")).toBe(true));
    }
    fireEvent.click(screen.getByRole("button", { name: "Clear network filter net-gone" }));
    await waitFor(() => expect(shownFilters().get("network")).toBe("net-shared"));
  });

  it("supports retained ended-trial links and missing device inventory fallbacks", async () => {
    mockApi(
      baseRoutes([
        { method: "GET", path: "/unifi/known-devices", body: [] },
        {
          method: "GET",
          path: "/logs",
          body: { items: [makeLog({ id: "q-ret", qname: "retained.example", decision: "allow" })], next_cursor: null },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
        },
      ]),
    );

    renderLive(
      "/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z&gateway=e-office&device=dev-missing&would_block=ended-trial",
    );
    expect(await screen.findByText("retained.example")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Clear device filter dev-missing/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Clear trial filter Ended strict/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^Filter/i }));
    const deviceGroup = await screen.findByLabelText("Filter by device");
    expect(within(deviceGroup).getByRole("button", { name: "dev-missing (Office gateway)" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    fireEvent.click(screen.getByRole("button", { name: /^Trials/i }));
    const trialGroup = await screen.findByLabelText("Filter by trial");
    expect(within(trialGroup).getByRole("button", { name: "Ended strict (ended)" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
  });
});

describe("Queries and Overview time bounds, retention presets, history, and scoped links (#1246)", () => {
  it("validates preset duration, historical recency, and zoom parent containment", () => {
    const now = Date.parse("2026-11-24T02:00:00Z");
    const fallback = presetRange(24, now);

    // 1-hour span labelled window=6h must stay Custom without adopting 6h.
    const badPreset = readLiveQueryWindow(
      { window: "6h", from: "2026-11-24T01:00:00Z", to: "2026-11-24T02:00:00Z" },
      fallback,
      now,
    );
    expect(badPreset.activeSpan.hours).toBeUndefined();
    expect(badPreset.activeSpan.from).toBe(Date.parse("2026-11-24T01:00:00Z"));
    expect(badPreset.activeSpan.to).toBe(Date.parse("2026-11-24T02:00:00Z"));

    // Disjoint zoom parent must be ignored as a zoom while keeping the explicit child interval.
    const disjoint = readLiveQueryWindow(
      {
        window: "6h",
        from: "2026-11-24T01:00:00Z",
        to: "2026-11-24T02:00:00Z",
        parentFrom: "2026-11-23T00:00:00Z",
        parentTo: "2026-11-23T06:00:00Z",
      },
      fallback,
      now,
    );
    expect(disjoint.zoomed).toBe(false);
    expect(disjoint.activeSpan.from).toBe(Date.parse("2026-11-24T01:00:00Z"));
    expect(disjoint.activeSpan.to).toBe(Date.parse("2026-11-24T02:00:00Z"));

    // Historical 1-hour bookmark stays Custom on both Queries and Overview parsers.
    const historical = readLiveQueryWindow(
      { window: "1h", from: "2026-11-20T01:00:00Z", to: "2026-11-20T02:00:00Z" },
      fallback,
      now,
    );
    expect(historical.activeSpan.hours).toBeUndefined();
    expect(historical.presetHours).toBe(1);

    const overviewHist = parseRangeSearchOptional(
      new URLSearchParams("window=1h&from=2026-11-20T01:00:00Z&to=2026-11-20T02:00:00Z"),
      now,
    );
    expect(overviewHist).toEqual({
      from: Date.parse("2026-11-20T01:00:00Z"),
      to: Date.parse("2026-11-20T02:00:00Z"),
    });
  });

  it("shows distinct retention floors with equal durations, hides presets past short retention, and syncs ranges across Overview, Queries, and scoped links", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/coverage",
          body: {
            query_logs: { retained_from: "2026-11-23T18:00:00Z", retention_s: 43200, sample_s: null },
            dnssec_results: { retained_from: "2026-11-23T18:00:00Z", retention_s: 43200, sample_s: null },
            metrics: { retained_from: "2026-11-23T14:00:00Z", retention_s: 43200, sample_s: 300 },
            alerts: { retained_from: null, retention_s: null, sample_s: null },
          },
        },
        {
          method: "GET",
          path: "/metrics",
          body: (c: Call) => ({
            step_s: 300,
            range: {
              from: c.query.get("from") ?? "2026-11-24T01:00:00Z",
              to: c.query.get("to") ?? "2026-11-24T02:00:00Z",
              step_s: 300,
              retained_from: "2026-11-23T14:00:00Z",
              clipped: false,
              complete: true,
              incomplete_reason: null,
            },
            series: [],
          }),
        },
        {
          method: "GET",
          path: "/query-summary",
          body: (c: Call) => ({
            total: 10,
            by_decision: { allow: 8, block: 2, refused: 0, servfail: 0, rewrite: 0 },
            complete: true,
            from: c.query.get("from") ?? "",
            to: c.query.get("to") ?? "",
            over_time: [],
            step_s: 300,
            most: { names: [], blocked_names: [], devices: [], profiles: [{ id: "family", count: 10 }] },
          }),
        },
        {
          method: "GET",
          path: "/logs",
          body: { items: [makeLog({ id: "q-r1", qname: "sync.example", decision: "allow" })], next_cursor: null },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
        },
      ]),
    );

    renderLive("/overview?window=1h");
    await screen.findByRole("heading", { name: "Overview" });

    // Overview time picker hides presets longer than 12h and displays BOTH metrics and query log floors even when durations match.
    fireEvent.click(screen.getByRole("button", { name: "Time range" }));
    expect(await screen.findByRole("button", { name: "Last hour" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Last 6 hours" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Last 24 hours" })).not.toBeInTheDocument();
    expect(screen.getByText(/Metrics retained 12 h .*Query logs retained 12 h/i)).toBeInTheDocument();

    // Navigate to Queries, change range to Last 6 hours, then navigate back to Overview -> Overview keeps 6h.
    fireEvent.click(screen.getByRole("link", { name: "Queries" }));
    expect(await screen.findByText("sync.example")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Time range" }));
    expect(await screen.findByText(/Query logs retained 12 h/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Last 24 hours" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Last 6 hours" }));
    await waitFor(() => expect(shownFilters().get("window")).toBe("6h"));

    // Sidebar re-entry into Queries keeps 6h instead of reverting to Overview's earlier 1h.
    vi.setSystemTime(Date.parse("2026-11-24T03:00:00Z"));
    fireEvent.click(screen.getByRole("link", { name: "Queries" }));
    await waitFor(() => expect(shownFilters().get("to")).toBe("2026-11-24T03:00:00Z"));
    expect(shownFilters().get("from")).toBe("2026-11-23T21:00:00Z");
    expect(shownFilters().get("window")).toBe("6h");

    // Leaving Queries for Overview keeps Last 6 hours instead of reverting to Last 24 hours.
    fireEvent.click(screen.getByRole("link", { name: "Overview" }));
    await screen.findByRole("heading", { name: "Overview" });
    expect(shownFilters().get("window")).toBe("6h");
    expect(screen.getByRole("button", { name: "Time range" })).toHaveTextContent("Last 6 hours");

    // Scoped Queries links on Overview carry the active non-default 6h range.
    const viewInQueriesLinks = await screen.findAllByRole("link", { name: /View in Queries/i });
    const scopedLink = viewInQueriesLinks.find((el) => el.getAttribute("href")?.includes("window=6h"));
    expect(scopedLink).toBeDefined();
  });

  it("keeps a preset live on other pages when a row is opened after its pinned window has aged", async () => {
    setupFollowClockLogs("q-p1", "preset.example");
    const view = renderLive("/queries");
    fireEvent.click(await screen.findByRole("button", { name: "Time range" }));
    fireEvent.click(await screen.findByRole("button", { name: "Last 6 hours" }));
    await waitFor(() => expect(shownFilters().get("window")).toBe("6h"));

    vi.setSystemTime(Date.parse("2026-11-24T02:05:00Z"));
    fireEvent.click(await screen.findByRole("link", { name: /preset\.example/i }));
    expect(await screen.findByRole("complementary", { name: "Details" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("href", expect.stringContaining("window=6h"));
    view.unmount();

    // A dated bookmark stays the fixed range it names.
    renderLive("/queries?window=1h&from=2026-11-20T01:00:00Z&to=2026-11-20T02:00:00Z");
    fireEvent.click(await screen.findByRole("link", { name: /preset\.example/i }));
    expect(await screen.findByRole("complementary", { name: "Details" })).toBeInTheDocument();
    const href = screen.getByRole("link", { name: "Overview" }).getAttribute("href") ?? "";
    expect(href).toContain("from=2026-11-20T01");
    expect(href).not.toContain("window=");
  });

  it("preserves zoomed interval for Back when enabling Follow and keeps ticks out of history", async () => {
    setupFollowClockLogs("q-z1", "zoomed.example");

    const zoomedUrl =
      "/queries?window=6h&from=2026-11-23T20%3A00%3A00Z&to=2026-11-23T23%3A00%3A00Z&parent_from=2026-11-23T20%3A00%3A00Z&parent_to=2026-11-24T02%3A00%3A00Z";
    renderLive(zoomedUrl);
    expect(await screen.findByRole("button", { name: "Reset zoom" })).toBeInTheDocument();

    const pushSpy = vi.spyOn(window.history, "pushState");
    const followSwitch = screen.getByRole("switch", { name: "Follow" });
    expect(followSwitch).toHaveAttribute("aria-checked", "false");

    // Enabling Follow from a zoomed interval pushes one history entry and keeps 6h duration; ticks use replaceState.
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    expect(pushSpy).toHaveBeenCalledTimes(1);
    expect(shownFilters().get("parent_from")).toBeNull();
    expect(shownFilters().get("window")).toBe("6h");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(6_000);
    });
    expect(pushSpy).toHaveBeenCalledTimes(1);

    // Browser Back returns to the zoomed interval with Follow paused.
    window.history.replaceState({ picketIndex: 0 }, "", zoomedUrl);
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
    });
    expect(await screen.findByRole("button", { name: "Reset zoom" })).toBeInTheDocument();
    expect(followSwitch).toHaveAttribute("aria-checked", "false");
  });

  it("preserves custom and zoomed intervals for Back on Follow, keeps ticks out of history, and handles Custom cancel & local-time validation", async () => {
    setupFollowClockLogs("q-h1", "hist.example");

    // Reopening a dated 1-hour bookmark shows Custom (not Last hour).
    renderLive("/queries?window=1h&from=2026-11-20T01:00:00Z&to=2026-11-20T02:00:00Z");
    expect(await screen.findByText("hist.example")).toBeInTheDocument();
    const picker = screen.getByRole("button", { name: "Time range" });
    expect(picker).toHaveTextContent("Custom");

    // Enabling Follow from a custom/historical interval pushes once; subsequent 3s ticks use replaceState.
    const pushSpy = vi.spyOn(window.history, "pushState");
    const followSwitch = screen.getByRole("switch", { name: "Follow" });
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    expect(pushSpy).toHaveBeenCalledTimes(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(6_000);
    });
    expect(pushSpy).toHaveBeenCalledTimes(1);

    // Custom range Cancel leaves range unchanged; < 60s range is rejected; exact 60s range is accepted.
    fireEvent.click(picker);
    fireEvent.click(await screen.findByRole("button", { name: "Custom" }));
    const fromInput = screen.getByLabelText("From");
    const toInput = screen.getByLabelText("To");
    const beforeSearch = window.location.search;
    const endMs = Date.parse("2026-11-24T01:30:00Z");
    fireEvent.change(fromInput, { target: { value: localTime(endMs - 30_000) } });
    fireEvent.change(toInput, { target: { value: localTime(endMs) } });
    expect(screen.getByText(/at least one minute/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(window.location.search).toBe(beforeSearch);

    // Reopen Custom and apply an exact 60-second boundary interval.
    fireEvent.click(picker);
    fireEvent.click(await screen.findByRole("button", { name: "Custom" }));
    fireEvent.change(screen.getByLabelText("From"), { target: { value: localTime(endMs - 60_000) } });
    fireEvent.change(screen.getByLabelText("To"), { target: { value: localTime(endMs) } });
    const applyBtn = screen.getByRole("button", { name: "Apply" });
    expect(applyBtn).toBeEnabled();
    fireEvent.click(applyBtn);
    await waitFor(() => expect(shownFilters().get("from")).toBe("2026-11-24T01:29:00Z"));
    expect(shownFilters().get("to")).toBe("2026-11-24T01:30:00Z");
  });
});

describe("inline and background lookup history and query investigation (#1190)", () => {
  it("filters Queries by lookup_provider with honest trace coverage, links providers in Overview and Timeline, and shows background verdicts on lookup provider pages", async () => {
    const providers = [
      { id: "prov-inline", name: "Inline DNS", module: "dns", category: "security", config: {} },
      { id: "prov-bg", name: "Async Intel", module: "http_json", category: "security", config: {} },
    ];
    const baseRec = {
      edge: "e1",
      boot: "b1",
      listener: "lan",
      proto: "udp",
      source_addr: "192.0.2.5",
      device: null,
      profile: "home",
      qtype: "A",
      rcode: "NOERROR",
      do: false,
      tc: false,
      truncated: false,
      incomplete: false,
      answer_missing: false,
      answers: ["198.51.100.20"],
      cname: [],
      cold_unchecked: [],
      targets: [],
      reason: null,
    };
    const bgOnlyRec = {
      ...baseRec,
      id: "q-bg-only",
      seq: 1,
      ts: "2026-11-24T01:25:00Z",
      qname: "bg-only.example",
      decision: "allow",
      has_trace: true,
      has_inline_lookups: false,
      has_background_lookups: true,
      provider_lookups: [],
      provider_async_lookups: [
        {
          provider: "prov-bg",
          outcome: "block",
          shared: true,
          prior_failures: 1,
          queued_us: 1000,
          start_us: 2000,
          end_us: 17000,
        },
      ],
    };
    const mixedRec = {
      ...baseRec,
      id: "q-mixed",
      seq: 2,
      ts: "2026-11-24T01:24:00Z",
      qname: "mixed.example",
      decision: "allow",
      has_trace: true,
      has_inline_lookups: true,
      has_background_lookups: true,
      provider_lookups: [
        {
          provider: "prov-inline",
          verdict: "clean",
          score: null,
          reason: null,
          detail: null,
          source: "provider",
          ms: 5,
          timed_out: false,
          retry: false,
        },
      ],
      provider_async_lookups: [
        {
          provider: "prov-bg",
          outcome: "clean",
          shared: false,
          prior_failures: 0,
          queued_us: 500,
          start_us: 1000,
          end_us: 9000,
        },
        {
          provider: "prov-gone",
          outcome: "timeout",
          shared: false,
          prior_failures: 0,
          queued_us: 500,
          start_us: 1000,
          end_us: 50000,
        },
      ],
    };
    const untracedRec = {
      ...baseRec,
      id: "q-untraced",
      seq: 3,
      ts: "2026-11-24T01:23:00Z",
      qname: "untraced.example",
      decision: "allow",
      provider_lookups: [],
      provider_async_lookups: [],
    };
    const tracedEmptyRec = {
      ...baseRec,
      id: "q-traced-empty",
      seq: 4,
      ts: "2026-11-24T01:22:00Z",
      qname: "traced-empty.example",
      decision: "allow",
      has_trace: true,
      has_inline_lookups: false,
      has_background_lookups: false,
      provider_lookups: [],
      provider_async_lookups: [],
    };

    const makeDetail = (
      rec: Record<string, unknown> & { provider_lookups: unknown[] },
      trace: unknown,
      asyncWaterfall: unknown,
    ) => ({
      ...rec,
      response: { decoded: null, records: [], incomplete: false, approximate: false },
      answer: null,
      answer_id: null,
      lookups: rec.provider_lookups,
      would_blocks: [],
      trace,
      async_waterfall: asyncWaterfall,
      us: { total: 4000 },
      context: {
        profile_selection: { listener: "lan", reason: "network_profile" },
        policy: { bundles: {}, edge_config: "cfg1", edge_config_recorded: "cfg1" },
        since: { profile_changed: false, bundle_changed: [], complete: true },
      },
      attribution: null,
    });

    const api = mockApi([
      { method: "GET", path: "/edges", pure: true, body: { items: [{ id: "e1", name: "Home gateway" }], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/known-devices", pure: true, body: [] },
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/logs",
        pure: true,
        body: (c: Call) => {
          if (c.query.get("lookup_provider") === "prov-bg") {
            return { items: [bgOnlyRec, mixedRec], next_cursor: null };
          }
          return { items: [bgOnlyRec, mixedRec, untracedRec, tracedEmptyRec], next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/logs/totals",
        pure: true,
        body: {
          total: 2,
          by_decision: { allow: 2, block: 0, refused: 0, rewrite: 0, servfail: 0 },
          complete: true,
          from: "2026-11-23T01:30:00Z",
          to: "2026-11-24T01:30:00Z",
          over_time: [],
          step_s: 3600,
          most: null,
        },
      },
      {
        method: "GET",
        path: "/logs/q-mixed",
        pure: true,
        body: makeDetail(
          mixedRec,
          {
            truncated: false,
            spans: [
              { id: 1, operation: "provider", source: "prov-inline", outcome: "clean", start_us: 100, duration_us: 3000 },
            ],
          },
          { truncated: false, spans: mixedRec.provider_async_lookups },
        ),
      },
      {
        method: "GET",
        path: "/logs/q-untraced",
        pure: true,
        body: makeDetail(untracedRec, null, null),
      },
      {
        method: "GET",
        path: "/logs/q-traced-empty",
        pure: true,
        body: makeDetail(
          tracedEmptyRec,
          { truncated: false, spans: [{ id: 1, operation: "admission", outcome: "ok", start_us: 0, duration_us: 50 }] },
          null,
        ),
      },
      {
        method: "GET",
        path: "/lookup-providers/prov-bg/status",
        pure: true,
        body: {
          provider: "prov-bg",
          module: "http_json",
          cache_generation: "gen-bg1",
          state: "active",
          retry_at: null,
          breaker: "closed",
          paused_until: null,
          calls: 2,
          errors: 0,
          timeouts: 0,
          rejected: 0,
          refused: 0,
          auth_errors: 0,
          cache_hits: 0,
          cache_misses: 2,
          error_rate: 0,
          latency_ms: null,
          queue: 0,
          queue_by_reason: {},
          verdicts: 1,
          tombstones: 0,
          blocks: 1,
          verdict_set: null,
          last_self_test: null,
          self_test: null,
          open_alert_id: null,
          open_alerts: [],
          flush_state: "confirmed",
          flush_history: [],
          limits: { max_inflight: 64, rps: 50, burst: 300 },
          instances: [],
        },
      },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
    ]);

    // 1. Queries with lookup_provider shows its background rows, the coverage notice, and passes lookup_provider to /logs & /logs/totals.
    const view1 = renderLive("/queries?lookup_provider=prov-bg&from=2026-11-23T01%3A30%3A00Z&to=2026-11-24T01%3A30%3A00Z");
    expect(await screen.findByText("bg-only.example")).toBeInTheDocument();
    expect(screen.getByText(/Background lookup history depends on edge request tracing/i)).toBeInTheDocument();
    expect(screen.getByText(/· Background lookup/i)).toBeInTheDocument();
    expect(screen.getByText(/· Inline \+ background lookup/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Clear lookup filter Async Intel/i })).toBeInTheDocument();
    expect(api.calls.some((c) => c.path === "/logs" && c.query.get("lookup_provider") === "prov-bg")).toBe(true);
    expect(api.calls.some((c) => c.path === "/logs/totals" && c.query.get("lookup_provider") === "prov-bg")).toBe(true);

    // 2. Open mixed query: Overview & Timeline link verified inline & background providers and mark deleted provider safely.
    fireEvent.click(screen.getByRole("link", { name: /mixed\.example/i }));
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByRole("heading", { name: "Inline lookup providers" })).toBeInTheDocument();
    expect(within(inspector).getByRole("heading", { name: "Background lookups (after answer)" })).toBeInTheDocument();
    // A provider's page shows the same time range.
    const carried = "?from=2026-11-23T01:30:00.000Z&to=2026-11-24T01:30:00.000Z";
    expect(within(inspector).getByRole("link", { name: /Inline DNS/i })).toHaveAttribute("href", "/lookup-providers/prov-inline" + carried);
    expect(within(inspector).getByRole("link", { name: /Async Intel/i })).toHaveAttribute("href", "/lookup-providers/prov-bg" + carried);
    expect(within(inspector).getByText(/prov-gone/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/\(deleted provider\)/i)).toBeInTheDocument();
    expect(within(inspector).queryByRole("link", { name: /prov-gone/i })).not.toBeInTheDocument();

    fireEvent.click(within(inspector).getByRole("tab", { name: "Timeline" }));
    const timelinePanel = await within(inspector).findByRole("tabpanel", { name: "Timeline" });
    expect(await within(timelinePanel).findByRole("link", { name: "Inline DNS" })).toHaveAttribute("href", "/lookup-providers/prov-inline" + carried);
    expect(within(timelinePanel).getByRole("link", { name: "Async Intel" })).toHaveAttribute("href", "/lookup-providers/prov-bg" + carried);
    expect(within(timelinePanel).getByText(/\(deleted provider\)/i)).toBeInTheDocument();
    expect(within(timelinePanel).queryByRole("link", { name: /prov-gone/i })).not.toBeInTheDocument();
    view1.unmount();

    // 3. The Timeline distinguishes untraced vs traced-empty.
    const view2 = renderLive("/queries?from=2026-11-23T01%3A30%3A00Z&to=2026-11-24T01%3A30%3A00Z");
    fireEvent.click(await screen.findByRole("link", { name: /untraced\.example/i }));
    const inspUntraced = await screen.findByRole("complementary", { name: "Details" });
    fireEvent.click(await within(inspUntraced).findByRole("tab", { name: "Timeline" }));
    expect(
      await within(inspUntraced).findByText(/Background lookup timings are unavailable because no edge request trace was captured/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: /traced-empty\.example/i }));
    const inspTraced = await screen.findByRole("complementary", { name: "Details" });
    fireEvent.click(await within(inspTraced).findByRole("tab", { name: "Timeline" }));
    expect(
      await within(inspTraced).findByText(/Request trace retained; no background lookups were recorded for this query/i),
    ).toBeInTheDocument();
    view2.unmount();

    // 4. Lookup provider inspector shows background-only verdicts beside the outcome of the query.
    const view3 = renderLive("/lookup-providers/prov-bg");
    const lookupInspector = await screen.findByRole("complementary", { name: "Details" });
    const bgLink = await within(lookupInspector).findByRole("link", { name: /bg-only\.example/i });
    expect(bgLink).toHaveTextContent(/Block · after answering · shared · 1 prior failure · 15 msAllowed$/);
    expect(within(lookupInspector).getByRole("link", { name: "View in Queries" })).toHaveAttribute("href", "/queries?lookup_provider=prov-bg");
    view3.unmount();
  });
});
