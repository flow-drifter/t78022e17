import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as http from "@/api/http";
import { session } from "@/api/session";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { localTime, parseRangeSearchOptional, presetRange } from "../../console/time-span";
import { LiveApp } from "./app";
import { readLiveQueryWindow } from "./queries";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeLog(overrides: Partial<Record<string, unknown>> & { id: string; qname: string; decision: string }) {
  return {
    ts: "2026-11-24T01:30:00Z",
    edge: "e-home",
    boot: "boot1",
    seq: 1,
    listener: "lan",
    proto: "udp",
    source_addr: "192.0.2.15",
    device: "aa:bb:cc:dd:ee:01",
    device_key: "mac:aa:bb:cc:dd:ee:01",
    mac: "aa:bb:cc:dd:ee:01",
    network: "net-lan",
    profile: "family",
    selected: "network_profile",
    assignment: null,
    refusal: null,
    qtype: "A",
    rcode: "NOERROR",
    reason: null,
    answers: [],
    cname: [],
    targets: [],
    tc: false,
    do: false,
    truncated: false,
    answer_missing: false,
    incomplete: false,
    answer_id: null,
    cold_unchecked: [],
    ...overrides,
  };
}

function makeTotals(fromIso: string, toIso: string, counts: Partial<Record<string, number>> = {}) {
  const fromSec = Math.floor(Date.parse(fromIso) / 1000);
  const toSec = Math.floor(Date.parse(toIso) / 1000);
  const stepS = Math.max(60, Math.floor((toSec - fromSec) / 4));
  const byDecision = {
    allow: counts.allow ?? 4,
    block: counts.block ?? 3,
    refused: counts.refused ?? 1,
    servfail: counts.servfail ?? 2,
    rewrite: counts.rewrite ?? 0,
  };
  const total = Object.values(byDecision).reduce((sum, n) => sum + n, 0);
  const buckets = [fromSec, fromSec + stepS, fromSec + stepS * 2, fromSec + stepS * 3, toSec];
  return {
    total,
    by_decision: byDecision,
    complete: true,
    from: fromIso,
    to: toIso,
    step_s: stepS,
    most: null,
    over_time: Object.entries(byDecision).map(([decision, count]) => ({
      name: "decisions",
      labels: { decision },
      edge: null,
      points: buckets.map((t, idx) => [t, idx === 1 ? count : 0]),
    })),
  };
}

function baseRoutes(extra: Route[] = []): Route[] {
  return [
    ...extra,
    {
      method: "GET",
      path: "/coverage",
      body: {
        query_logs: { retained_from: "2026-11-23T00:00:00Z", retention_s: 259200, sample_s: null },
        dnssec_results: { retained_from: "2026-11-23T00:00:00Z", retention_s: 259200, sample_s: null },
        metrics: { retained_from: "2026-11-20T00:00:00Z", retention_s: 2592000, sample_s: 300 },
        alerts: { retained_from: null, retention_s: null, sample_s: null },
      },
    },
    {
      method: "GET",
      path: "/edges",
      body: {
        items: [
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
        next_cursor: null,
      },
    },
    {
      method: "GET",
      path: "/profiles",
      body: {
        items: [
          { id: "family", name: "Family", dns_name: "family", trial_bundles: ["trial-strict"] },
          { id: "guest", name: "Guest", dns_name: "guest" },
        ],
        next_cursor: null,
      },
    },
    {
      method: "GET",
      path: "/lookup-providers",
      body: {
        items: [{ id: "q9", name: "Quad9 Threat", module: "dns", category: "security" }],
        next_cursor: null,
      },
    },
    {
      method: "GET",
      path: "/bundles",
      body: {
        items: [
          { id: "block-common", name: "Block common", purpose: "block", feeds: [] },
          { id: "trial-strict", name: "Trial strict", purpose: "block", feeds: [] },
          { id: "ended-trial", name: "Ended strict", purpose: "block", feeds: [] },
        ],
        next_cursor: null,
      },
    },
    {
      method: "GET",
      path: "/unifi/known-devices",
      body: [
        { id: "dev-tablet", edge: "e-home", mac: "aa:bb:cc:dd:ee:01", name: "Family tablet", unifi_device: false },
        { id: "dev-shared", edge: "e-home", mac: "aa:bb:cc:dd:ee:02", name: null, unifi_device: false },
        { id: "dev-shared", edge: "e-home", mac: "aa:bb:cc:dd:ee:02", name: "Apple TV", unifi_device: false },
        { id: "dev-shared", edge: "e-office", mac: "aa:bb:cc:dd:ee:03", name: "Conference TV", unifi_device: false },
      ],
    },
    { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
  ];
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
});

describe("Queries export cancellation, partial reporting, and click-time stability (#1244)", () => {
  it("aborts in-flight export on unmount and prevents late saveBlob even if a response wins the race", async () => {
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
            return { items: [makeLog({ id: "q-e1", qname: "exp.example", decision: "allow" })], next_cursor: null };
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
            return { items: [makeLog({ id: "q-s1", qname: "sess.example", decision: "allow" })], next_cursor: null };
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
    expect(new URLSearchParams(window.location.search).get("to")).toBe("2026-11-24T02:00:03Z");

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
  it("preserves gateway identity for colliding device IDs, distinguishes single-choice controls, and limits Trials to active trials", async () => {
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
    expect(within(deviceGroup).getByText("Choose one")).toBeInTheDocument();
    expect(deviceGroup.querySelector(".single-check")).not.toBeNull();
    expect(deviceGroup.querySelector(".multi-check")).toBeNull();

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
      const p = new URLSearchParams(window.location.search);
      expect(p.get("edge")).toBe("e-office");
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
      const p = new URLSearchParams(window.location.search);
      expect(p.get("edge")).toBeNull();
      expect(p.get("device")).toBeNull();
    });

    // Switching from an explicit gateway to a device on another gateway updates edge consistently.
    fireEvent.click(screen.getByRole("button", { name: /^Filter/i }));
    const deviceGroup2 = await screen.findByLabelText("Filter by device");
    fireEvent.click(within(deviceGroup2).getByRole("button", { name: "Conference TV (Office gateway)" }));
    await waitFor(() => expect(new URLSearchParams(window.location.search).get("edge")).toBe("e-office"));
    fireEvent.click(within(deviceGroup2).getByRole("button", { name: "Family tablet" }));
    await waitFor(() => {
      const p = new URLSearchParams(window.location.search);
      expect(p.get("edge")).toBe("e-home");
      expect(p.get("device")).toBe("dev-tablet");
    });

    // Clearing Gateway while an unambiguous device is active keeps the unambiguous device.
    fireEvent.click(screen.getAllByRole("button", { name: /Clear gateway filter Home gateway/i })[0]!);
    await waitFor(() => {
      const p = new URLSearchParams(window.location.search);
      expect(p.get("edge")).toBeNull();
      expect(p.get("device")).toBe("dev-tablet");
    });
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
      "/queries?window=1h&from=2026-11-24T01:00:00Z&to=2026-11-24T02:00:00Z&edge=e-office&device=dev-missing&would_block=ended-trial",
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
    await waitFor(() => expect(new URLSearchParams(window.location.search).get("window")).toBe("6h"));

    // Sidebar re-entry into Queries keeps 6h instead of reverting to Overview's earlier 1h.
    vi.setSystemTime(Date.parse("2026-11-24T03:00:00Z"));
    fireEvent.click(screen.getByRole("link", { name: "Queries" }));
    await waitFor(() => expect(new URLSearchParams(window.location.search).get("to")).toBe("2026-11-24T03:00:00Z"));
    expect(new URLSearchParams(window.location.search).get("from")).toBe("2026-11-23T21:00:00Z");
    expect(new URLSearchParams(window.location.search).get("window")).toBe("6h");

    // Leaving Queries for Overview keeps Last 6 hours instead of reverting to Last 24 hours.
    fireEvent.click(screen.getByRole("link", { name: "Overview" }));
    await screen.findByRole("heading", { name: "Overview" });
    expect(new URLSearchParams(window.location.search).get("window")).toBe("6h");
    expect(screen.getByRole("button", { name: "Time range" })).toHaveTextContent("Last 6 hours");

    // Scoped Queries links on Overview carry the active non-default 6h range.
    const viewInQueriesLinks = await screen.findAllByRole("link", { name: /View in Queries/i });
    const scopedLink = viewInQueriesLinks.find((el) => el.getAttribute("href")?.includes("window=6h"));
    expect(scopedLink).toBeDefined();
  });

  it("preserves zoomed interval for Back when enabling Follow and keeps ticks out of history", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: { items: [makeLog({ id: "q-z1", qname: "zoomed.example", decision: "allow" })], next_cursor: null },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
        },
      ]),
    );

    const zoomedUrl =
      "/queries?window=6h&from=2026-11-23T20%3A00%3A00Z&to=2026-11-23T23%3A00%3A00Z&parentFrom=2026-11-23T20%3A00%3A00Z&parentTo=2026-11-24T02%3A00%3A00Z";
    renderLive(zoomedUrl);
    expect(await screen.findByRole("button", { name: "Reset zoom" })).toBeInTheDocument();

    const pushSpy = vi.spyOn(window.history, "pushState");
    const followSwitch = screen.getByRole("switch", { name: "Follow" });
    expect(followSwitch).toHaveAttribute("aria-checked", "false");

    // Enabling Follow from a zoomed interval pushes one history entry and keeps 6h duration; ticks use replaceState.
    fireEvent.click(followSwitch);
    expect(followSwitch).toHaveAttribute("aria-checked", "true");
    expect(pushSpy).toHaveBeenCalledTimes(1);
    expect(new URLSearchParams(window.location.search).get("parentFrom")).toBeNull();
    expect(new URLSearchParams(window.location.search).get("window")).toBe("6h");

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
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse("2026-11-24T02:00:00Z"));

    mockApi(
      baseRoutes([
        {
          method: "GET",
          path: "/logs",
          body: { items: [makeLog({ id: "q-h1", qname: "hist.example", decision: "allow" })], next_cursor: null },
        },
        {
          method: "GET",
          path: "/logs/totals",
          body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
        },
      ]),
    );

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
    await waitFor(() => expect(new URLSearchParams(window.location.search).get("from")).toBe("2026-11-24T01:29:00Z"));
    expect(new URLSearchParams(window.location.search).get("to")).toBe("2026-11-24T01:30:00Z");
  });
});
