import { QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { jobFrame } from "@/test/events";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { openSocket, socket } from "@/test/sockets";
import { LiveApp } from "./app";
import { buildDecisionLinePoints, LiveDecisionSummary } from "./edge-telemetry";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeChartRange(fromIso: string, toIso: string, stepS: number) {
  return {
    from: fromIso,
    to: toIso,
    step_s: stepS,
    retained_from: "2026-11-20T00:00:00Z",
    clipped: false,
    complete: true,
    incomplete_reason: null,
  };
}

function makeQueueRow(id: string, name: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    name,
    lane: id === "heavy" || id === "bundle_build" || id === "feed_ingest" ? "heavy" : "light",
    ready: 0,
    delayed: 0,
    in_flight: 0,
    oldest_ready_s: null,
    sampled_at: "2026-11-24T01:05:00Z",
    status: { state: "idle", waiting_reason: null },
    dropped: { by_reason: {}, unavailable: false },
    ...overrides,
  };
}

function makeOverviewRoutes(opts: {
  metrics: (c: Call) => unknown;
  from: string;
  to: string;
  stepS?: number;
  edges?: unknown[];
  extra?: NonNullable<Parameters<typeof mockApi>[0]>;
}): NonNullable<Parameters<typeof mockApi>[0]> {
  const stepS = opts.stepS ?? 300;
  return [
    { method: "GET", path: "/metrics", body: opts.metrics },
    { method: "GET", path: "/devices", body: { items: [], total: 0, complete: true, next_cursor: null } },
    { method: "GET", path: "/unifi/clients", body: [] },
    { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    {
      method: "GET",
      path: "/logs/totals",
      body: {
        total: 0,
        by_decision: { allow: 0, block: 0, refused: 0, rewrite: 0, servfail: 0 },
        complete: true,
        from: opts.from,
        to: opts.to,
        over_time: [],
        step_s: stepS,
        most: { names: [], blocked_names: [], devices: [], profiles: [] },
      },
    },
    { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/edges", body: { items: opts.edges ?? [], next_cursor: null } },
    ...(opts.extra ?? []),
  ];
}

describe("live Core telemetry: Overview, System status, Gateway Activity/Performance, Clients & Profiles", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("wires live Overview DNS totals, gaps, record changes, active devices/profiles, and 422 range_not_retained recovery", async () => {
    const baseMs = Math.floor(Date.now() / 300_000) * 300_000 - 3_600_000;
    const t0 = Math.floor(baseMs / 1000);
    const t1 = t0 + 300;
    const t2 = t0 + 600;
    let rejectUnretained = false;

    const api = mockApi([
      {
        method: "GET",
        path: "/metrics",
        refuses: true,
        body: (c: Call) => {
          if (rejectUnretained) {
            return reply(422, {
              error: {
                code: "range_not_retained",
                message: "the range ends before the oldest data core keeps (2026-11-21T00:00:00Z)",
                details: { retained_from: "2026-11-21T00:00:00Z" },
              },
            });
          }
          const series = (c.query.get("series") ?? "").split(",");
          const from = c.query.get("from") ?? new Date(t0 * 1000).toISOString();
          const to = c.query.get("to") ?? new Date((t2 + 300) * 1000).toISOString();
          if (series.includes("queries")) {
            return {
              step_s: 300,
              range: makeChartRange(from, to, 300),
              series: [
                { name: "queries", labels: {}, edge: null, points: [[t0, 100.4], [t1, 50.4], [t2, null]] },
                { name: "by_decision.allow", labels: {}, edge: null, points: [[t0, 80.4], [t1, 40.4], [t2, null]] },
                { name: "by_decision.block", labels: {}, edge: null, points: [[t0, 20], [t1, 10], [t2, null]] },
              ],
            };
          }
          return {
            step_s: 300,
            range: makeChartRange(from, to, 300),
            series: [
              { name: "feed_records_added", labels: {}, edge: null, points: [[t0, 42], [t1, 8]] },
              { name: "feed_records_deleted", labels: {}, edge: null, points: [[t0, 5], [t1, 2]] },
            ],
          };
        },
      },
      {
        method: "GET",
        path: "/devices",
        body: {
          items: [
            {
              key: "aa:bb:cc:dd:ee:01",
              mac: "aa:bb:cc:dd:ee:01",
              id: "dev-laptop",
              addresses: ["10.0.0.10"],
              macs: ["aa:bb:cc:dd:ee:01"],
              queries: 151,
              blocked: 30,
              last_seen: "2026-11-24T01:05:00Z",
              edge: "e-home",
            },
          ],
          total: 1,
          complete: true,
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          {
            id: "dev-laptop",
            name: "Work laptop",
            mac: "aa:bb:cc:dd:ee:01",
            edge: "e-home",
            generation: "g1",
            active: true,
            ips: ["10.0.0.10"],
            profiles: ["family"],
            allowed: [],
            effective: [],
          },
        ],
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [{ id: "family", name: "Family", colour: "pink", allow: ["allow-1"], block: ["block-1"] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: {
          total: 151,
          by_decision: { allow: 121, block: 30, refused: 0, rewrite: 0, servfail: 0 },
          complete: true,
          from: new Date(t0 * 1000).toISOString(),
          to: new Date((t2 + 300) * 1000).toISOString(),
          over_time: [],
          step_s: 300,
          most: {
            names: [{ key: "example.com", count: 90 }],
            blocked_names: [{ key: "ads.example", count: 30 }],
            devices: [{ key: "aa:bb:cc:dd:ee:01", id: "dev-laptop", count: 151 }],
            profiles: [{ key: "family", count: 151 }],
          },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });

    // DNS totals sum raw floats once (100.4 + 50.4 = 150.8 -> 151), surface stale gap, and show real record changes.
    expect(await screen.findByRole("heading", { name: /DNS activity.*151 queries/ })).toBeInTheDocument();
    const dns = screen.getByRole("slider", { name: /DNS activity/ });
    expect(screen.queryByText(/(?:^Stale data)|Incomplete data/)).not.toBeInTheDocument();
    fireEvent.keyDown(dns, { key: "End" });
    expect(dns.getAttribute("aria-valuetext")).toContain("Stale data");
    expect(dns.querySelector(".chart-tip")).toHaveTextContent("Data unavailable · Stale data");
    expect(await screen.findByText("+50")).toBeInTheDocument();
    expect(screen.queryByText(/Illustrative/i)).not.toBeInTheDocument();

    // Active device & profile counters and links come from Core.
    expect(await screen.findByText("1 / 1")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Work laptop.*151 queries/i })).toHaveAttribute(
      "href", "/client-devices/dev-laptop",
    );
    const family = await screen.findByRole("link", { name: /Family.*151 queries/i });
    expect(family).toHaveAttribute("href", "/profiles/family");
    expect(within(family).getByText("Family")).toHaveClass("profile", "pink");

    // Switching to a preset updates URL and passes explicit RFC 3339 from/to params to Core.
    rejectUnretained = true;
    fireEvent.click(screen.getByRole("button", { name: "Time range" }));
    fireEvent.click(screen.getByRole("button", { name: "Last 6 hours" }));
    expect(await screen.findAllByText("Outside retained history")).not.toHaveLength(0);
    expect(window.location.search).toContain("window=6h");

    // Resetting to last 24 hours recovers cleanly.
    rejectUnretained = false;
    fireEvent.click(screen.getAllByRole("button", { name: "Reset to last 24 hours" })[0]!);
    await waitFor(() => expect(screen.queryByText("Outside retained history")).not.toBeInTheDocument());

    const metricCalls = api.calls.filter((c) => c.path === "/metrics");
    expect(metricCalls.every((c) => c.query.has("from") && c.query.has("to"))).toBe(true);
  });

  it("marks each expired DNS step before the clipped reading, leaving gaps and zeroes distinct", async () => {
    const from = "2026-11-24T00:00:00Z";
    const to = "2026-11-24T00:26:00Z";
    const cutoff = "2026-11-24T00:10:01.234567Z";
    const start = Date.parse(from) / 1000;
    mockApi(makeOverviewRoutes({
      from, to,
      metrics: (c) => {
        if (!c.query.get("series")?.includes("queries")) {
          return { step_s: 300, series: [], range: makeChartRange(from, to, 300) };
        }
        const points = [[start + 600, 7], [start + 900, null], [start + 1200, 0], [start + 1500, 8]];
        return {
          step_s: 300,
          range: { ...makeChartRange(cutoff, to, 300), retained_from: cutoff, clipped: true, complete: false },
          series: ["queries", "by_decision.allow"].map((name) => ({ name, labels: {}, edge: null, points })),
        };
      },
    }));
    renderLive(`/overview?from=${from}&to=${to}`);
    const chart = await screen.findByRole("slider", { name: /DNS activity/ });
    expect(screen.getByRole("heading", { name: /DNS activity.*7 queries/ })).toBeInTheDocument();
    expect(screen.getByText("Partial results")).toBeInTheDocument();
    expect(screen.queryByText(/Showing retained range|Incomplete data/)).not.toBeInTheDocument();
    expect(chart.querySelectorAll(".missing-label")).toHaveLength(1);
    expect(chart.querySelectorAll(".chart-expired .bucket")).toHaveLength(3);
    const ticks = chart.nextElementSibling?.querySelectorAll("time");
    expect(ticks?.[0]).toHaveAttribute("datetime", new Date(from).toISOString());
    expect(ticks?.[1]).toHaveAttribute("datetime", "2026-11-24T00:25:00.000Z");
    fireEvent.focus(chart);
    const first = chart.getAttribute("aria-valuetext");
    expect(first).toContain("00:10:01.234567");
    fireEvent.keyDown(chart, { key: "ArrowRight" });
    expect(chart.getAttribute("aria-valuetext")).not.toBe(first);
    expect(chart.querySelector(".chart-tip")).toHaveTextContent("Expired before");
    for (const expected of ["Expired before", "Queries 7", "Data unavailable", "Queries 0"]) {
      fireEvent.keyDown(chart, { key: "ArrowRight" });
      expect(chart.getAttribute("aria-valuetext")).toContain(expected);
    }
  });

  describe("Record changes without data for a part of the range", () => {
    const from = "2026-11-24T00:00:00Z";
    const to = "2026-11-24T01:00:00Z";
    const start = Date.parse(from) / 1000;

    /** One reading for each 5 minutes from 00:00, `null` for none. Each has as many added records. */
    function renderChanges(
      readings: readonly (number | null)[],
      { oldest = null, expiredBefore, logsBegan }: { oldest?: string | null; expiredBefore?: string; logsBegan?: string } = {},
    ) {
      const line = (name: string, value: (added: number) => number) => ({
        name, labels: {}, edge: null,
        points: readings.flatMap((added, i): [number, number | null][] => {
          const time = start + i * 300;
          if (expiredBefore && (time + 300) * 1000 <= Date.parse(expiredBefore)) return [];
          return [[time, added === null ? null : value(added)]];
        }),
      });
      mockApi(makeOverviewRoutes({
        from, to,
        metrics: () => ({
          step_s: 300,
          range: expiredBefore
            ? { ...makeChartRange(expiredBefore, to, 300), retained_from: expiredBefore, clipped: true }
            : makeChartRange(from, to, 300),
          series: [line("core_disk_used", () => 4096), line("feed_records_added", (added) => added)],
        }),
        extra: [{ path: "/coverage", body: { query_logs: {}, metrics: { retained_from: oldest, retention_s: 86_400 }, logs_began: logsBegan } }],
      }));
      renderLive(`/overview?from=${from}&to=${to}`);
    }
    const findChart = () => screen.findByRole("slider", { name: /Record changes/ });

    /** The areas without data, each with its label and how many steps it covers. */
    const areas = (chart: HTMLElement) =>
      Array.from(chart.querySelectorAll(".missing"), (area) => [
        area.querySelector(".missing-label")?.textContent ?? null,
        area.querySelectorAll(".bucket").length,
      ]);
    /** What the keyboard reaches, step by step. */
    function steps(chart: HTMLElement) {
      fireEvent.focus(chart);
      return Array.from({ length: Number(chart.getAttribute("aria-valuemax")) }, () => {
        const text = chart.getAttribute("aria-valuetext") ?? "";
        fireEvent.keyDown(chart, { key: "ArrowRight" });
        return /No data yet|Expired before|Data unavailable|Changes \d+/.exec(text)?.[0];
      });
    }
    const times = <T,>(value: T, count: number) => Array.from({ length: count }, () => value);
    const noNotice = () => expect(screen.queryByText(/(?:^Stale data)|Incomplete data|Partial/)).not.toBeInTheDocument();

    it("has one area up to the first reading of a Core that started a few minutes ago", async () => {
      renderChanges([...times(null, 11), 8], { oldest: "2026-11-24T00:55:30Z" });
      const chart = await findChart();
      await waitFor(() => expect(areas(chart)).toEqual([["No data yet", 11]]));
      expect(steps(chart)).toEqual([...times("No data yet", 11), "Changes 8"]);
      expect(chart.querySelectorAll(".bar-stack")).toHaveLength(1);
      noNotice();
    });

    it("tells a gap in the middle from a quiet time, and names no gap that Core had readings before", async () => {
      renderChanges([null, 3, 0, null, null, 0, 5, 0, null, 0, 1, null], { oldest: "2026-11-20T00:00:00Z" });
      const chart = await findChart();
      expect(areas(chart)).toEqual([[null, 1], [null, 2], [null, 1], [null, 1]]);
      expect(steps(chart)).toEqual([
        "Data unavailable", "Changes 3", "Changes 0", "Data unavailable", "Data unavailable", "Changes 0",
        "Changes 5", "Changes 0", "Data unavailable", "Changes 0", "Changes 1", "Data unavailable",
      ]);
      // The end of the chart is the one time that stale data is told from any other gap.
      expect(chart).toHaveAttribute("aria-valuetext", expect.stringContaining("Stale data"));
      expect(chart.querySelector(".chart-tip")).toHaveTextContent("Data unavailable · Stale data");
      noNotice();
    });

    it("has one area for what is past retention, and draws only the retained part of the step it cuts", async () => {
      renderChanges([9, 9, 7, 0, 1, 0, 2, 0, 0, 0, 0, 4], {
        oldest: "2026-11-24T00:12:00Z",
        expiredBefore: "2026-11-24T00:12:00Z",
      });
      const chart = await findChart();
      expect(areas(chart)).toEqual([["Expired", 3]]);
      expect(steps(chart).slice(0, 5)).toEqual([...times("Expired before", 3), "Changes 7", "Changes 0"]);
      fireEvent.keyDown(chart, { key: "Home" });
      for (let i = 0; i < 3; i++) fireEvent.keyDown(chart, { key: "ArrowRight" });
      expect(chart.getAttribute("aria-valuetext")).toContain("00:12 – 00:15");
      expect(screen.getByText("+14")).toBeInTheDocument();
      noNotice();
    });

    it("has one area on a new Core also where the range reaches past the retention time", async () => {
      renderChanges([null, null, null, null, null, null, null, null, null, 2, 0, 3], {
        oldest: "2026-11-24T00:45:10Z",
        expiredBefore: "2026-11-24T00:00:05Z",
        logsBegan: "2026-11-24T00:45:02Z",
      });
      const chart = await findChart();
      await waitFor(() => expect(areas(chart)).toEqual([["No data yet", 10]]));
      expect(steps(chart)).toEqual([...times("No data yet", 10), "Changes 2", "Changes 0", "Changes 3"]);
      expect(chart.querySelector(".chart-expired")).toBeNull();
    });

    it("has an area for each when the range reaches past retention and the first reading came later", async () => {
      renderChanges([null, null, null, null, null, null, 6, 0, null, 0, 0, 2], {
        oldest: "2026-11-24T00:31:00Z",
        expiredBefore: "2026-11-24T00:10:00Z",
      });
      const chart = await findChart();
      await waitFor(() => expect(areas(chart)).toEqual([["Expired", 2], ["No data yet", 4], [null, 1]]));
      expect(steps(chart)).toEqual([
        ...times("Expired before", 2), ...times("No data yet", 4),
        "Changes 6", "Changes 0", "Data unavailable", "Changes 0", "Changes 0", "Changes 2",
      ]);
      noNotice();
    });

    it("names no gap after what expired on a Core that had readings before, though the range starts before its setup", async () => {
      renderChanges([null, null, null, null, null, null, 6, 0, 0, 0, 0, 2], {
        oldest: "2026-11-24T00:20:10Z",
        expiredBefore: "2026-11-24T00:20:00Z",
        logsBegan: "2026-11-24T00:10:00Z",
      });
      const chart = await findChart();
      await waitFor(() => expect(areas(chart)).toEqual([["No data yet", 2], ["Expired", 2], [null, 2]]));
    });

    it("says so in words when there is no data at all", async () => {
      renderChanges(times(null, 12));
      expect(await screen.findByText("No feed update telemetry in this time range.")).toBeInTheDocument();
      expect(screen.queryByRole("slider", { name: /Record changes/ })).not.toBeInTheDocument();
    });
  });

  it("offers reset with a fully expired DNS plot when Core rejects only the metrics window", async () => {
    const from = "2026-11-24T00:00:00Z";
    const to = "2026-11-24T02:00:00Z";
    mockApi(makeOverviewRoutes({
      from, to,
      metrics: (c) => c.query.get("series")?.includes("queries")
        ? reply(422, { error: { code: "range_not_retained", message: "Expired", details: { retained_from: to } } })
        : { step_s: 300, series: [], range: makeChartRange(from, to, 300) },
    }));
    renderLive(`/overview?from=${from}&to=${to}`);
    const chart = await screen.findByRole("slider", { name: /DNS activity/ });
    expect(chart.getAttribute("aria-valuetext")).toContain("Expired before");
    expect(screen.getByRole("button", { name: "Reset to last 24 hours" })).toBeInTheDocument();
    expect(screen.queryByText("Outside retained history")).not.toBeInTheDocument();
  });

  it("counts the active devices by the total of a read of one", async () => {
    const api = mockApi([
      { method: "GET", path: "/devices", body: { items: [], total: 1234, complete: true, next_cursor: "more" } },
    ]);
    renderLive("/");
    expect(await screen.findByText("1,234")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.path === "/devices").map((c) => c.query.get("limit"))).toEqual(["1"]);
  });

  it("keeps storage loading when the alert catalogue arrives before metrics", async () => {
    let answer!: (value: unknown) => void;
    const metrics = new Promise((resolve) => { answer = resolve; });
    mockApi([{ method: "GET", path: "/metrics", body: () => metrics }]);
    renderLive("/status");
    fireEvent.click(await screen.findByText("Storage"));
    const threshold = await screen.findByText("Low-disk alert threshold");
    await waitFor(() => expect(threshold.nextElementSibling).toHaveTextContent(/free/));
    const capacity = screen.getByText("Disk capacity").nextElementSibling;
    expect(capacity).toHaveTextContent("Loading…");

    answer(reply(400, { error: { code: "invalid", message: "Metrics unavailable." } }));
    expect(await screen.findByText("Storage metrics are unavailable for this range.")).toBeInTheDocument();
    expect(screen.queryByText("Disk capacity")).not.toBeInTheDocument();
  });

  it("says that alert evidence reached its limit only when it is full", async () => {
    let severity = "warning";
    const evidenceFull = () => ({
      items: [
        {
          id: 78,
          kind: "alert_evidence_full",
          dedupe_key: "alert_evidence_full",
          title: "Alert evidence title from Core",
          type: "operational",
          area: "health",
          severity,
          edge: null,
          bundle: null,
          feed: null,
          feed_provider: null,
          first_seen: "2026-11-24T01:00:00Z",
          last_seen: "2026-11-24T01:04:00Z",
          count: 1,
          state: "open",
          resolved_by_hand: false,
          details: null,
        },
      ],
      next_cursor: null,
    });
    mockApi([{ method: "GET", path: "/alerts", body: evidenceFull }]);
    const limit = "Alert evidence storage reached its configured limit.";
    const { unmount } = renderLive("/status");
    expect(await screen.findByText("Once alert evidence storage is full, some new records aren’t copied.")).toBeInTheDocument();
    expect(screen.queryByText(limit)).not.toBeInTheDocument();
    unmount();

    severity = "critical";
    renderLive("/status");
    expect(await screen.findByText(limit)).toBeInTheDocument();
  });

  it("shows the lanes as loading, never as empty, until Core has answered, and says when it can't", async () => {
    let answer: (v: unknown) => void = () => undefined;
    let first = true;
    mockApi([
      {
        method: "GET",
        path: "/queues",
        body: () => {
          if (!first) return [makeQueueRow("light", "Light lane", { ready: 2 }), makeQueueRow("heavy", "Heavy lane", { in_flight: 1 })];
          first = false;
          return new Promise((resolve) => (answer = resolve));
        },
      },
    ]);
    renderLive("/status");
    const fact = (name: string) => screen.getByText(name).nextElementSibling;
    fireEvent.click(await screen.findByText("Background jobs"));
    for (const lane of ["Light lane waiting", "Light lane running", "Heavy lane waiting", "Heavy worker"])
      expect(fact(lane)).toHaveTextContent("Loading…");
    expect(screen.queryByText("0 active")).not.toBeInTheDocument();

    act(() => answer(reply(400, { error: { code: "invalid", message: "No queues today." } })));
    expect(await screen.findByText("Could not load background queues")).toBeInTheDocument();
    expect(screen.queryByText("Light lane waiting")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("3 active")).toBeInTheDocument();
    expect(fact("Light lane waiting")).toHaveTextContent("2");
    expect(fact("Heavy worker")).toHaveTextContent("Running");
  });

  it("names the gateway whose readings are missing, until it is deleted", async () => {
    const from = "2026-11-22T00:00:00.000Z";
    const to = "2026-11-22T00:10:00.000Z";
    const t0 = Date.parse(from) / 1000;
    const t1 = t0 + 300;
    const gateway = (id: string, name: string) => ({
      id, name, created_at: "2026-11-01T00:00:00Z", status: { online: id === "e-home", last_seen: from },
    });
    let edges = [gateway("e-home", "Home"), gateway("e-cabin", "Cabin")];
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: {
          step_s: 300,
          range: makeChartRange(from, to, 300),
          boundaries: [],
          series: [
            { name: "core_rss", labels: {}, edge: null, points: [[t0, 2 ** 27], [t1, 2 ** 27]] },
            { name: "queries", labels: {}, edge: "e-home", points: [[t0, 12], [t1, 9]] },
            { name: "queries", labels: {}, edge: "e-cabin", points: [[t0, 4], [t1, null]] },
          ],
        },
      },
      { method: "GET", path: "/edges", body: () => ({ items: edges, next_cursor: null }) },
    ]);
    const { qc } = renderLive(`/status?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
    const delivery = (await screen.findByText("Query log delivery")).closest("summary")!;
    fireEvent.click(delivery);
    expect(await screen.findByText("Missing heartbeat readings from: Cabin.")).toBeInTheDocument();
    expect(delivery).toHaveTextContent("Stale data");

    // What was read before its deletion is complete.
    edges = edges.slice(0, 1);
    await act(() => qc.invalidateQueries());
    await waitFor(() => expect(screen.queryByText(/Missing heartbeat readings/)).not.toBeInTheDocument());
    expect(delivery).toHaveTextContent("No losses");
  });

  it("wires live System status: Core resources, container limit, catalogue thresholds (including absent), delivery, queues, historical ranges, pagination, and WS job invalidation", async () => {
    const histFrom = "2026-11-22T00:00:00.000Z";
    const histTo = "2026-11-22T02:00:00.000Z";
    const t0 = Math.floor(Date.parse(histFrom) / 1000);
    const t1 = t0 + 300;
    const t2 = t0 + 600;
    let queueCalls = 0;

    const sevenQueues = [
      makeQueueRow("light", "Light lane", { ready: 2, in_flight: 1 }),
      makeQueueRow("heavy", "Heavy lane", { ready: 1, in_flight: 1, dropped: { by_reason: { full: 4 }, unavailable: false } }),
      makeQueueRow("bundle_build", "Bundle builds", {
        ready: 1,
        in_flight: 1,
        dropped: { by_reason: { full: 4, attempts: 2 }, unavailable: false },
      }),
      makeQueueRow("dnssec", "DNSSEC validation"),
      makeQueueRow("lookup", "Async lookups"),
      makeQueueRow("feed_check", "Feed checks"),
      makeQueueRow("attribution", "Attribution"),
    ];

    const api = mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => ({
          step_s: 300,
          range: makeChartRange(c.query.get("from") ?? histFrom, c.query.get("to") ?? histTo, 300),
          boundaries: [
            { kind: "limit", series: "core_rss", edge: null, value: 536_870_912, unit: "bytes", source: "cgroup" },
          ],
          series: [
            { name: "core_host_cpu_busy_ratio", labels: {}, edge: null, points: [[t0, 0.4], [t1, 0.2], [t2, null]] },
            { name: "core_host_cpu_count", labels: {}, edge: null, points: [[t0, 4], [t1, 4], [t2, 4]] },
            // Step t0: 120_000 ms / (300_000 ms * 4) = 10% (<= 40%). Step t1: absent process sample -> omit breakdown.
            { name: "core_cpu_ms", labels: {}, edge: null, points: [[t0, 120_000], [t1, null], [t2, 10_000]] },
            { name: "core_host_mem_size", labels: {}, edge: null, points: [[t0, 4 * 2 ** 30], [t1, 4 * 2 ** 30]] },
            { name: "core_host_mem_available", labels: {}, edge: null, points: [[t0, 2 * 2 ** 30], [t1, 2 * 2 ** 30]] },
            { name: "core_rss", labels: {}, edge: null, points: [[t0, 128 * 2 ** 20], [t1, 128 * 2 ** 20]] },
            { name: "core_cgroup_mem_limit", labels: {}, edge: null, points: [[t0, 512 * 2 ** 20], [t1, 512 * 2 ** 20]] },
            { name: "core_disk_size", labels: {}, edge: null, points: [[t0, 100 * 2 ** 30], [t1, 100 * 2 ** 30]] },
            { name: "core_disk_free", labels: {}, edge: null, points: [[t0, 20 * 2 ** 30], [t1, 20 * 2 ** 30]] },
            { name: "core_disk_used", labels: {}, edge: null, points: [[t0, 3 * 2 ** 30], [t1, 3 * 2 ** 30]] },
            { name: "db_bytes", labels: { db: "core" }, edge: null, points: [[t0, 64 * 2 ** 20], [t1, 68 * 2 ** 20]] },
            { name: "queue_depth", labels: { queue: "light" }, edge: null, points: [[t0, 3], [t1, 5]] },
            { name: "queue_depth", labels: { queue: "heavy" }, edge: null, points: [[t0, 1], [t1, 2]] },
          ],
        }),
      },
      {
        method: "GET",
        path: "/queues",
        body: () => {
          queueCalls += 1;
          return sevenQueues;
        },
      },
      {
        method: "GET",
        path: "/alert-kinds",
        body: [
          {
            kind: "core_disk_low",
            title: "Core disk space low",
            description: "Free space is low",
            type: "operational",
            area: "health",
            resolves: { how: "automatic" },
            from_query_records: false,
            keeps_evidence: false,
            delay: { applicable: true, default_s: 300, effective_s: 600, overridden: true, min_s: 0, max_s: 3600, measures: "low disk" },
            boundary: null,
          },
        ],
      },
      {
        method: "GET",
        path: "/alerts",
        body: {
          items: [
            {
              id: 77,
              kind: "bundle_build_failed",
              dedupe_key: "bundle_build_failed:block-common",
              title: "Bundle build failed for block-common",
              type: "operational",
              area: "health",
              severity: "critical",
              edge: null,
              bundle: "block-common",
              feed: null,
              feed_provider: null,
              first_seen: "2026-11-24T01:00:00Z",
              last_seen: "2026-11-24T01:04:00Z",
              count: 1,
              state: "open",
              resolved_by_hand: false,
              details: null,
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive(`/status?from=${encodeURIComponent(histFrom)}&to=${encodeURIComponent(histTo)}`);
    await screen.findByRole("heading", { name: "System status" });
    openSocket();

    // Core resource summary, container limit, and edge=each metrics query.
    expect(await screen.findByText("512 MiB")).toBeInTheDocument();
    expect(screen.getByText(/Container limit 512 MiB/i)).toBeInTheDocument();

    // Absent disk threshold in catalogue is reported honestly as Unavailable, never invented.
    expect(screen.getAllByText(/Low-disk alert threshold unavailable|Unavailable/i).length).toBeGreaterThan(0);

    // Background jobs: historical range label, deduplicated drops (full=4 counted once, not 8),
    // linked open alert, no internal job timings/retries, and 6-per-page pagination for 7 queues.
    expect(await screen.findByText("Viewing historical range")).toBeInTheDocument();
    expect(screen.getByText("Light lane waiting (current)")).toBeInTheDocument();
    expect(screen.getByText(/Queue full \(4\)/)).toBeInTheDocument();
    expect(screen.getByText(/Out of retries \(2\)/)).toBeInTheDocument();
    expect(screen.getByText("Highest sampled · 7 active")).toBeInTheDocument();
    expect(screen.getByText("5 active · Needs attention")).toBeInTheDocument();
    expect(screen.getByText("Bundle build failed for block-common")).toBeInTheDocument();
    expect(screen.getByText(/Showing 1–6 of 7 queues/)).toBeInTheDocument();

    // Paginate to page 2 -> Attribution queue appears.
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("Attribution")).toBeInTheDocument();

    // Verify edge=each was requested on /metrics and explicit from/to were passed to /queues.
    const metricsCall = api.calls.find((c) => c.path === "/metrics");
    expect(metricsCall?.query.get("edge")).toBe("each");
    const queuesCall = api.calls.find((c) => c.path === "/queues");
    expect(queuesCall?.query.get("from")).toBe(histFrom);
    expect(queuesCall?.query.get("to")).toBe(histTo);

    // WebSocket job frame triggers queue refresh.
    const beforeCalls = queueCalls;
    act(() => {
      socket().emit(
        jobFrame("bundle_build", "block-common", "end"),
      );
    });
    await waitFor(() => expect(queueCalls).toBeGreaterThan(beforeCalls));
    // The lanes come from /queues alone.
    expect(api.calls.some((c) => c.path === "/jobs")).toBe(false);
  });

  it("wires Gateway Activity traffic split (device vs exclude_device + pagination) and Performance (cache hit rate, p50/p99, router CPU/memory)", async () => {
    const baseMs = Math.floor(Date.now() / 300_000) * 300_000 - 3_600_000;
    const t0 = Math.floor(baseMs / 1000);
    const t1 = t0 + 300;

    const api = mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              gateway_id: "gw-unifi-1",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges/e-home/status",
        body: {
          edge: "e-home",
          name: "Home gateway",
          online: true,
          last_seen: "2026-11-24T01:05:00Z",
          alert_after_s: 120,
          conditions: [],
          requests: [],
          named: [],
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [{ id: "family", name: "Family" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => {
          const isClients = c.query.get("exclude_device") === "gw-unifi-1";
          return {
            total: isClients ? 240 : 12,
            by_decision: isClients
              ? { allow: 200, block: 40, refused: 0, rewrite: 0, servfail: 0 }
              : { allow: 12, block: 0, refused: 0, rewrite: 0, servfail: 0 },
            complete: true,
            from: new Date(t0 * 1000).toISOString(),
            to: new Date((t1 + 300) * 1000).toISOString(),
            over_time: [
              { name: "decisions", labels: { decision: "allow" }, edge: "e-home", points: [[t0, isClients ? 200 : 12]] },
              { name: "decisions", labels: { decision: "block" }, edge: "e-home", points: [[t0, isClients ? 40 : 0]] },
            ],
            step_s: 300,
            most: {
              names: [{ key: isClients ? "client.example" : "gateway-ntp.example", count: isClients ? 180 : 12 }],
              blocked_names: isClients ? [{ key: "tracker.example", count: 40 }] : [],
              devices: [],
              profiles: [{ key: "family", count: isClients ? 240 : 12 }],
            },
          };
        },
      },
      {
        method: "GET",
        path: "/logs",
        body: (c: Call) => {
          const isClients = c.query.get("exclude_device") === "gw-unifi-1";
          const cursor = c.query.get("cursor");
          if (cursor === "page-2") {
            return {
              items: [
                {
                  id: "rec-2",
                  ts: "2026-11-24T01:03:00Z",
                  edge: "e-home",
                  boot: "b1",
                  seq: 2,
                  listener: "lan",
                  proto: "udp",
                  source_addr: "10.0.0.22",
                  qname: "second-page.example",
                  qtype: "A",
                  rcode: "NOERROR",
                  decision: "allow",
                  answers: [],
                  targets: [],
                  cname: [],
                  truncated: false,
                  tc: false,
                  answer_missing: false,
                  do: false,
                  cold_unchecked: [],
                  incomplete: false,
                },
              ],
              next_cursor: null,
            };
          }
          return {
            items: [
              {
                id: isClients ? "rec-client-1" : "rec-gw-1",
                ts: "2026-11-24T01:04:00Z",
                edge: "e-home",
                boot: "b1",
                seq: 1,
                listener: "lan",
                proto: "udp",
                source_addr: isClients ? "10.0.0.21" : "127.0.0.1",
                qname: isClients ? "client-first.example" : "gw-own.example",
                qtype: "A",
                rcode: "NOERROR",
                decision: "allow",
                answers: [],
                targets: [],
                cname: [],
                truncated: false,
                tc: false,
                answer_missing: false,
                do: false,
                cold_unchecked: [],
                incomplete: false,
              },
            ],
            next_cursor: isClients ? "page-2" : null,
          };
        },
      },
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => ({
          step_s: 300,
          range: makeChartRange(
            c.query.get("from") ?? new Date(t0 * 1000).toISOString(),
            c.query.get("to") ?? new Date((t1 + 300) * 1000).toISOString(),
            300,
          ),
          series: [
            { name: "cache_hits", labels: {}, edge: "e-home", points: [[t0, 75], [t1, 0]] },
            { name: "cache_misses", labels: {}, edge: "e-home", points: [[t0, 25], [t1, 0]] },
            { name: "latency_us.p50", labels: {}, edge: "e-home", points: [[t0, 12_000], [t1, 14_000]] },
            { name: "latency_us.p99", labels: {}, edge: "e-home", points: [[t0, 48_000], [t1, 55_000]] },
            { name: "host_cpu_busy_ratio", labels: {}, edge: "e-home", points: [[t0, 0.3], [t1, 0.25]] },
            { name: "host_cpu_count", labels: {}, edge: "e-home", points: [[t0, 4], [t1, 4]] },
            { name: "cpu_ms.edge", labels: {}, edge: "e-home", points: [[t0, 60_000], [t1, 60_000]] },
            { name: "cpu_ms.helper", labels: {}, edge: "e-home", points: [[t0, 12_000], [t1, 12_000]] },
            { name: "host_mem_size", labels: {}, edge: "e-home", points: [[t0, 2 * 2 ** 30], [t1, 2 * 2 ** 30]] },
            { name: "mem_available", labels: {}, edge: "e-home", points: [[t0, 1 * 2 ** 30], [t1, 1 * 2 ** 30]] },
            { name: "rss", labels: {}, edge: "e-home", points: [[t0, 40 * 2 ** 20], [t1, 42 * 2 ** 20]] },
            { name: "cgroup_mem.helper_rss", labels: {}, edge: "e-home", points: [[t0, 8 * 2 ** 20], [t1, 8 * 2 ** 20]] },
            { name: "cgroup_mem_limit", labels: {}, edge: "e-home", points: [[t0, 256 * 2 ** 20], [t1, 256 * 2 ** 20]] },
          ],
        }),
      },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/unifi-devices/e-home/activity");
    await screen.findByRole("heading", { name: "UniFi Devices" });

    // Default scope is Gateway's own (`device=gw-unifi-1`).
    expect(await screen.findByText("gw-own.example")).toBeInTheDocument();
    expect(screen.getByText("gateway-ntp.example")).toBeInTheDocument();

    // Switch to Client requests (`exclude_device=gw-unifi-1`).
    fireEvent.click(screen.getByRole("button", { name: "Client requests" }));
    expect(await screen.findByText("client-first.example")).toBeInTheDocument();
    expect(screen.getByText("client.example")).toBeInTheDocument();

    const totalsCalls = api.calls.filter((c) => c.path === "/logs/totals");
    expect(totalsCalls.some((c) => c.query.get("device") === "gw-unifi-1")).toBe(true);
    expect(totalsCalls.some((c) => c.query.get("exclude_device") === "gw-unifi-1")).toBe(true);

    // Switch to Performance tab -> cache hit rate 75%, Median 14 ms -> 99th percentile 55 ms, container limit 256 MiB.
    fireEvent.click(screen.getByRole("tab", { name: "Performance" }));
    expect(await screen.findByText("75%")).toBeInTheDocument();
    expect(screen.getByText(/Last reading · 14 ms/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "99th percentile" }));
    expect(await screen.findByText(/Last reading · 55 ms/)).toBeInTheDocument();
    expect(screen.getByText(/Container limit 256 MiB/i)).toBeInTheDocument();
  });

  it("wires read-only Clients and Profiles pages with live reach and DNS activity inspectors", async () => {
    const baseMs = Math.floor(Date.now() / 300_000) * 300_000 - 3_600_000;
    const t0 = Math.floor(baseMs / 1000);

    mockApi([
      {
        method: "GET",
        path: "/devices",
        body: {
          items: [
            {
              key: "aa:bb:cc:dd:ee:02",
              mac: "aa:bb:cc:dd:ee:02",
              id: "dev-phone",
              addresses: ["10.0.0.42"],
              macs: ["aa:bb:cc:dd:ee:02"],
              queries: 84,
              blocked: 12,
              last_seen: "2026-11-24T01:05:00Z",
              edge: "e-home",
            },
          ],
          total: 1,
          complete: true,
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          {
            id: "dev-phone",
            name: "Kitchen phone",
            mac: "aa:bb:cc:dd:ee:02",
            edge: "e-home",
            generation: "g1",
            active: true,
            ips: ["10.0.0.42"],
            profiles: ["kids"],
            allowed: [],
            effective: [],
          },
        ],
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [{ id: "kids", name: "Kids", allow: [], block: ["block-kids"] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles/kids/reach",
        body: {
          profile: "kids",
          devices: [{ device: "aa:bb:cc:dd:ee:02", selected: "network_profile", queries: 84, last_seen: "2026-11-24T01:05:00Z" }],
          by_reason: { network_profile: 1 },
          devices_total: 1,
          complete: true,
          range: makeChartRange(new Date(t0 * 1000).toISOString(), new Date((t0 + 300) * 1000).toISOString(), 300),
        },
      },
      {
        method: "GET",
        path: "/query-summary",
        body: {
          queries: 84,
          blocked: 12,
          decisions: [],
          devices: [],
          step_s: 300,
          temporary_allows: [],
          top: [],
          top_blocked: [],
        },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: {
          total: 84,
          by_decision: { allow: 72, block: 12, refused: 0, rewrite: 0, servfail: 0 },
          complete: true,
          from: new Date(t0 * 1000).toISOString(),
          to: new Date((t0 + 300) * 1000).toISOString(),
          over_time: [
            { name: "decisions", labels: { decision: "allow" }, edge: null, points: [[t0, 72]] },
            { name: "decisions", labels: { decision: "block" }, edge: null, points: [[t0, 12]] },
          ],
          step_s: 300,
          most: {
            names: [{ key: "school.example", count: 72 }],
            blocked_names: [{ key: "games.example", count: 12 }],
            devices: [],
            profiles: [{ key: "kids", count: 84 }],
          },
        },
      },
      { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/client-devices");
    await screen.findByRole("heading", { name: "Client Devices" });
    fireEvent.click(await screen.findByRole("link", { name: /Kitchen phone/i }));
    expect(await screen.findByText("Device details")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("tab", { name: "Activity" }));
    expect(await screen.findByText("school.example")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Profiles" }));
    await screen.findByRole("heading", { name: "Profiles" });
    fireEvent.click(await screen.findByRole("link", { name: /Kids/i }));
    const observed = (await screen.findByRole("heading", { name: "Observed devices" })).closest("section")!;
    await waitFor(() => expect(observed).toHaveTextContent(/^Observed devices1 · .*84 queries$/));
  });

  it("advances relative preset windows periodically while leaving fixed historical ranges stationary", async () => {
    const startMs = Date.parse("2026-11-24T12:00:00.000Z");
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    vi.setSystemTime(startMs);

    const seenToValues: string[] = [];
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const to = c.query.get("to") ?? "";
          if ((c.query.get("series") ?? "").includes("queries")) seenToValues.push(to);
          return {
            step_s: 300,
            range: makeChartRange(c.query.get("from") ?? "", to, 300),
            series: [],
          };
        },
      },
      { method: "GET", path: "/devices", body: { items: [], total: 0, complete: true, next_cursor: null } },
      { method: "GET", path: "/unifi/clients", body: [] },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => ({
          total: 0,
          by_decision: { allow: 0, block: 0, refused: 0, rewrite: 0, servfail: 0 },
          complete: true,
          from: c.query.get("from") ?? "",
          to: c.query.get("to") ?? "",
          over_time: [],
          step_s: 300,
          most: { names: [], blocked_names: [], devices: [], profiles: [] },
        }),
      },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/overview?window=1h");
    await waitFor(() => expect(seenToValues.length).toBeGreaterThanOrEqual(1));
    const initialTo = seenToValues[0]!;

    await act(async () => {
      vi.advanceTimersByTime(31_000);
    });

    await waitFor(() => expect(seenToValues.some((t) => t > initialTo)).toBe(true));
  });

  it("prevents global top-domains cache leakage in a client without a UniFi ID", async () => {
    const baseMs = Math.floor(Date.now() / 300_000) * 300_000 - 3_600_000;
    const t0 = Math.floor(baseMs / 1000);
    const totalsCalls: Call[] = [];

    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => ({
          step_s: 300,
          range: makeChartRange(c.query.get("from") ?? "", c.query.get("to") ?? "", 300),
          series: [],
        }),
      },
      { method: "GET", path: "/devices", body: { items: [], total: 0, complete: true, next_cursor: null } },
      {
        method: "GET",
        path: "/unifi/clients",
        body: [{ edge: "e-home", generation: "g1", id: null, mac: "aa:bb:cc:dd:ee:77", name: "Old printer", active: true, ips: [], groups: [], profiles: [], allowed: [], effective: [] }],
      },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => {
          totalsCalls.push(c);
          return {
            total: 999,
            by_decision: { allow: 999, block: 0, refused: 0, rewrite: 0, servfail: 0 },
            complete: true,
            from: new Date(t0 * 1000).toISOString(),
            to: new Date((t0 + 300) * 1000).toISOString(),
            over_time: [],
            step_s: 300,
            most: {
              names: [{ key: "global-secret.example", count: 10 }],
              blocked_names: [],
              devices: [],
              profiles: [],
            },
          };
        },
      },
      { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    // Populate Overview's unfiltered /logs/totals cache entry first.
    renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview" });
    await waitFor(() => expect(totalsCalls.length).toBeGreaterThanOrEqual(1));

    fireEvent.click(screen.getByRole("link", { name: "Client Devices" }));
    fireEvent.click(await screen.findByRole("link", { name: "Old printer" }));
    fireEvent.click(await screen.findByRole("tab", { name: "Activity" }));
    expect(await screen.findByText(/UniFi gave this client no ID/)).toBeInTheDocument();
    // Must NEVER display Overview's cached global top domain!
    expect(screen.queryByText("global-secret.example")).not.toBeInTheDocument();
  });

  it("handles top-100 profile truncation honestly and surfaces reach 422 errors without redundant query-summary calls", async () => {
    const baseMs = Math.floor(Date.now() / 300_000) * 300_000 - 3_600_000;
    const t0 = Math.floor(baseMs / 1000);
    const profiles = Array.from({ length: 101 }, (_, i) => ({ id: `p-${i + 1}`, name: `Profile ${i + 1}` }));
    const top100 = Array.from({ length: 100 }, (_, i) => ({ key: `p-${i + 1}`, count: 200 - i }));

    const api = mockApi([
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/profiles/p-101/reach",
        refuses: true,
        body: () =>
          reply(422, {
            error: {
              code: "range_not_retained",
              message: "range ends before retained history",
              details: { retained_from: "2026-11-23T00:00:00Z" },
            },
          }),
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => {
          const prof = c.query.get("profile");
          if (prof === "p-101") {
            return {
              total: 0,
              by_decision: { allow: 0, block: 0, refused: 0, rewrite: 0, servfail: 0 },
              complete: true,
              from: "2026-11-23T00:00:00Z",
              to: "2026-11-22T00:00:00Z",
              over_time: [],
              step_s: 300,
              most: { names: [], blocked_names: [], devices: [], profiles: [] },
            };
          }
          return {
            total: 10_000,
            by_decision: { allow: 9_000, block: 1_000, refused: 0, rewrite: 0, servfail: 0 },
            complete: true,
            from: new Date(t0 * 1000).toISOString(),
            to: new Date((t0 + 300) * 1000).toISOString(),
            over_time: [],
            step_s: 300,
            most: { names: [], blocked_names: [], devices: [], profiles: top100 },
          };
        },
      },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/profiles");
    await screen.findByRole("heading", { name: "Profiles" });
    expect(await screen.findByText("Showing top 100 active profiles")).toBeInTheDocument();
    expect(screen.getByText(/100\+ active/)).toBeInTheDocument();

    // Profile 101 outside top 100 shows "—", not "0".
    const row101 = screen.getByRole("link", { name: "Profile 101" }).closest("tr")!;
    expect(row101.textContent).toContain("—");

    // Opening Profile 101 surfaces 422 reach error + expired logs notice, and NEVER calls /query-summary.
    fireEvent.click(screen.getByRole("link", { name: "Profile 101" }));
    expect(await screen.findByText("Outside retained history")).toBeInTheDocument();
    expect(await screen.findByText("Outside retained query logs")).toBeInTheDocument();
    expect(api.calls.some((c) => c.path === "/query-summary")).toBe(false);
  });

  it("disambiguates Core ingest vs Edge delivery drop lines, handles fractional drops, and shows a single metrics error banner", async () => {
    const baseMs = Math.floor(Date.now() / 300_000) * 300_000 - 3_600_000;
    const t0 = Math.floor(baseMs / 1000);
    const t1 = t0 + 300;

    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => ({
          step_s: 300,
          range: makeChartRange(c.query.get("from") ?? "", c.query.get("to") ?? "", 300),
          series: [
            { name: "core_rss", labels: {}, edge: null, points: [[t0, 64_000_000], [t1, 64_000_000]] },
            { name: "queries", labels: {}, edge: "e-home", points: [[t0, 10], [t1, 12]] },
            { name: "log_dropped", labels: { reason: "too_old" }, edge: "e-home", points: [[t0, 0.4], [t1, 0]] },
            { name: "logs.dropped", labels: { reason: "too_old" }, edge: "e-home", points: [[t0, 2], [t1, 0]] },
          ],
        }),
      },
      { method: "GET", path: "/queues", body: [] },
      { method: "GET", path: "/alert-kinds", body: [] },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              created_at: new Date((t0 - 3600) * 1000).toISOString(),
              status: { edge: "e-home", online: true, last_seen: new Date(t1 * 1000).toISOString(), conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/status");
    await screen.findByRole("heading", { name: "System status" });
    expect(await screen.findByText("Core ingest (Home gateway) · too old")).toBeInTheDocument();
    expect(screen.getByText("Home gateway · too old")).toBeInTheDocument();
    expect(screen.getByText("<1")).toBeInTheDocument();
  });

  it("marks only expired client activity and keeps the remaining counts, zeroes and gaps distinct", () => {
    const start = Date.parse("2026-11-24T00:00:00Z");
    const range = { from: start, to: start + 900_000 };
    const totals = {
      from: "2026-11-24T00:00:01.234567Z",
      to: new Date(range.to).toISOString(),
      total: 7, by_decision: { allow: 7 }, complete: true, step_s: 300,
      over_time: [{
        name: "decisions", labels: { decision: "allow" },
        points: [[start / 1000, 7], [start / 1000 + 300, 0], [start / 1000 + 600, null]] as [number, number | null][],
      }],
    };
    mockApi([]);
    const qc = makeQueryClient({ retry: false });
    const summary = (complete: boolean, to = range.to) => (
      <QueryClientProvider client={qc}>
        <LiveDecisionSummary totals={{ ...totals, complete }} range={{ ...range, to }} summaryLabel="Device DNS activity" />
      </QueryClientProvider>
    );
    const view = render(summary(true));
    const chart = screen.getByRole("slider", { name: /Device DNS activity/ });
    expect(screen.queryByText(/Showing retained query logs|Incomplete data/)).not.toBeInTheDocument();
    expect(chart.querySelectorAll(".missing-label")).toHaveLength(1);
    expect(chart).toHaveAttribute("aria-valuetext", expect.stringContaining("Expired before"));
    expect(chart.getAttribute("aria-valuetext")).toContain("00:00:01.234567");
    fireEvent.focus(chart);
    for (const expected of ["Queries 7", "Queries 0", "Data unavailable"]) {
      fireEvent.keyDown(chart, { key: "ArrowRight" });
      expect(chart.getAttribute("aria-valuetext")).toContain(expected);
    }
    view.rerender(summary(true, range.to + 60_000));
    expect(chart.querySelector(".chart-expired")).toBeNull();
    view.rerender(summary(false));
    expect(screen.getByText("Partial log totals")).toBeInTheDocument();
    expect(chart.querySelector(".chart-expired")).toBeNull();
  });

  it.each([
    { core: "a new Core", began: 2, kept: 0, labels: ["No data yet"], steps: ["No data yet", "No data yet", "Queries 0", "Queries 7"] },
    { core: "a Core older than the retention time", began: -99, kept: 1, labels: ["Expired"], steps: ["Expired before", "Queries 0", "Queries 0", "Queries 7"] },
    { core: "a Core set up in the range whose first logs are deleted", began: 1, kept: 2, labels: ["No data yet", "Expired"], steps: ["No data yet", "Expired before", "Queries 0", "Queries 7"] },
  ])("names the time without query logs in the activity of $core", async ({ began, kept, labels, steps }) => {
    const start = Date.parse("2026-11-24T00:00:00Z");
    const at = (step: number) => new Date(start + step * 300_000).toISOString();
    mockApi([{
      path: "/coverage",
      body: { query_logs: {}, metrics: {}, logs_began: at(began) },
    }]);
    render(
      <QueryClientProvider client={makeQueryClient({ retry: false })}>
        <LiveDecisionSummary
          totals={{
            from: at(kept), to: at(4), total: 7, by_decision: { allow: 7 }, complete: true, step_s: 300,
            over_time: [{
              name: "decisions", labels: { decision: "allow" },
              points: [0, 0, 0, 7].map((n, i): [number, number] => [start / 1000 + i * 300, n]).slice(kept),
            }],
          }}
          range={{ from: start, to: start + 4 * 300_000 }}
          summaryLabel="Profile DNS activity"
        />
      </QueryClientProvider>,
    );
    const chart = screen.getByRole("slider", { name: /Profile DNS activity/ });
    await waitFor(() => {
      expect(Array.from(chart.querySelectorAll(".missing-label"), (el) => el.textContent)).toEqual(labels);
      expect(chart.querySelectorAll(".missing .bucket")).toHaveLength(steps.filter((step) => !step.startsWith("Queries")).length);
    });
    fireEvent.focus(chart);
    for (const step of steps) {
      expect(chart.getAttribute("aria-valuetext")).toContain(step);
      fireEvent.keyDown(chart, { key: "ArrowRight" });
    }
  });

  it("buildDecisionLinePoints preserves null gaps and drops exact-boundary trailing buckets", () => {
    const t0 = 1_700_000_000;
    const t1 = t0 + 300;
    const t2 = t0 + 600;
    const range = { from: t0 * 1000, to: t2 * 1000 };
    const pts = buildDecisionLinePoints(
      [
        {
          name: "decisions",
          labels: { decision: "allow" },
          edge: null,
          points: [
            [t0, 10],
            [t1, null],
            [t2, 5],
          ],
        },
        {
          name: "decisions",
          labels: { decision: "block" },
          edge: null,
          points: [
            [t0, 2],
            [t1, null],
            [t2, 1],
          ],
        },
      ],
      300,
      range,
      [],
    );
    expect(pts).toHaveLength(2);
    expect(pts[0]).toMatchObject({ time: t0 * 1000, total: 12 });
    expect(pts[1]).toMatchObject({ time: t1 * 1000, total: null, missing: true });
  });

  it("drops partial trailing buckets for offline gateways in LiveEdgePerformance", async () => {
    const b0 = Date.parse("2026-12-19T08:30:00Z");
    const b1 = Date.parse("2026-12-19T08:45:00Z");
    const b2 = Date.parse("2026-12-19T09:00:00Z");
    const fromIso = "2026-12-19T08:30:00.000Z";
    const toIso = "2026-12-19T09:00:00.000Z";
    const s0 = b0 / 1000;
    const s1 = b1 / 1000;

    mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-cabin",
              name: "Cabin gateway",
              status: { edge: "e-cabin", online: false, last_seen: "2026-12-19T08:48:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges/e-cabin/status",
        body: {
          edge: "e-cabin",
          name: "Cabin gateway",
          online: false,
          last_seen: "2026-12-19T08:48:00Z",
          alert_after_s: 120,
          conditions: [],
          requests: [],
          named: [],
        },
      },
      {
        method: "GET",
        path: "/metrics",
        body: () => ({
          step_s: 900,
          range: makeChartRange(fromIso, toIso, 900),
          series: [
            { name: "cache_hits", labels: {}, edge: "e-cabin", points: [[s0, 80], [s1, 10]] },
            { name: "cache_misses", labels: {}, edge: "e-cabin", points: [[s0, 20], [s1, 90]] },
            { name: "latency_us.p50", labels: {}, edge: "e-cabin", points: [[s0, 2000], [s1, 9000]] },
            { name: "latency_us.p99", labels: {}, edge: "e-cabin", points: [[s0, 12_000], [s1, 45_000]] },
            { name: "host_cpu_busy_ratio", labels: {}, edge: "e-cabin", points: [[s0, 0.2], [s1, 0.7]] },
            { name: "host_cpu_count", labels: {}, edge: "e-cabin", points: [[s0, 4], [s1, 4]] },
            { name: "cpu_ms.edge", labels: {}, edge: "e-cabin", points: [[s0, 180_000], [s1, 36_000]] },
            { name: "cpu_ms.helper", labels: {}, edge: "e-cabin", points: [[s0, 36_000], [s1, 18_000]] },
            { name: "host_mem_size", labels: {}, edge: "e-cabin", points: [[s0, 2 * 2 ** 30], [s1, 2 * 2 ** 30]] },
            { name: "mem_available", labels: {}, edge: "e-cabin", points: [[s0, 1 * 2 ** 30], [s1, 512 * 2 ** 20]] },
            { name: "rss", labels: {}, edge: "e-cabin", points: [[s0, 100 * 2 ** 20], [s1, 120 * 2 ** 20]] },
            { name: "cgroup_mem.helper_rss", labels: {}, edge: "e-cabin", points: [[s0, 20 * 2 ** 20], [s1, 25 * 2 ** 20]] },
          ],
        }),
      },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    ]);

    renderLive(`/unifi-devices/e-cabin/performance?from=${encodeURIComponent(fromIso)}&to=${encodeURIComponent(toIso)}`);
    await screen.findByText("Cache hit rate");
    // Only 08:30-08:45 (80% hit rate, 2 ms latency) is admitted; partial 08:45-09:00 is excluded as a gap.
    expect(await screen.findByText("80%")).toBeInTheDocument();
    expect(screen.getByText(/Last reading · 2 ms/)).toBeInTheDocument();
    const cacheSlider = screen.getByRole("slider", { name: "Gateway cache hit rate" });
    expect(cacheSlider.querySelectorAll(".bucket")).toHaveLength(2);
    expect(cacheSlider.querySelectorAll(".missing .bucket")).toHaveLength(1);
    expect(b2).toBeGreaterThan(b1);
  });

  it("avoids false stale delivery warnings while LiveSystemStatus refreshes across a step boundary", async () => {
    const startMs = Date.parse("2026-12-19T08:59:50.000Z");
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    vi.setSystemTime(startMs);

    const t0 = Date.parse("2026-12-19T08:45:00Z") / 1000;
    const t1 = Date.parse("2026-12-19T08:50:00Z") / 1000;
    const t2 = Date.parse("2026-12-19T08:55:00Z") / 1000;
    let releaseRefresh!: () => void;
    let metricsCalls = 0;

    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: async (c: Call) => {
          metricsCalls += 1;
          const from = c.query.get("from") ?? "";
          const to = c.query.get("to") ?? "";
          if (metricsCalls === 1) {
            return {
              step_s: 300,
              range: makeChartRange(from, to, 300),
              series: [
                // t2 (08:55-09:00) is still in progress at 08:59:50 and carries null.
                { name: "core_rss", labels: {}, edge: null, points: [[t0, 64_000_000], [t1, 64_000_000], [t2, null]] },
                { name: "queries", labels: {}, edge: "e-home", points: [[t0, 10], [t1, 12], [t2, null]] },
              ],
            };
          }
          await new Promise<void>((resolve) => {
            releaseRefresh = resolve;
          });
          return {
            step_s: 300,
            range: makeChartRange(from, to, 300),
            series: [
              { name: "core_rss", labels: {}, edge: null, points: [[t0, 64_000_000], [t1, 64_000_000], [t2, 64_000_000]] },
              { name: "queries", labels: {}, edge: "e-home", points: [[t0, 10], [t1, 12], [t2, 15]] },
            ],
          };
        },
      },
      { method: "GET", path: "/queues", body: [] },
      { method: "GET", path: "/alert-kinds", body: [] },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              created_at: "2026-12-18T00:00:00Z",
              status: { edge: "e-home", online: true, last_seen: "2026-12-19T08:59:45Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/status");
    expect(await screen.findByText("No losses in 24h")).toBeInTheDocument();

    // Advance 31s past the 09:00 boundary while the second /metrics request is still pending.
    await act(async () => {
      vi.advanceTimersByTime(31_000);
    });
    await waitFor(() => expect(metricsCalls).toBeGreaterThanOrEqual(2));
    // Must keep showing "No losses in 24h", never flashing a false "Stale data" from the previous response.
    expect(screen.getByText("No losses in 24h")).toBeInTheDocument();
    expect(screen.queryByText("Stale data")).not.toBeInTheDocument();

    await act(async () => {
      releaseRefresh();
    });
    expect(await screen.findByText("No losses in 24h")).toBeInTheDocument();
  });

  it("distinguishes quiet Overview telemetry from missing telemetry and displays actual completed chart end times (#1264)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T12:14:20Z"));
    const t0 = Math.floor(Date.parse("2026-12-19T11:45:00Z") / 1000);
    const t1 = Math.floor(Date.parse("2026-12-19T12:00:00Z") / 1000);

    // 1. Fresh Core with no telemetry series at all: neutral empty states, no fake zeros, no Incomplete data.
    mockApi(
      makeOverviewRoutes({
        from: "2026-12-18T12:14:20Z",
        to: "2026-12-19T12:14:20Z",
        stepS: 900,
        metrics: (c) => ({
          step_s: 900,
          range: makeChartRange(c.query.get("from")!, c.query.get("to")!, 900),
          series: [],
        }),
      }),
    );

    const firstRender = renderLive("/?window=72h");
    expect(await screen.findByText("No DNS telemetry in this time range.")).toBeInTheDocument();
    expect(await screen.findByText("No feed update telemetry in this time range.")).toBeInTheDocument();
    expect(screen.queryByText(/Incomplete data/i)).not.toBeInTheDocument();
    expect(screen.queryByText("+0")).not.toBeInTheDocument();
    firstRender.unmount();

    // 2. Quiet covered Overview: zero queries + Core presence with no feed runs -> zero totals, no Incomplete data,
    // and right-edge tick displays the actual last completed boundary (12:00), never "Now".
    mockApi(
      makeOverviewRoutes({
        from: "2026-12-16T12:14:20Z",
        to: "2026-12-19T12:14:20Z",
        stepS: 900,
        metrics: (c) => {
          const requested = (c.query.get("series") ?? "").split(",");
          const range = makeChartRange(c.query.get("from")!, c.query.get("to")!, 900);
          if (requested.includes("queries")) {
            return {
              step_s: 900,
              range,
              series: [
                { name: "queries", labels: {}, edge: null, points: [[t0, 0], [t1, 0]] },
                { name: "by_decision.allow", labels: {}, edge: null, points: [[t0, 0], [t1, 0]] },
              ],
            };
          }
          return {
            step_s: 900,
            range,
            series: [{ name: "core_disk_used", labels: {}, edge: null, points: [[t0, 4096], [t1, 4096]] }],
          };
        },
      }),
    );

    renderLive("/?window=72h");
    expect(await screen.findByText("No queries recorded")).toBeInTheDocument();
    expect(await screen.findByText("No record changes")).toBeInTheDocument();
    expect(screen.queryByText(/Incomplete data/i)).not.toBeInTheDocument();
    expect(screen.queryByText("Now")).not.toBeInTheDocument();
    // Both charts end at t0+900 = 12:00:00Z (t1 is [12:00, 12:15), dropped as incomplete at 12:14:20Z).
    const completedEndTimes = document.querySelectorAll('time[datetime="2026-12-19T12:00:00.000Z"]');
    expect(completedEndTimes.length).toBeGreaterThanOrEqual(2);
  });

  it("marks incomplete metric results and partial active-profile counts across Overview and System status (#1267)", async () => {
    const baseMs = Math.floor(Date.now() / 300_000) * 300_000 - 3_600_000;
    const t0 = Math.floor(baseMs / 1000);
    const t1 = t0 + 300;
    let complete = false;

    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const from = c.query.get("from")!;
          const to = c.query.get("to")!;
          const requested = (c.query.get("series") ?? "").split(",");
          const range = {
            ...makeChartRange(from, to, 300),
            clipped: !complete,
            retained_from: !complete ? new Date(t0 * 1000).toISOString() : null,
            complete,
            incomplete_reason: complete
              ? null
              : "series queries has more than 10000 label sets; the rest are left out",
          };
          if (requested.includes("feed_records_added")) {
            return {
              step_s: 300,
              range,
              series: [{ name: "core_disk_used", labels: {}, edge: null, points: [[t0, 4096], [t1, 4096]] }],
            };
          }
          if (requested.includes("core_rss")) {
            return {
              step_s: 300,
              range,
              series: [
                { name: "core_rss", labels: {}, edge: null, points: [[t0, 64_000_000], [t1, 64_000_000]] },
                { name: "queries", labels: {}, edge: "e-home", points: [[t0, 10], [t1, 12]] },
              ],
            };
          }
          return {
            step_s: 300,
            range,
            series: [
              { name: "queries", labels: {}, edge: null, points: [[t0, 10], [t1, 20]] },
              { name: "by_decision.allow", labels: {}, edge: null, points: [[t0, 10], [t1, 20]] },
            ],
          };
        },
      },
      { method: "GET", path: "/devices", body: { items: [], total: 2, complete: true, next_cursor: null } },
      { method: "GET", path: "/unifi/clients", body: [] },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            { id: "p1", name: "Home", allow: [], block: [] },
            { id: "p2", name: "Guest", allow: [], block: [] },
            { id: "p3", name: "IoT", allow: [], block: [] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: {
          total: 30,
          by_decision: { allow: 30, block: 0, refused: 0, rewrite: 0, servfail: 0 },
          complete: false,
          from: "2026-12-16T10:00:00Z",
          to: "2026-12-19T12:00:00Z",
          over_time: [],
          step_s: 300,
          most: {
            names: [],
            blocked_names: [],
            devices: [],
            profiles: [
              { key: "p1", count: 15 },
              { key: "p2", count: 10 },
              { key: "p3", count: 5 },
            ],
          },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              created_at: "2026-12-15T00:00:00Z",
              status: { edge: "e-home", online: true, last_seen: new Date().toISOString(), conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/queues", body: [] },
      { method: "GET", path: "/alert-kinds", body: [] },
    ]);

    const overview = renderLive("/");
    // Only actual truncation needs a warning when the range also extends beyond retention.
    expect(await screen.findAllByText("Partial results")).not.toHaveLength(0);
    expect(screen.queryByText("Showing retained range")).not.toBeInTheDocument();
    expect(
      (await screen.findAllByText(/series queries has more than 10000 label sets/i)).length,
    ).toBeGreaterThanOrEqual(1);
    // Partial active profiles (<100 cap) displays "3+" and warns about the 74-partition scan limit.
    expect(await screen.findByText("3+")).toBeInTheDocument();
    expect(await screen.findByText("Partial client and profile activity")).toBeInTheDocument();
    overview.unmount();

    // System status shares one concise partial-results banner and avoids claiming "No losses" from truncated metrics.
    const statusView = renderLive("/status");
    expect(await screen.findAllByText("Partial results")).toHaveLength(1);
    expect(screen.queryByText("Showing retained range")).not.toBeInTheDocument();
    expect(screen.queryByText(/No losses in/i)).not.toBeInTheDocument();
    statusView.unmount();

    // Complete data after refresh clears the partial-results banner.
    complete = true;
    renderLive("/status");
    expect(await screen.findByText("No losses in 24h")).toBeInTheDocument();
    expect(screen.queryByText("Partial results")).not.toBeInTheDocument();
  });

  it("links the Overview cards to feeds, clients and profiles", async () => {
    const t0 = Date.parse("2026-11-24T12:00:00Z") / 1000;
    mockApi(
      makeOverviewRoutes({
        from: new Date(t0 * 1000).toISOString(),
        to: new Date((t0 + 300) * 1000).toISOString(),
        metrics: (c) => ({
          step_s: 300,
          range: makeChartRange(c.query.get("from")!, c.query.get("to")!, 300),
          series: [{ name: "core_disk_used", labels: {}, edge: null, points: [[t0, 4096]] }],
        }),
        extra: [
          { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
          { method: "GET", path: "/feed-status", body: [] },
        ],
      }),
    );

    renderLive("/");
    const allFeeds = await screen.findByRole("link", { name: /All feeds/i });
    expect(allFeeds).toHaveAttribute("href", "/feeds");
    const devices = screen.getByRole("heading", { name: "Devices" }).closest("section")!;
    expect(within(devices).getByRole("link", { name: "Clients" })).toHaveAttribute("href", "/client-devices");
    expect(await within(devices).findByText(/No listed clients/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "All profiles" })).toHaveAttribute("href", "/profiles");
    expect(screen.queryByRole("heading", { name: /Gateways|Picket Core/ })).not.toBeInTheDocument();

    fireEvent.click(allFeeds);
    expect(await screen.findByRole("heading", { name: "Feeds" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/feeds");
  });

  it("shows grouped causes, pending work without open alerts, watched conditions, partial notice, and nav counts (#1263)", async () => {
    const baseMs = Math.floor(Date.now() / 300_000) * 300_000 - 3_600_000;
    const t0 = Math.floor(baseMs / 1000);
    let attentionState = "waiting_only" as "waiting_only" | "grouped_partial" | "resolved";

    const makeGroup = (i: number) => ({
      key: `edge_offline:gw-${i}`,
      kind: "edge_offline",
      area: "health",
      severity: "critical",
      count: i === 1 ? 3 : 1,
      since: "2026-12-19T11:00:00Z",
      alert: {
        id: 100 + i,
        kind: "edge_offline",
        area: "health",
        severity: "critical",
        state: "open",
        title: `Gateway gw-${i} is offline`,
        summary: "No heartbeat received.",
        first_seen: "2026-12-19T11:00:00Z",
        last_seen: "2026-12-19T11:55:00Z",
        count: 1,
        edge: `gw-${i}`,
      },
    });

    mockApi([
      {
        method: "GET",
        path: "/attention",
        body: () => {
          if (attentionState === "waiting_only") {
            return {
              alerts: [],
              waiting: {
                config_errors: 1,
                config_warnings: 2,
                edges_pending: 2,
                edges_pending_since: "2026-12-19T11:30:00Z",
                secrets_empty: 1,
                clock_synced: false,
                write_fault: "Core can't save: the file system is read-only.",
              },
              watched: [
                {
                  key: "edge_offline:e-home",
                  alert_kind: "edge_offline",
                  edge: "e-home",
                  condition_key: null,
                  since: "2026-12-19T11:59:00Z",
                  alert_after_s: 90,
                  alert_at: "2026-12-19T12:00:30Z",
                },
              ],
              counts: {
                total: 0,
                by_area: { traffic: 0, lists: 0, health: 0 },
                by_severity: { info: 0, warning: 0, critical: 0 },
                by_kind: {},
              },
              state: "ok",
            };
          }
          if (attentionState === "grouped_partial") {
            return {
              alerts: [
                {
                  key: "feed_added:provider:prov-1",
                  kind: "feed_added",
                  area: "lists",
                  severity: "info",
                  count: 4,
                  since: "2026-12-19T10:00:00Z",
                  alert: {
                    id: 50,
                    kind: "feed_added",
                    area: "lists",
                    severity: "info",
                    state: "open",
                    title: "New files found in Threat Feed",
                    summary: "Review new files.",
                    first_seen: "2026-12-19T10:00:00Z",
                    last_seen: "2026-12-19T11:50:00Z",
                    count: 1,
                    feed_provider: "prov-1",
                  },
                },
                ...Array.from({ length: 6 }, (_, idx) => makeGroup(idx + 1)),
              ],
              waiting: {
                config_errors: 0,
                config_warnings: 0,
                edges_pending: 0,
                edges_pending_since: null,
                secrets_empty: 0,
                clock_synced: true,
              },
              watched: [
                {
                  key: "edge_offline:gw-1:alt",
                  alert_kind: "edge_offline",
                  edge: "gw-1",
                  condition_key: "alt",
                  since: "2026-12-19T11:58:00Z",
                  alert_after_s: 90,
                  alert_at: "2026-12-19T12:00:00Z",
                },
              ],
              counts: {
                total: 25000,
                by_area: { traffic: 0, lists: 4, health: 24996 },
                by_severity: { info: 4, warning: 0, critical: 24996 },
                by_kind: { feed_added: 4, edge_offline: 24996 },
              },
              state: "partial",
            };
          }
          return {
            alerts: [],
            waiting: {
              config_errors: 0,
              config_warnings: 0,
              edges_pending: 0,
              edges_pending_since: null,
              secrets_empty: 0,
              clock_synced: true,
            },
            watched: [],
            counts: { total: 0, by_area: {}, by_severity: {}, by_kind: {} },
            state: "ok",
          };
        },
      },
      {
        method: "GET",
        path: "/alert-kinds",
        body: [{ kind: "edge_offline", title: "Gateway offline", area: "health", default_severity: "critical", default_delay_s: 90, effective_delay_s: 90 }],
      },
      ...makeOverviewRoutes({
        edges: [{ id: "e-home", name: "Home gateway", online: true }],
        from: new Date(t0 * 1000).toISOString(),
        to: new Date((t0 + 300) * 1000).toISOString(),
        metrics: (c) => ({
          step_s: 300,
          range: makeChartRange(c.query.get("from")!, c.query.get("to")!, 300),
          series: [{ name: "core_disk_used", labels: {}, edge: null, points: [[t0, 4096]] }],
        }),
      }),
    ]);

    // 1. Waiting work + watched conditions with 0 open alerts.
    const view1 = renderLive("/");
    expect(await screen.findByText("No open alerts")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Core clock is not synchronised/i })).toHaveAttribute("href", "/status");
    expect(screen.getByRole("link", { name: /Core can't write to its disk.*read-only/i })).toHaveAttribute("href", "/status");
    expect(screen.getByRole("link", { name: /1 configuration error, 2 warnings/i })).toHaveAttribute("href", "/settings");
    expect(screen.getByRole("link", { name: /2 gateways awaiting enrollment/i })).toHaveAttribute("href", "/unifi-devices/new");
    expect(screen.getByRole("link", { name: /1 secret has no value/i })).toHaveAttribute("href", "/secrets");
    expect(screen.getByText("Pending alerts")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Gateway offline · Home gateway/i })).toHaveAttribute("href", "/unifi-devices/e-home");
    // Sidebar nav badges reflect pending work without open alerts.
    expect(screen.getByRole("link", { name: "UniFi Devices, 2 pending keys" })).toBeInTheDocument();
    view1.unmount();

    // 2. Grouped causes (>6 groups), per-provider feed_added linking to Files tab, exact 25,000 total + partial warning.
    attentionState = "grouped_partial";
    const view2 = renderLive("/");
    expect(await screen.findByRole("link", { name: /View all 25,000 alerts/i })).toHaveAttribute("href", "/alerts?state=open");
    expect(await screen.findByText("Partial alert grouping")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /New files found in Threat Feed \(4 files awaiting review\)/i })).toHaveAttribute(
      "href",
      "/feed-providers/prov-1/files",
    );
    expect(screen.getByRole("link", { name: /Gateway gw-1 is offline \(×3\)/i })).toHaveAttribute("href", "/alerts/101");
    expect(screen.getByText("Showing 6 of 7 grouped causes.")).toBeInTheDocument();
    // Watched condition with a distinct condition_key on the same gateway/kind remains visible.
    expect(screen.getByRole("link", { name: /Gateway offline · gw-1/i })).toHaveAttribute("href", "/unifi-devices/gw-1");
    view2.unmount();

    // 3. Recovery after resolution returns to clean empty state.
    attentionState = "resolved";
    renderLive("/");
    expect(await screen.findByText("No open alerts or pending work.")).toBeInTheDocument();
  });

  it("surfaces blocked background jobs and refreshes live queue state during fixed custom ranges (#1272)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const histFrom = "2026-12-18T00:00:00.000Z";
    const histTo = "2026-12-18T06:00:00.000Z";
    let queueReads = 0;
    let recovered = false;

    const api = mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => ({
          step_s: 300,
          range: makeChartRange(c.query.get("from")!, c.query.get("to")!, 300),
          series: [
            { name: "core_rss", labels: {}, edge: null, points: [[Math.floor(Date.parse(histFrom) / 1000), 64_000_000]] },
          ],
        }),
      },
      {
        method: "GET",
        path: "/queues",
        body: () => {
          queueReads += 1;
          return [
            {
              id: "lookup",
              name: "Async lookups",
              lane: "light",
              ready: 0,
              delayed: recovered ? 0 : 5,
              in_flight: 0,
              oldest_ready_age_s: null,
              status: recovered ? { state: "idle" } : { state: "waiting", waiting_reason: "invalid_credentials" },
              dropped: { window_s: 21600, by_reason: {} },
            },
            {
              id: "crosscheck",
              name: "Cross-check",
              lane: "light",
              ready: 0,
              delayed: 0,
              in_flight: 0,
              oldest_ready_age_s: null,
              status: { state: "idle" },
              dropped: { window_s: 21600, by_reason: {} },
            },
            {
              id: "feed_check",
              name: "Feed checks",
              lane: "light",
              ready: queueReads >= 2 ? 3 : 0,
              delayed: 0,
              in_flight: 0,
              oldest_ready_age_s: null,
              status: queueReads >= 2 ? { state: "ready" } : { state: "idle" },
              dropped: { window_s: 21600, by_reason: {} },
            },
          ];
        },
      },
      { method: "GET", path: "/alert-kinds", body: [] },
      {
        method: "GET",
        path: "/alerts",
        body: () => ({
          items: recovered
            ? []
            : [
                {
                  id: 301,
                  kind: "lookup_provider_auth_failed",
                  area: "health",
                  severity: "warning",
                  state: "open",
                  title: "Lookup provider rejected credentials",
                  summary: "Provider returned 401.",
                  first_seen: "2026-12-19T11:00:00Z",
                  last_seen: "2026-12-19T11:55:00Z",
                  count: 1,
                },
                {
                  id: 302,
                  kind: "crosscheck_paused",
                  area: "health",
                  severity: "warning",
                  state: "open",
                  title: "Independent DNS checks paused",
                  summary: "Paused after repeated failures.",
                  first_seen: "2026-12-19T11:00:00Z",
                  last_seen: "2026-12-19T11:55:00Z",
                  count: 1,
                },
              ],
          next_cursor: null,
        }),
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive(`/status?from=${encodeURIComponent(histFrom)}&to=${encodeURIComponent(histTo)}`);
    expect(await screen.findByText(/Needs attention/i)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Background jobs"));
    expect((await screen.findAllByText(/Invalid credentials/i)).length).toBeGreaterThanOrEqual(1);
    expect(await screen.findByText("Lookup provider rejected credentials")).toBeInTheDocument();
    expect(await screen.findByText("Independent DNS checks paused")).toBeInTheDocument();
    expect(screen.queryByText(/queue issue/i)).not.toBeInTheDocument();

    const initialReads = queueReads;
    // Fixed historical range refreshes live queue state after 30 s without shifting [from, to).
    recovered = true;
    await act(async () => {
      vi.advanceTimersByTime(31_000);
    });
    await waitFor(() => expect(queueReads).toBeGreaterThan(initialReads));

    const queueCalls = api.calls.filter((c) => c.path === "/queues");
    expect(queueCalls.length).toBeGreaterThanOrEqual(2);
    for (const call of queueCalls) {
      expect(call.query.get("from")).toBe(histFrom);
      expect(call.query.get("to")).toBe(histTo);
    }
  });
});
