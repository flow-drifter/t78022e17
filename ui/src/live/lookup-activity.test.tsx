import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Chart } from "@/api/types";
import { buildLookupHealth, lookupHealthSeries } from "@/features/status/metrics";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { makeTestProfile } from "./profile-test-helpers";
import { makeTotals, renderLive } from "./queries-test-helpers";

const FROM = "2026-11-24T00:00:00Z";
const TO = "2026-11-24T01:00:00Z";
const START = Date.parse(FROM) / 1000;
const STEP = 300;
const RANGE = { from: Date.parse(FROM), to: Date.parse(TO) };
const EMPTY = { items: [], next_cursor: null };

type Readings = Record<string, readonly (number | null)[]>;

/** One reading for each 5 minutes, and for those left out the last one. Core ran all the time. `overall`: percentiles of all of it. */
function chartOf(readings: Readings, provider = "p1", overall: Record<string, number> = {}): Pick<Chart, "step_s" | "series"> {
  return {
    step_s: STEP,
    series: Object.entries({ core_rss: [1], ...readings }).map(([name, values]): Chart["series"][number] => ({
      name,
      labels: name === "core_rss" ? {} : { provider },
      edge: null,
      overall: overall[name],
      points: Array.from({ length: 12 }, (_, i) => [START + i * STEP, values[Math.min(i, values.length - 1)] ?? null]),
    })),
  };
}
const healthOf = (readings: Readings, overall?: Record<string, number>) => buildLookupHealth(chartOf(readings, "p1", overall), "p1", RANGE);
const zeros = (...values: (number | null)[]) => [...values, 0];
const gaps = (...values: (number | null)[]) => [...values, null];

describe("the calls to a lookup provider", () => {
  it("are those of Core and of the gateways, each counted once by how it ended", () => {
    const health = healthOf({
      "lookups.p1.call_ms.count": zeros(100),
      "lookups.p1.late": zeros(6),
      "lookups.p1.errors": zeros(3),
      "lookups.p1.rejected": zeros(1),
      "lookups.p1.call_ms.p50": gaps(15),
      lookup_calls: zeros(40),
      lookup_timeouts: zeros(2),
      lookup_errors: zeros(1),
      lookup_rejected: zeros(1),
    });
    expect(health).toMatchObject({ answered: 126, late: 6, failed: 8 });
    expect(health.points[0]).toMatchObject({ answered: 126, late: 6, failed: 8, missing: false });
    expect(health.points[1]).toMatchObject({ answered: 0, late: 0, failed: 0, missing: false });
    // The queries that waited in vain aren't calls.
    expect(lookupHealthSeries("p1")).not.toContain("lookups.p1.timeouts");
  });

  it("count in the step in which they end, each once", () => {
    const health = healthOf({
      // One is answered a step after it started, and another fails.
      "lookups.p1.calls": zeros(10, 1),
      "lookups.p1.call_ms.count": zeros(8, 2, 1),
      "lookups.p1.errors": zeros(0, 1),
      "lookups.p1.call_ms.p50": gaps(15, 200, 100),
    });
    expect(health).toMatchObject({ answered: 10, late: 0, failed: 1 });
    expect(health.points.slice(0, 3).map((p) => [p.answered, p.failed])).toEqual([[8, 0], [1, 1], [1, 0]]);
  });

  it("leave out those that had no route, also beside another gateway's", () => {
    expect(healthOf({ "lookups.p1.calls": [20] })).toMatchObject({ answered: 0, late: 0, failed: 0 });
    // One gateway asked 30 names and had its answers. The other has no route: a start for each name, and no end.
    const both = healthOf({ "lookups.p1.calls": zeros(60), "lookups.p1.call_ms.count": zeros(30), "lookups.p1.call_ms.p50": gaps(20) });
    expect(both).toMatchObject({ answered: 30, late: 0, failed: 0 });
  });

  it("leave out another provider's", () => {
    const other = chartOf({ lookup_calls: [5], lookup_errors: [5] }, "p2");
    expect(buildLookupHealth(other, "p1", RANGE)).toMatchObject({ answered: 0, failed: 0 });
  });

  it("have a cache hit rate and the median call time of the gateways and of Core", () => {
    const health = healthOf({
      "lookups.p1.call_ms.count": zeros(90, 5, 5),
      "lookups.p1.call_ms.p50": gaps(12, 80, 300),
      "lookups.p1.cache_hits": zeros(60),
      "lookups.p1.set_hits": zeros(20),
      "lookups.p1.cache_misses": zeros(20),
      lookup_cache_misses: zeros(7),
      // The self-test alone: a time, and no call of a lookup.
      "lookup_call_ms.p50": gaps(40),
    }, { "lookups.p1.call_ms.p50": 14, "lookup_call_ms.p50": 40 });
    // One lookup among the self-tests, which are most of what Core timed.
    const asked = healthOf({ lookup_calls: zeros(0, 1), "lookup_call_ms.p50": [40, 400, 40] }, { "lookup_call_ms.p50": 40 });
    expect(asked.core.ms).toBe(400);
    expect(health.gateways).toEqual({ hitRate: 80, ms: 14 });
    expect(health.core).toEqual({ hitRate: 0, ms: null });
    expect(healthOf({}).gateways).toEqual({ hitRate: null, ms: null });
  });

  it("are missing only while neither Core nor a gateway reported", () => {
    const { points } = healthOf({ core_rss: [null, null, 1], "lookups.p1.calls": gaps(null, 4) });
    expect(points.slice(0, 3).map((p) => p.missing)).toEqual([true, false, false]);
  });
});

const attached = (timing: "before_answer" | "after_answer") => [{ provider: "p1", timing, include_bundles: [], exclude_bundles: [] }];

function open(routes: Route[] = [], { readings = {}, overall, oldest = "2026-11-20T00:00:00Z" }: { readings?: Readings; overall?: Record<string, number>; oldest?: string } = {}) {
  const provider = { id: "p1", name: "Sample check", module: "dns", preset: null, config: {} };
  const api = mockApi([
    ...routes,
    { path: "/logs/totals", body: { ...makeTotals(FROM, TO, { allow: 20, block: 9, refused: 0, servfail: 1 }), blocked_by_lookup: 7 } },
    { path: "/metrics", body: { ...chartOf(readings, "p1", overall), boundaries: [], scopes: {}, stale_after_s: {}, range: { from: FROM, to: TO, step_s: STEP, retained_from: null, clipped: false, complete: true, incomplete_reason: null } } },
    { path: "/coverage", body: { query_logs: { retained_from: oldest, retention_s: 259_200 }, metrics: { retained_from: oldest, retention_s: 259_200 }, logs_began: oldest } },
    { path: "/lookup-modules", body: [] },
    { path: "/lookup-providers", body: { items: [provider], next_cursor: null } },
    {
      path: "/lookup-providers/p1/status",
      body: { provider: "p1", module: "dns", state: "active", cache_generation: "gen-1", flush_state: "confirmed", flush_history: [], verdicts: 0, blocks: 0, queue: 0, instances: [], open_alerts: [] },
    },
    { path: "/lookup-providers/p1/resolved", body: { stored: provider, effective: provider, inherited: {}, provenance: {}, chain: [], revision: "r1" } },
    { path: "/references", body: { kind: "lookup_provider", id: "p1", used_by: [], uses: [], complete: true } },
    ...["/upstream-groups", "/upstreams", "/proxies", "/profiles", "/bundles", "/secrets", "/trust-stores", "/edges", "/logs"].map((path) => ({ path, body: EMPTY })),
  ]);
  renderLive(`/lookup-providers/p1?from=${FROM}&to=${TO}`);
  return api;
}

const card = async (title: string) => {
  const section = (await screen.findByRole("heading", { name: title })).closest("section");
  if (!section) throw new Error(`no card ${title}`);
  return section;
};

describe("the Overview of a lookup provider", () => {
  it("starts with its checked queries and its health, and has the actions below them", async () => {
    const api = open();
    const checked = await card("Checked queries");
    expect(await within(checked).findByText("7 blocked by this provider")).toHaveAttribute("title", expect.stringContaining("fail closed"));
    expect(checked).not.toHaveTextContent("Block rate");
    expect(within(checked).getByRole("button", { name: /Blocked/ })).toHaveTextContent("9");
    await screen.findByRole("button", { name: "Clear cache" });
    const titles = screen.getAllByRole("heading").map((h) => h.textContent);
    const first = titles.indexOf("Checked queries");
    expect(titles.slice(first, first + 4)).toEqual(["Checked queries", "Provider health", "Quick actions", "Self-test"]);

    const asked = api.calls.filter((c: Call) => c.path === "/logs/totals");
    expect(asked).toHaveLength(1);
    expect(asked[0]?.query.get("lookup_provider")).toBe("p1");
    // The names and devices with the most queries cost four more reads of the log, and nothing shows them.
    expect(asked[0]?.query.has("most")).toBe(false);
  });

  it("opens the same queries, of the chosen result", async () => {
    open();
    const checked = await card("Checked queries");
    fireEvent.click(await within(checked).findByRole("button", { name: /Blocked/ }));
    expect(checked).toHaveTextContent("9 of 30 queries");
    const links = screen.getAllByRole("link", { name: "View in Queries" });
    expect(links).toHaveLength(1);
    const url = new URL(links[0]?.getAttribute("href") ?? "", "http://picket.test");
    expect(url.pathname).toBe("/queries");
    expect(Object.fromEntries(url.searchParams)).toMatchObject({ lookup_provider: "p1", decision: "block" });
    expect(Date.parse(url.searchParams.get("from") ?? "")).toBe(RANGE.from);
    expect(Date.parse(url.searchParams.get("to") ?? "")).toBe(RANGE.to);
  });

  it("keeps the chosen result in its address, also over a reload", async () => {
    open();
    fireEvent.click(await within(await card("Checked queries")).findByRole("button", { name: /Blocked/ }));
    await waitFor(() => expect(new URLSearchParams(window.location.search).get("decision")).toBe("block"));
    cleanup();
    renderLive(window.location.pathname + window.location.search);
    const checked = within(await card("Checked queries"));
    expect(await checked.findByRole("button", { name: /Blocked/ })).toHaveAttribute("aria-pressed", "true");
    expect(checked.getByRole("button", { name: /Allowed/ })).toHaveAttribute("aria-pressed", "false");
  });

  it("names the profiles whose allowed queries aren't logged", async () => {
    const profiles = [
      makeTestProfile("kids", "Kids", { query_log: "blocked_and_problems", lookup_providers: attached("before_answer") }),
      makeTestProfile("all", "Everyone", { query_log: "all", lookup_providers: attached("before_answer") }),
      makeTestProfile("none", "Without it", { query_log: "blocked_and_problems", lookup_providers: [] }),
    ];
    open([{ path: "/profiles", body: { items: profiles, next_cursor: null } }]);
    const row = (await within(await card("Checked queries")).findByText("Allowed queries not logged")).parentElement;
    expect(row).toHaveTextContent(/^Allowed queries not loggedKids$/);
    expect(screen.queryByText("Checks after the answer")).toBeNull();
  });

  it("says that checks after the answer need request tracing, and nothing of profiles that log all", async () => {
    // A profile that sets nothing logs all queries.
    const inheriting = makeTestProfile("kids", "Kids", { lookup_providers: attached("after_answer") });
    open([{ path: "/profiles", body: { items: [inheriting], next_cursor: null } }]);
    const checked = await card("Checked queries");
    expect((await within(checked).findByText("Checks after the answer")).parentElement).toHaveTextContent("Only with request tracing");
    expect(within(checked).queryByText("Allowed queries not logged")).toBeNull();
  });

  it("is calm about a provider that no profile uses", async () => {
    open([{ path: "/logs/totals", body: { ...makeTotals(FROM, TO, { allow: 0, block: 0, refused: 0, servfail: 0 }), blocked_by_lookup: 0 } }]);
    expect(await within(await card("Checked queries")).findByText("No checked queries logged")).toBeInTheDocument();
    const health = await card("Provider health");
    expect(await within(health).findByText("No finished calls")).toBeInTheDocument();
    expect(health.querySelector(".missing")).toBeNull();
    expect(within(health).getByText("Cache hit rate").parentElement).toHaveTextContent("—");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows its health of Core alone where no gateway asks it", async () => {
    open([], { readings: { lookup_calls: zeros(30), lookup_errors: zeros(4), "lookup_call_ms.p50": gaps(21.26), lookup_cache_hits: zeros(1), lookup_cache_misses: zeros(3) } });
    const health = await card("Provider health");
    await waitFor(() => expect(within(health).getByRole("button", { name: /Answered/ })).toHaveTextContent("26"));
    expect(within(health).getByText("Median call time").parentElement).toHaveTextContent(/^Median call timeCore 21.3 ms$/);
    expect(within(health).getByText("Cache hit rate").parentElement).toHaveTextContent(/^Cache hit rateCore 25.0%$/);
    fireEvent.click(within(health).getByRole("button", { name: /Failed/ }));
    const chart = within(health).getByRole("slider");
    fireEvent.focus(chart);
    expect(chart).toHaveAttribute("aria-valuetext", expect.stringMatching(/Calls 4$/));
  });

  it("shows no count of calls where nothing was recorded, and a measured 0", async () => {
    const answered = async () => within(await card("Provider health")).findByRole("button", { name: /Answered/ });
    open([], { readings: { core_rss: [null] } });
    expect(await answered()).toHaveTextContent(/^Answered—$/);
    cleanup();
    open([], { readings: { core_rss: [null, null, 1] } });
    expect(await answered()).toHaveTextContent(/^Answered0$/);
  });

  it("labels the time before the first reading, without a notice", async () => {
    open([], { readings: { core_rss: [null, null, null, 1] }, oldest: "2026-11-24T00:15:10Z" });
    for (const title of ["Checked queries", "Provider health"]) {
      expect(await within(await card(title)).findByText("No data yet")).toBeInTheDocument();
    }
    expect(screen.queryByText(/Partial|Stale|Outside retained/)).toBeNull();
  });

  it("shows time past retention as expired in the health chart", async () => {
    const retained_from = "2026-11-25T00:00:00Z";
    open([{ path: "/metrics", body: () => reply(422, { error: { code: "range_not_retained", message: "not kept", details: { retained_from } } }) }]);
    const health = await card("Provider health");
    expect(await within(health).findByText("Expired")).toBeInTheDocument();
    expect(within(health).queryByRole("alert")).toBeNull();
  });

  it("says which read failed and keeps the rest of the page", async () => {
    const failed = () => reply(500, { error: { code: "internal", message: "broken" } });
    open([{ path: "/logs/totals", body: failed }, { path: "/metrics", body: failed }]);
    expect(await screen.findByText("Could not load checked queries")).toBeInTheDocument();
    expect(await screen.findByText("Could not load provider health")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Clear cache" })).toBeEnabled();
  });
});
