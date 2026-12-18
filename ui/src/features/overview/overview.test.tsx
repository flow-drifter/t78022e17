// Overview: what needs a person (the same list as the top bar's), conditions on their way to an
// alert, whether each part works now, and the traffic of the chosen range.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { EdgeView } from "@/api/types";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { areaOfKind } from "@/test/alerts";
import { renderApp } from "@/test/render";
import { KNOWN_DEVICES } from "@/test/core-w5";
import fixtures from "@/test/fixtures/core.json";
import { watchedFromCore, watchedWords } from "@/features/attention/watched";

const T = { timeout: 8000 };
const page = (items: unknown[]) => ({ items, next_cursor: null });
const SETTINGS = fixtures["/settings"] as { lanca: object; settings: { alerts: object } } & Record<string, unknown>;
const EDGE = (fixtures["/edges"] as { items: Record<string, unknown>[] }).items[0]!;
const alert = (id: number, kind: string, extra: object = {}) => ({ id, type: "operational", severity: "warning", state: "open", kind, area: areaOfKind(kind), title: `Alert ${id}`, count: 1, first_seen: "2026-11-24T02:00:00.000000Z", last_seen: "2026-11-24T02:00:00.000000Z", details: {}, ...extra });
const panel = async (title: string) => (await screen.findByRole("heading", { name: title }, T)).closest("section") as HTMLElement;

describe("conditions on their way to an alert, as core states them (A-20, A-51)", () => {
  const at = (time: string) => Date.parse(`2026-11-24T${time}Z`);
  const edges = (last_seen: string | null = "2026-11-24T10:00:00.000000Z") => [{ id: "e-1", name: "Garage", status: { online: false, last_seen, conditions: [] } }] as unknown as EdgeView[];
  const w = (o: object = {}) => ({ key: "edge_offline:e-1", alert_kind: "edge_offline", edge: "e-1", since: "2026-11-24T10:00:00.000000Z", alert_after_s: 300, alert_at: "2026-11-24T10:05:00.000000Z", ...o });

  it("words an offline edge with how long it has been offline and when its alert opens, by core's count", () => {
    expect(watchedFromCore([w()], edges(), at("10:04:00"))).toEqual([{ key: "edge_offline:e-1", text: "Edge Garage has been offline for 4 min; the alert opens in 60 s" }]);
    // An edge that never connected, counted from when core says.
    expect(watchedFromCore([w()], edges(null), at("10:04:00"))[0]!.text).toBe("Edge Garage has not connected for 4 min; the alert opens in 60 s");
    // Core counts from its own start after a restart: the time it states is the one said.
    expect(watchedFromCore([w({ alert_at: "2026-11-24T10:00:00.000000Z" })], edges(), at("10:04:00"))[0]!.text).toBe("Edge Garage has been offline for 4 min; the alert opens after 5 min");
  });

  it("words a condition an edge reports by its alert kind and key", () => {
    const up = w({ key: "edge_upstream_down:e-1:quad9", alert_kind: "edge_upstream_down", condition_key: "quad9", alert_after_s: 120, alert_at: "2026-11-24T10:02:00.000000Z" });
    expect(watchedFromCore([up], edges(), at("10:01:00"))).toEqual([{ key: "edge_upstream_down:e-1:quad9", text: "Edge Garage: an edge cannot reach its upstreams (quad9) for 60 s; the alert opens in 60 s" }]);
    expect(watchedWords(watchedFromCore([up], edges(), at("10:01:00")))).toBe("No alert is open and nothing waits for you; 1 condition is being watched.");
  });
});

describe("Overview", () => {
  it("computes totals from the edges' counters and shows the top lists from the query log", async () => {
    const pts = (vals: (number | null)[]) => vals.map((v, i) => [1_800_000_000 + i * 300, v]);
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const series = (c.query.get("series") ?? "").split(",");
          if (!series.includes("queries")) return { step_s: 300, series: [] };
          return {
            step_s: 300,
            series: [
              { name: "queries", labels: {}, edge: null, points: pts([100, 300]) },
              { name: "by_decision.block", labels: {}, edge: null, points: pts([25, 75]) },
              { name: "cache_hits", labels: {}, edge: null, points: pts([60, null]) },
              { name: "cache_misses", labels: {}, edge: null, points: pts([20, 20]) },
            ],
          };
        },
      },
      KNOWN_DEVICES,
    ]);
    renderApp("/");
    const totals = await screen.findByRole("group", { name: "Totals" }, T);
    expect(await within(totals).findByText("400", undefined, T)).toBeInTheDocument();
    expect(within(totals).getByText("25.0 %")).toBeInTheDocument(); // 100 blocked of 400
    expect(within(totals).getByText("60.0 %")).toBeInTheDocument(); // 60 of (60 + 40)
    expect(totals.getAttribute("data-rendered")?.split(" ").sort()).toEqual(["by_decision.block", "cache_hits", "cache_misses", "queries"]);
    // The top lists: core's captured `top` answers (blocked names, allowed names, devices).
    expect(await screen.findByRole("link", { name: "malware.example" }, T)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "www.example.com" })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "tablet" }, T)).toBeInTheDocument();
  });

  it("says a total was not recorded or could not be read, never zero", async () => {
    mockApi([{ method: "GET", path: "/metrics", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) }]);
    renderApp("/");
    const totals = await screen.findByRole("group", { name: "Totals" }, T);
    await waitFor(() => expect(within(totals).getAllByText("Unavailable")).toHaveLength(3), T);
    expect(totals).not.toHaveTextContent(/\b0\b/);
    expect(totals.getAttribute("data-rendered") ?? "").toBe("");
  });

  it("keeps the range and edge in links to Queries and to a device", async () => {
    mockApi([{ method: "GET", path: "/top", body: { items: [{ key: "ads.example", id: "c-tv", count: 12 }] } }]);
    renderApp("/?window=6h&edge=e-cacc845b");
    const blocked = await panel("Most blocked names");
    const href = (await within(blocked).findByRole("link", { name: "ads.example" }, T)).getAttribute("href") ?? "";
    expect(href).toContain("/queries");
    expect(href).toContain("range=6h");
    expect(href).toContain("edge=e-cacc845b");
    expect(href).toContain("name=ads.example");
    expect(href).toContain("decision=block");
    const allowed = (await within(await panel("Most allowed names")).findByRole("link", { name: "ads.example" }, T)).getAttribute("href") ?? "";
    expect(allowed).toContain("decision=allow");
    const device = (await within(await panel("Busiest devices")).findByRole("link", { name: "ads.example" }, T)).getAttribute("href") ?? "";
    expect(device).toContain("/devices/c-tv");
    expect(device).toContain("range=6h");
  });

  /** A core with something of each kind that needs a person. */
  const NEEDS: Route[] = [
    { method: "GET", path: "/alerts", body: page([alert(1, "feed_down", { feed: "hagezi-tif" }), alert(2, "core_disk_low", { severity: "critical" })]) },
    {
      method: "GET",
      path: "/config/issues",
      body: page([
        { entity: "listener", id: "doh-lan", field: "edges", code: "bad_reference", message: "no edge serves this listener", severity: "error" },
        { entity: "profile", id: "kids", field: null, code: "unused", message: "no device uses this profile", severity: "warning" },
      ]),
    },
    { method: "GET", path: "/edges/pending", body: page([{ key: "SHA256:x", key_path: "x", first_seen: "2026-11-24T00:00:00Z", last_seen: "2026-11-24T00:00:00Z" }]) },
    { method: "GET", path: "/secrets", body: page([{ name: "aws_key", has_value: false }]) },
    { method: "GET", path: "/settings", body: { ...SETTINGS, lanca: { ...SETTINGS.lanca, clock_synced: false } } },
  ];

  it("lists what needs a person: alerts by cause, and what waits without an alert, each with where to act", async () => {
    mockApi(NEEDS);
    renderApp("/");
    const needs = await panel("Needs attention");
    const list = needs.querySelector("[data-slot=attention-list]") as HTMLElement;
    await waitFor(() => expect(within(list).getAllByRole("listitem")).toHaveLength(7), T);
    for (const title of ["1 configuration error", "1 configuration warning", "1 edge is waiting for approval", "1 secret has no value", "Core's clock is not synchronised"]) expect(within(list).getByText(title)).toBeInTheDocument();
    // Critical first.
    expect(within(list).getAllByRole("listitem")[0]).toHaveTextContent(/configuration error|Alert 2|disk/i);
    expect(needs).toHaveTextContent("7 items, from 2 open alerts grouped by cause and what waits without an alert. The same list as in the top bar.");
    expect(within(list).getByRole("link", { name: /Open secrets/ })).toHaveAttribute("href", "/secrets");
    expect(within(list).getByRole("link", { name: /Review/ })).toHaveAttribute("href", "/new/edge");
    expect(within(list).getByRole("link", { name: /Open Status/ })).toHaveAttribute("href", "/system");
    expect(within(list).getAllByRole("link", { name: /Show/ })[0]).toHaveAttribute("href", "/#configuration");
    // Where "Show" leads: the problems themselves, each with its object.
    const config = await panel("Configuration");
    expect(config).toHaveAttribute("id", "configuration");
    const problems = within(config).getByRole("list", { name: "Configuration problems" });
    expect(problems).toHaveTextContent("listener doh-lan.edges: no edge serves this listener");
    expect(problems).toHaveTextContent("profile kids: no device uses this profile");
    expect(await panel("Picket itself")).toHaveTextContent("Core's clock is not synchronised.");
  });

  it("shows the same items in the top bar's panel", async () => {
    const user = userEvent.setup();
    mockApi(NEEDS);
    renderApp("/");
    const needs = await panel("Needs attention");
    await waitFor(() => expect(within(needs).getAllByRole("listitem").length).toBeGreaterThanOrEqual(7), T);
    await user.click(screen.getByRole("button", { name: "7 items need attention" }));
    const popover = (await screen.findByText("7 items; 2 open alerts, grouped by cause.", undefined, T)).closest("[data-slot=popover-content]") ?? document.body;
    for (const title of ["1 configuration error", "1 edge is waiting for approval", "1 secret has no value", "Core's clock is not synchronised"]) expect(within(popover as HTMLElement).getAllByText(title).length).toBeGreaterThan(0);
    expect(within(popover as HTMLElement).getByRole("link", { name: "1 more on Overview" })).toHaveAttribute("href", "/");
  });

  it("does not say nothing needs attention while a condition is on its way to an alert", async () => {
    const lastSeen = new Date(Date.now() - 40_000).toISOString();
    const alertAt = new Date(Date.now() + 260_000).toISOString();
    const edgeId = String(EDGE.id);
    // Every other source is empty: only the edge on its way to an alert, as core states it, is left.
    mockApi([
      { method: "GET", path: "/attention", body: { alerts: [], waiting: { config_errors: 0, config_warnings: 0, edges_pending: 0, secrets_empty: 0, clock_synced: true }, watched: [{ key: `edge_offline:${edgeId}`, alert_kind: "edge_offline", edge: edgeId, since: lastSeen, alert_after_s: 300, alert_at: alertAt }], counts: { total: 0, by_area: {}, by_kind: {}, by_severity: {} }, state: "ok" } },
      { method: "GET", path: "/edges", body: page([{ ...EDGE, name: "Garage", status: { ...(EDGE.status as object), online: false, last_seen: lastSeen } }]) },
      { method: "GET", path: "/alerts", body: page([]) },
      { method: "GET", path: "/config/issues", body: page([]) },
      { method: "GET", path: "/edges/pending", body: page([]) },
      { method: "GET", path: "/secrets", body: page([]) },
    ]);
    renderApp("/");
    const needs = await panel("Needs attention");
    const watched = await waitFor(() => {
      const el = needs.querySelector("[data-slot=watched]");
      expect(el).toHaveTextContent("1 condition is being watched: no alert yet.");
      return el as HTMLElement;
    }, T);
    expect(watched).toHaveTextContent(/Edge Garage has been offline for 4\d s; the alert opens in 4 min( \d+ s)?\./);
    // With nothing else in the list, it does not say that nothing needs attention: here or in the top bar.
    const list = needs.querySelector("[data-slot=attention-list]") as HTMLElement;
    expect(within(list).queryAllByRole("listitem")).toHaveLength(0);
    expect(list).toHaveTextContent("No alert is open and nothing waits for you; 1 condition is being watched.");
    expect(needs).not.toHaveTextContent("Nothing needs your attention");
    expect(screen.getByRole("button", { name: "No alert is open; 1 condition is being watched" })).toHaveTextContent("1 watched");
    const edges = await panel("Edges");
    expect(edges).toHaveTextContent("0 of 1 edge online");
    expect(within(edges).getByRole("link", { name: "Garage" })).toHaveAttribute("href", "/unifi-devices/gw-cacc845b");
    expect(edges).toHaveTextContent("is offline. It keeps filtering with the configuration it last applied.");
  });

  it("says what could not be checked instead of that nothing needs attention", async () => {
    mockApi([{ method: "GET", path: "/secrets", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) }]);
    renderApp("/");
    const needs = await panel("Needs attention");
    await waitFor(() => expect(needs).toHaveTextContent("Could not check: secrets. Items from there may be missing."), T);
    expect(needs).not.toHaveTextContent("Nothing needs your attention.");
    expect(await screen.findByRole("button", { name: "What needs attention is not known" }, T)).toBeInTheDocument();
  });
});
