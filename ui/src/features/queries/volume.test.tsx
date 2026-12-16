// The count of the queries the filters match, above the list: the same filters and range as the
// list's, its chart, and the names and devices with the most, each of which narrows the page.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };
const TV = "02:00:00:00:00:21";
const step = Math.floor(Date.now() / 1000 / 60) * 60 - 120;
const line = (decision: string, ...counts: number[]) => ({ name: "decisions", labels: { decision }, edge: null, points: counts.map((n, i) => [step + i * 60, n]) });
const totals = (over: Record<string, unknown> = {}) => ({
  total: 1234, by_decision: { allow: 1200, block: 34, refused: 0, rewrite: 0, servfail: 0 }, complete: true, from: "2026-12-01T00:00:00Z", to: "2026-12-02T00:00:00Z",
  over_time: [line("allow", 1000, 200), line("block", 4, 30)], step_s: 60, most: null, ...over,
});
const most = {
  names: [{ key: "cdn.example", count: 900 }],
  blocked_names: [{ key: "ads.example", count: 30, bundle: "block-common" }],
  devices: [{ key: TV, id: "c-tv", count: 700 }, { key: "192.0.2.9", id: null, count: 20 }, { key: "02:00:00:00:00:99", id: null, count: 3 }],
};
const core = (extra: Route[] = []) =>
  mockApi([...extra, { method: "GET", path: "/logs/totals", body: totals({ most }) }, { method: "GET", path: "/unifi/known-devices", body: [{ id: "c-tv", edge: "e1", mac: TV, name: "Living room TV", unifi_device: false }] }]);

const searchOf = (link: HTMLElement) => Object.fromEntries(new URL(link.getAttribute("href")!, "http://x").searchParams);

describe("the count of the queries that match", () => {
  it("has the list's filters and range, and its figures as a table", async () => {
    const { calls } = core();
    renderApp("/queries?range=6h&name=example&match=substring&decision=block&profile=p1&device=c-tv");
    expect(await screen.findByText("1,234", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/queries, 34 blocked/)).toBeInTheDocument();
    const read = (path: string) => Object.fromEntries(calls.find((c) => c.path === path)!.query);
    const { limit: _, from, ...filters } = read("/logs");
    const counted = read("/logs/totals");
    expect({ ...counted, from }).toEqual({ ...filters, from });
    expect(Math.abs(Date.parse(counted.from!) - Date.parse(from!))).toBeLessThan(60_000);
    const table = screen.getByRole("table", { name: "Queries over time", hidden: true });
    expect(within(table).getAllByRole("row", { hidden: true })).toHaveLength(3);
  });

  it("reads the names and devices with the most only when they are opened, and each narrows the page", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/queries?range=6h&profile=p1");
    await user.click(await screen.findByText("Top names and devices", undefined, T));
    // By its name in UniFi; one no controller lists by the address it asked from, or by its MAC.
    const tv = await screen.findByRole("link", { name: "Living room TV" }, T);
    expect(searchOf(tv)).toEqual({ range: "6h", profile: "p1", device: "c-tv" });
    expect(searchOf(screen.getByRole("link", { name: "192.0.2.9" }))).toEqual({ range: "6h", profile: "p1", source: "192.0.2.9" });
    expect(screen.queryByRole("link", { name: "02:00:00:00:00:99" })).toBeNull();
    expect(searchOf(screen.getByRole("link", { name: "cdn.example" }))).toEqual({ range: "6h", profile: "p1", name: "cdn.example", match: "exact" });
    expect(searchOf(within(screen.getByRole("heading", { name: "Most blocked names" }).closest("section")!).getByRole("link", { name: "ads.example" }))).toEqual({ range: "6h", profile: "p1", decision: "block", name: "ads.example", match: "exact" });
    expect(calls.filter((c) => c.path === "/logs/totals").map((c) => c.query.get("most"))).toEqual([null, "true"]);
  });

  it("says when older queries of the range are not counted", async () => {
    core([{ method: "GET", path: "/logs/totals", body: totals({ complete: false }) }]);
    renderApp("/queries");
    expect(await screen.findByText(/only the newest 74 hours are counted, from/, undefined, T)).toBeInTheDocument();
  });

  it("leaves the list in place when it cannot be read", async () => {
    core([{ method: "GET", path: "/logs/totals", status: 500, body: { error: { code: "internal", message: "down" } } }]);
    renderApp("/queries");
    expect(await screen.findByRole("table", { name: "Queries" }, T)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("the chart"), T);
  });
});
