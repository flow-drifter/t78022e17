// Devices: the seen devices, a device's page (what its records say it got, its identity, a query
// preview, its activity), and a profile's devices. Against core's captured answers (test/core-w5.ts).
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const fx = fixtures as unknown as Record<string, Rec & { items: Rec[] }>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

const P1 = { ...fx["/profiles"]!.items[0], id: "p1", name: "Kids" };
const EDGE = "e-cacc845b";

function core(extra: Route[] = []) {
  return mockApi([...extra, { method: "GET", path: "/profiles", body: { items: [P1, fx["/profiles"]!.items[0]], next_cursor: null } }, { method: "GET", path: "/profiles/p1", body: P1 }]);
}

describe("seen devices", () => {
  it("lists each device with its MACs and addresses, and opens its page", async () => {
    const seen = W5["/devices"] as { items: Rec[] };
    const unlisted = { ...seen.items[0]!, key: "02:00:00:00:00:77", id: null, mac: "02:00:00:00:00:77", macs: ["02:00:00:00:00:77"], addresses: ["192.0.2.77"] };
    core([{ method: "GET", path: "/devices", body: { ...seen, items: [...seen.items, unlisted] } }]);
    renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    // A source with no MAC has no page: its name opens the queries from its address.
    const address = within(table).getByRole("link", { name: "192.0.2.11" });
    expect(address).toHaveAttribute("href", "/queries?source=192.0.2.11");
    // One whose MAC no controller lists has none either.
    expect(within(table).getByRole("link", { name: "02:00:00:00:00:77" })).toHaveAttribute("href", "/queries?source=192.0.2.77");
    const link = within(table).getByRole("link", { name: "02:aa:bb:cc:dd:02" });
    expect(link).toHaveAttribute("href", "/devices/c-02");
    await userEvent.setup().click(link);
    expect(await screen.findByRole("heading", { level: 1, name: "02:aa:bb:cc:dd:02" }, T)).toBeInTheDocument();
  });
});

describe("a device", () => {
  it("says which profiles its queries got and how, and where they are assigned", async () => {
    core();
    renderApp("/devices/c-02");
    const panel = (await screen.findByRole("heading", { name: "Protection" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(panel).toHaveTextContent(/p1: \d+ quer(y|ies), last .* through plain-53\. How: network profile\./), T);
    for (const [name, to] of [["Networks", "/networks"], ["Client Devices", "/client-devices"], ["UniFi Devices", "/unifi-devices"]] as const)
      expect(within(panel).getByRole("link", { name }).getAttribute("href")).toMatch(new RegExp(`^${to}`));
  });

  it("starts a fresh query preview after navigating to another device", async () => {
    const user = userEvent.setup();
    const { calls } = core([{ method: "POST", path: "/preview", body: {
      name: "first.example", qtype: "A", source: { address: "192.0.2.10", address_from: "last_seen", mac_from: "unknown" }, after: null, before: {
        policy: { kind: "serving", configuration: "a".repeat(64), assignment: "d".repeat(64), serving_configuration: "a".repeat(64), serving_heads: {}, applied_heads: {}, evaluated_heads: {}, confirmation: "unconfirmed", online: false, proposed_feed_runs: {} },
        selection: { profile: "p1", reason: "network_profile" }, outcome: "answer", response: {}, winning_rule: null,
        stages: [], providers: [], sample_returned: null, host_mapping_rewrites: false, grants: [], unknowns: ["First device result"], notes: [],
      },
    } }]);
    const { router } = renderApp("/devices/c-tablet");
    await user.click(await screen.findByRole("button", { name: "Preview a query" }, T));
    let dialog = await screen.findByRole("dialog", { name: "Preview a query" });
    await user.click(within(dialog).getByRole("combobox", { name: "Edge" }));
    await user.click(await screen.findByRole("option", { name: /^gw / }));
    await user.type(within(dialog).getByLabelText("Name"), "first.example");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await within(dialog).findByText("First device result");
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    await act(() => router.navigate({ to: "/devices/$id", params: { id: "c-02" } }));
    await screen.findByRole("heading", { level: 1, name: "02:aa:bb:cc:dd:02" }, T);
    await user.click(screen.getByRole("button", { name: "Preview a query" }));
    dialog = await screen.findByRole("dialog", { name: "Preview a query" });
    expect(within(dialog).getByLabelText("Device")).toHaveValue("02:aa:bb:cc:dd:02");
    expect(within(dialog).getByLabelText("Name")).toHaveValue("");
    expect(within(dialog).queryByText("First device result")).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("combobox", { name: "Edge" }));
    await user.click(await screen.findByRole("option", { name: /^gw / }));
    await user.type(within(dialog).getByLabelText("Name"), "second.example");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await waitFor(() => expect(calls.filter((c) => c.path === "/preview")).toHaveLength(2), T);
    expect(calls.filter((c) => c.path === "/preview")[1]!.body).toMatchObject({ device: "02:aa:bb:cc:dd:02", name: "second.example" });
  });

  it("says when no controller lists the device, without reading anything else about it", async () => {
    const { calls } = core();
    renderApp("/devices/gone");
    expect(await screen.findByText("Device not listed", undefined, T)).toBeInTheDocument();
    expect(calls.some((c) => c.path === "/devices/gone/protection" || c.path === "/query-summary")).toBe(false);
  });

  it("says when the device is not in the retained log", async () => {
    const mac = "02:00:00:00:00:99";
    core([{ method: "GET", path: "/devices", body: { items: [{ key: mac, id: "c-quiet", mac, macs: [mac], addresses: [], ptr: null, dhcp_name: null, edge: null, last_seen: null, queries: 0, blocked: 0 }], total: 1, complete: true, next_cursor: null } }]);
    renderApp("/devices/c-quiet");
    expect(await screen.findByRole("heading", { level: 1, name: mac }, T)).toBeInTheDocument();
    expect(await screen.findByText("Not in the retained query log", undefined, T)).toBeInTheDocument();
    expect(await screen.findByText(/No logged query from this device is retained in the last/, undefined, T)).toBeInTheDocument();
  });

  it("shows a device that isn't on the first page of devices, last seen days ago, without reading that page", async () => {
    const key = "02:00:00:00:00:a7";
    const old = { key, id: "c-old", mac: key, macs: [key], addresses: ["192.0.2.12", "192.0.2.99"], ptr: null, dhcp_name: null, edge: EDGE, last_seen: new Date(Date.now() - 2 * 86_400_000).toISOString(), queries: 41, blocked: 7 };
    const range = { from: "2026-12-01T00:00:00Z", to: "2026-12-02T00:00:00Z", step_s: 3600, clipped: false, complete: true };
    const { calls } = core([
      { method: "GET", path: "/devices/c-old", body: old },
      { method: "GET", path: /^\/devices\/.*\/protection$/, body: { device: key, observed: [], complete: true, range } },
    ]);
    renderApp("/devices/c-old");
    const identity = (await screen.findByRole("heading", { name: "Identity" }, T)).closest("section") as HTMLElement;
    expect(identity).toHaveTextContent("192.0.2.12, 192.0.2.99");
    expect(identity).toHaveTextContent(EDGE);
    expect(screen.getByText(/2\.0 d ago/)).toBeInTheDocument();
    expect(screen.queryByText("Not in the retained query log")).toBeNull();
    expect(gets(calls, "/devices")).toHaveLength(0);
  });

  it("lists its temporary allows with their state, without repeating whose they are", async () => {
    core([{ method: "GET", path: "/query-summary", body: W5["/query-summary?device=tablet (revoked)"] }]);
    renderApp("/devices/c-tablet");
    const own = await screen.findByRole("list", { name: "Temporary allows" }, T);
    const item = within(own).getByText("ads.example").closest("li")!;
    expect(within(item).getByText("Revoked", { selector: "[data-slot=badge]" })).toBeInTheDocument();
    expect(item).not.toHaveTextContent("for tablet");
  });
});

describe("a profile's devices", () => {
  it("says what its devices asked for", async () => {
    const { calls } = core();
    renderApp("/profiles/p1/devices");
    expect(await screen.findByText("8 queries, 4 blocked", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("2 queries, 1 blocked")).toBeInTheDocument();
    expect(gets(calls, "/query-summary")[0]!.query.get("profile")).toBe("p1");
    expect(within(screen.getByRole("list", { name: "Temporary allows" })).getByText("ads.example")).toBeInTheDocument();
    // A device of the range links to its page, and one without a MAC to its address's queries, keeping the range.
    expect(screen.getByRole("link", { name: "02:aa:bb:cc:dd:02" })).toHaveAttribute("href", "/devices/c-02?range=24h");
    expect(screen.getByRole("link", { name: "192.0.2.11" })).toHaveAttribute("href", "/queries?range=24h&source=192.0.2.11");
  });

  it("lists its devices' temporary allows with whose each is and its state", async () => {
    core([{ method: "GET", path: "/query-summary", body: W5["/query-summary?profile=p1 (revoked)"] }]);
    renderApp("/profiles/p1/devices");
    const allows = await screen.findByRole("list", { name: "Temporary allows" }, T);
    const revoked = within(allows).getByText("ads.example").closest("li")!;
    expect(within(revoked).getByText("Revoked", { selector: "[data-slot=badge]" })).toBeInTheDocument();
    expect(revoked).toHaveTextContent("for tablet");
    expect(revoked).toHaveTextContent(/confirmed .*ago|confirmed in/);
    const expired = within(allows).getByText("198.51.100.7").closest("li")!;
    expect(within(expired).getByText("Expired")).toBeInTheDocument();
    expect(expired).toHaveTextContent("for 192.0.2.11");
    expect(within(allows.closest("section") as HTMLElement).getByRole("link", { name: "Temporary allows" })).toHaveAttribute("href", "/temporary-allows");
  });
});
