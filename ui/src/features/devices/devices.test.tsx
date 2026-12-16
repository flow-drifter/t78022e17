// Devices: the seen devices, a device's one page (its access and a query preview, and its activity:
// what its records say it asked for and got), and a profile's devices. Against core's captured answers (test/core-w5.ts).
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

/** A client of the controller's list, by the ID and MAC the records' device has. */
const client = (id: string, mac: string, name = mac) => ({
  generation: "current", edge: EDGE, id, mac, name, hostname: name, ips: ["192.0.2.10"], network_id: "net1", active: true, wired: true, last_seen: 1_770_000_000,
  groups: [], profiles: [], allowed: [], oui: null, effective: [{ edge: EDGE, assignment: "r1", ordinary: { profile: "p1", selected: "network_profile" }, named: { profiles: ["p1"] } }],
});
const CLIENTS = [client("c-02", "02:aa:bb:cc:dd:02"), client("c-tablet", "02:aa:bb:cc:dd:01", "tablet")];

function core(extra: Route[] = [], clients = CLIENTS) {
  return mockApi([
    ...extra,
    { method: "GET", path: "/unifi/clients", body: clients },
    { method: "GET", path: "/unifi/known-devices", body: clients.map(({ id, edge, mac, name }) => ({ id, edge, mac, name, unifi_device: false })) },
    { method: "GET", path: "/profiles", body: { items: [P1, fx["/profiles"]!.items[0]], next_cursor: null } },
    { method: "GET", path: "/profiles/p1", body: P1 },
  ]);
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
  it("opens at its one page from a record's link, on its activity, keeping the range", async () => {
    const { calls } = core();
    const { router } = renderApp("/devices/c-02?range=6h");
    const panel = (await screen.findByRole("heading", { name: "What its queries got" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(panel).toHaveTextContent(/p1: \d+ quer(y|ies), last .* through plain-53\. How: network profile\./), T);
    expect(router.state.location.pathname).toBe(`/client-devices/${EDGE}/c-02`);
    expect(router.state.location.search).toMatchObject({ range: "6h", tab: "activity" });
    expect(screen.getByRole("tab", { name: "Activity" })).toHaveAttribute("aria-selected", "true");
    // A client is one edge's: its page reads that edge's records and offers no other.
    for (const path of ["/query-summary", "/devices/c-02/protection"]) expect(gets(calls, path).map((c) => [c.query.get("edge"), c.query.get("window")])).toEqual([[EDGE, "6h"]]);
    expect(screen.queryByRole("combobox", { name: "Edge" })).toBeNull();
    // What it is and its access are the other tab of the same page.
    await userEvent.setup().click(screen.getByRole("tab", { name: "Overview" }));
    const details = (await screen.findByRole("heading", { name: "Device details" }, T)).closest("section") as HTMLElement;
    expect(details).toHaveTextContent("02:aa:bb:cc:dd:02");
    expect(screen.queryByRole("heading", { name: "What its queries got" })).toBeNull();
  });

  it("opens a UniFi device in the list that has it", async () => {
    const ap = { ...client("d-ap", "02:aa:bb:cc:dd:0a", "Hall access point"), adoption: "adopted", model: "Access point", is_gateway: false, connected: true };
    core([{ method: "GET", path: "/unifi/devices", body: [ap] }, { method: "GET", path: "/unifi/known-devices", body: [{ id: ap.id, edge: EDGE, mac: ap.mac, name: ap.name, unifi_device: true }] }]);
    const { router } = renderApp("/devices/d-ap");
    expect(await screen.findByRole("heading", { level: 1, name: "Hall access point" }, T)).toBeInTheDocument();
    expect(router.state.location.pathname).toBe(`/unifi-devices/${EDGE}/d-ap`);
  });

  it("keeps a page, and its activity, while its edge has no assignment", async () => {
    core([], [{ ...CLIENTS[0]!, effective: [] }]);
    renderApp(`/client-devices/${EDGE}/c-02`);
    expect(await screen.findByText("No DNS assignment available", undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Activity" })).toBeInTheDocument();
  });

  it("keeps its access editor, so what is typed there, while its activity is open", async () => {
    const user = userEvent.setup();
    core();
    renderApp(`/client-devices/${EDGE}/c-tablet`);
    const alias = await screen.findByLabelText("Client alias", undefined, T);
    await user.click(screen.getByRole("tab", { name: "Activity" }));
    await screen.findByRole("heading", { name: "What its queries got" }, T);
    expect(alias).toBeInTheDocument();
    expect(alias).not.toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    expect(screen.getByLabelText("Client alias")).toBe(alias);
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
    const { router } = renderApp(`/client-devices/${EDGE}/c-tablet`);
    await user.click(await screen.findByRole("button", { name: "Preview a query" }, T));
    let dialog = await screen.findByRole("dialog", { name: "Preview a query" });
    await user.click(within(dialog).getByRole("combobox", { name: "Edge" }));
    await user.click(await screen.findByRole("option", { name: /^gw / }));
    await user.type(within(dialog).getByLabelText("Name"), "first.example");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await within(dialog).findByText("First device result");
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    await act(() => router.navigate({ to: "/client-devices/$edgeId/$id", params: { edgeId: EDGE, id: "c-02" }, search: {} }));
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
    core([{ method: "GET", path: "/devices", body: { items: [{ key: mac, id: "c-quiet", mac, macs: [mac], addresses: [], ptr: null, dhcp_name: null, edge: null, last_seen: null, queries: 0, blocked: 0 }], total: 1, complete: true, next_cursor: null } }], [client("c-quiet", mac)]);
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
    ], [client("c-old", key)]);
    renderApp("/devices/c-old");
    expect(await screen.findByText("192.0.2.12, 192.0.2.99", undefined, T)).toBeInTheDocument();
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
    expect(within(allows.closest("section") as HTMLElement).getByRole("link", { name: "Client Devices" })).toHaveAttribute("href", "/client-devices");
  });
});
