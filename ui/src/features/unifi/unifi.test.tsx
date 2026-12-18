import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import type { AssignmentWaiting } from "@/api/schema";
import { mockApi, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 5000 };
const scope = { edge: "north" };
/** The gateway of `north`: the edge's page is the gateway's. */
const GATEWAY = "665f1c2ab7e4d90012ab3402";
const north = { ...(fixtures as unknown as Record<string, { items: Record<string, unknown>[] }>)["/edges"]!.items[0], id: "north", name: "North", gateway_id: GATEWAY as string | null };
const seen = "2026-03-10T12:00:00Z";
const refused = { ordinary: { refusal: "network_unassigned" }, named: { profiles: [], refusal: "network_unassigned" } };
const granted = { ordinary: { profile: "kids", selected: "group_profile" }, named: { profiles: ["kids"] } };
const network = {
  generation: "current", edge: scope.edge, id: "net1", name: "Classroom", vlan: 21, subnets: ["192.0.2.1/24"], purpose: "corporate", enabled: true, bindings: [],
};
const binding = {
  ...scope, id: "b1", profile: "kids", object: network.id, name: network.name, name_at_bind: network.name,
  additional: false, state: "active", created_at: seen, updated_at: seen, renamed: false,
};
/** Profiles by ID, named as their ID with a capital: one shares its ID with an object's own key. */
const profiles = { path: "/profiles", body: { items: ["default", "kids", "guests", "office", "constructor"].map((id) => ({ id, name: id.charAt(0).toUpperCase() + id.slice(1) })), next_cursor: null } };
const client = {
  generation: "current", edge: scope.edge, id: "665f1c2ab7e4d90012ab34cd", mac: "02:00:00:00:00:01", name: "Lab guest", hostname: "guest", ips: ["192.0.2.44"],
  network_id: network.id, active: true, wired: true, last_seen: Date.parse(seen) / 1000,
  uplink: { switch_mac: "02:00:00:00:00:02", port: 3, port_name: "Lab bench" },
  groups: [], profiles: [] as string[], allowed: [] as string[], oui: null, effective: [{ ...refused, assignment: "r2", edge: scope.edge }],
};
const controller = () => ({
  generation: "current", edge: scope.edge, url: "https://console.example", api_key_secret: "key", api_key_set: true,
  updated_at: seen, refresh_s: 300, max_age_s: 86400,
});
function inventory(ready: boolean, extra: Route[] = [], waiting: AssignmentWaiting | null = null) {
  const read = { edge: scope.edge, complete: true, observed_at: seen, read_id: "sample", received_at: seen, started_at: seen,
    capabilities: { groups: true, tags: true, port_history: true, nat: true } };
  return mockApi([
    ...extra,
    { path: "/edges", body: { items: [north], next_cursor: null } },
    { path: "/unifi/status", body: {
      edges: [{
        ...scope, name: "North", controller: controller(), last_read: read, last_complete_read: read, ready,
        site: { id: "site-a", name: "default", desc: "Campus", read_id: "sample", observed_at: seen, freshness: "fresh" },
        assignment: "r2", applied: "r1", lease_observed_at: seen, lease_expires_at: "2026-03-11T12:00:00Z", state: "pending", waiting,
      }],
    } },
    { path: "/unifi/clients", body: [client] },
    { path: "/unifi/networks", body: [network] },
    { path: "/unifi/network-policies", body: [] },
    profiles,
  ]);
}

const saves = (calls: Call[]) => calls.filter((c) => c.method === "POST" && c.path === "/unifi/bindings");

describe("UniFi assignments", () => {
  it("lists every edge's devices and shows whether changes are possible separately from activation", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false);
    renderApp("/client-devices");
    const open = await screen.findByRole("button", { name: client.name }, T);
    expect(calls.find((c) => c.path === "/unifi/clients")?.query.get("edge")).toBeNull();
    expect(screen.queryByRole("combobox", { name: "Edge" })).toBeNull();
    expect(screen.getByText("Awaiting activation")).toBeVisible();
    expect(screen.getByText("02:00:00:00:00:02 · Port 3 · Lab bench")).toBeVisible();
    expect(screen.getByText("No network profile")).toBeVisible();
    await user.click(open);
    const editor = within(await screen.findByRole("region", { name: client.name }));
    expect(editor.getByLabelText("Client alias")).toBeDisabled();
    expect(await editor.findByRole("checkbox", { name: "Kids" })).toBeDisabled();
    expect(editor.getByRole("combobox", { name: "Profile" })).toBeDisabled();
    expect(editor.getByRole("button", { name: "Save profiles" })).toBeDisabled();
    expect(calls.filter((c) => c.method !== "GET")).toEqual([]);
  });

  it("finds a device by address beyond the first page and preserves the filter in details", async () => {
    const user = userEvent.setup();
    const clients = Array.from({ length: 100 }, (_, index) => ({
      ...client, id: "station-" + String(index), name: "Station " + String(index), ips: [], mac: "02:00:00:00:01:" + index.toString(16).padStart(2, "0"),
    }));
    inventory(false, [{ path: "/unifi/clients", body: [...clients, client] }]);
    const { router } = renderApp("/client-devices");
    expect(await screen.findByRole("button", { name: "Load more" }, T)).toBeVisible();
    expect(screen.queryByRole("button", { name: client.name })).toBeNull();
    await user.type(screen.getByRole("searchbox"), "192.0.2.44{Enter}");
    await user.click(await screen.findByRole("button", { name: client.name }, T));
    expect(await screen.findByRole("region", { name: client.name })).toBeVisible();
    expect(router.state.location.href).toBe(`/client-devices/${client.id}?q=192.0.2.44`);
  });

  it("finds the devices of an edge by its name", async () => {
    const user = userEvent.setup();
    inventory(false, [{ path: "/unifi/clients", body: [client, { ...client, id: "c-south", edge: "south", name: "Far away", mac: "02:00:00:00:00:09", effective: [{ ...refused, assignment: "r2", edge: "south" }] }] }]);
    renderApp("/client-devices");
    expect(await screen.findByRole("button", { name: "Far away" }, T)).toBeVisible();
    // As it is shown, not as its ID is written.
    await user.type(screen.getByRole("searchbox"), "North{Enter}");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Far away" })).toBeNull());
    expect(screen.getByRole("button", { name: client.name })).toBeVisible();
  });

  it("opens a device by its ID alone, and goes back to the list as it was searched", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false);
    const { router } = renderApp(`/client-devices/${client.id}?q=lab`);
    const editor = within(await screen.findByRole("region", { name: client.name }, T));
    expect(calls.some((c) => c.path === "/unifi/clients" && c.query.has("edge"))).toBe(false);
    // The edge has not applied what core offers, so the panel says so rather than "Current access".
    expect(editor.getByText("Offered access")).toBeVisible();
    expect(editor.getByText(client.mac)).toBeVisible();
    expect(editor.getByText(/Its edge has not confirmed it yet/)).toBeVisible();
    await user.click(editor.getByRole("button", { name: "Client Devices" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/client-devices"));
    expect(router.state.location.search).toMatchObject({ q: "lab" });
  });

  it("lists a device the controller gave no ID, without a page to open", async () => {
    const user = userEvent.setup();
    const unidentified = { ...client, id: undefined, name: "New arrival", mac: "02:00:00:00:00:05" };
    inventory(false, [{ path: "/unifi/clients", body: [client, unidentified] }]);
    const { router } = renderApp("/client-devices");
    const name = await screen.findByText("New arrival", {}, T);
    expect(name.closest("tr")).not.toHaveClass("cursor-pointer");
    expect(screen.getByRole("button", { name: client.name }).closest("tr")).toHaveClass("cursor-pointer");
    await user.click(name);
    expect(router.state.location.pathname).toBe("/client-devices");
    expect(screen.queryByRole("button", { name: "New arrival" })).toBeNull();
    // Nor is it a link from the page of a device on the same port.
    await user.click(screen.getByRole("button", { name: client.name }));
    const editor = within(await screen.findByRole("region", { name: client.name }));
    expect(editor.getByText("New arrival")).toBeVisible();
    expect(editor.queryByRole("button", { name: "New arrival" })).toBeNull();
  });

  it("says when the device at a path is not listed", async () => {
    inventory(false);
    renderApp(`/client-devices/665f1c2ab7e4d90012ab34ff`);
    expect(await screen.findByText("Device not listed", {}, T)).toBeVisible();
  });

  it("stays on a device's page with a retry when the devices cannot be read", async () => {
    inventory(false, [{ path: "/unifi/clients", status: 500, body: { code: "internal", message: "down" } }]);
    renderApp(`/client-devices/${client.id}`);
    const page = within(await screen.findByRole("region", { name: client.id }, T));
    expect(await page.findByRole("button", { name: /Retry/ }, T)).toBeVisible();
    expect(screen.queryByRole("combobox", { name: "Edge" })).toBeNull();
  });

  it("says why a device path's list may be incomplete", async () => {
    const failed = { edge: scope.edge, complete: false, observed_at: seen, read_id: "failed", received_at: seen, started_at: seen,
      capabilities: {}, error: { code: "timeout", detail: "The controller did not answer" } };
    inventory(false, [{ path: "/unifi/status", body: { edges: [{
      ...scope, name: "North", controller: controller(), last_read: failed, last_complete_read: null, ready: false,
      site: { id: "site-a", name: "default", desc: "Campus", read_id: "sample", observed_at: seen, freshness: "stale" },
      assignment: "r2", applied: "r1", lease_observed_at: seen, lease_expires_at: "2026-03-11T12:00:00Z", state: "pending",
    }] } }]);
    renderApp(`/client-devices/665f1c2ab7e4d90012ab34ff`);
    expect(await screen.findByText("Device not listed", {}, T)).toBeVisible();
    expect(screen.getByRole("alert")).toHaveTextContent("The controller did not answer");
    expect(screen.getByText("Inventory stale")).toBeVisible();
  });

  it("says when a device is not listed and the controller status cannot be read", async () => {
    inventory(false, [{ path: "/unifi/status", status: 500, body: { error: { code: "internal", message: "status is down" } } }]);
    renderApp(`/client-devices/665f1c2ab7e4d90012ab34ff`);
    expect(await screen.findByText("Device not listed", {}, T)).toBeVisible();
    expect(await screen.findByRole("alert", {}, T)).toHaveTextContent("Cannot verify controller status.");
  });

  it("discards a draft when a replacement controller reuses the client and site", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(true);
    const { queryClient } = renderApp("/client-devices");
    await user.click(await screen.findByRole("button", { name: client.name }, T));
    await user.type(await screen.findByLabelText("Client alias"), " draft");
    await user.click(screen.getByRole("button", { name: "Rename in UniFi" }));
    expect(await screen.findByRole("alertdialog")).toBeVisible();
    act(() => {
      queryClient.setQueryData(["unifi", "clients", undefined], [{ ...client, generation: "replacement" }]);
    });
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(screen.getByLabelText("Client alias")).toHaveValue(client.name);
    expect(screen.getByRole("button", { name: "Rename in UniFi" })).toBeDisabled();
    expect(calls.some((c) => c.method !== "GET")).toBe(false);
  });

  it("drops obsolete client edits when the controller reports new values", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(true);
    const { queryClient } = renderApp("/client-devices");
    await user.click(await screen.findByRole("button", { name: client.name }, T));
    const alias = await screen.findByLabelText("Client alias");
    await user.type(alias, " draft");
    await user.click(await screen.findByRole("checkbox", { name: "Kids" }));
    await user.click(screen.getByRole("button", { name: "Save profiles" }));
    expect(await screen.findByRole("alertdialog")).toBeVisible();
    act(() => {
      queryClient.setQueryData(["unifi", "clients", undefined], [{ ...client, name: "New alias", allowed: ["kids"] }]);
    });
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(screen.getByLabelText("Client alias")).toHaveValue("New alias");
    expect(screen.getByRole("button", { name: "Rename in UniFi" })).toBeDisabled();
    act(() => {
      queryClient.setQueryData(["unifi", "clients", undefined], [client]);
    });
    await waitFor(() => expect(screen.getByRole("checkbox", { name: "Kids" })).not.toBeChecked());
    expect(screen.getByRole("button", { name: "Save profiles" })).toBeDisabled();
    expect(calls.some((c) => c.method !== "GET")).toBe(false);
  });

  it("gives a client a profile and additional ones in one change, and distinguishes accepted from activated", async () => {
    const user = userEvent.setup();
    const op = { set_profiles: { kind: "client_group", mac: client.mac, profile: "kids", allowed: ["guests"] } };
    const accepted = { ...scope, id: "command1", requested_at: seen, op, state: "accepted", error: null, created: null, activation: [{ edge: scope.edge, active: false }] };
    const { calls } = inventory(true, [
      { method: "POST", path: "/unifi/writes", status: 202, body: accepted },
      { path: "/unifi/writes", body: [accepted] },
    ]);
    renderApp("/client-devices");
    await user.click(await screen.findByRole("button", { name: client.name }, T));
    const own = await screen.findByRole("combobox", { name: "Profile" });
    expect(own).toHaveTextContent("Use the network’s profile");
    await user.click(await screen.findByRole("checkbox", { name: "Guests" }));
    await user.click(screen.getByRole("checkbox", { name: "Kids" }));
    expect(screen.getByRole("checkbox", { name: "Constructor" })).not.toBeChecked();
    await user.click(own);
    await user.click(await screen.findByRole("option", { name: "Kids" }));
    // Its own profile needs no permission beside.
    expect(screen.queryByRole("checkbox", { name: "Kids" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Save profiles" }));
    const review = within(await screen.findByRole("alertdialog"));
    expect(review.getByText(/Changes apply on the UniFi controller of edge/)).toHaveTextContent(scope.edge);
    expect(review.getByText(/^Profile ·/)).toHaveTextContent("Use the network’s profile → Kids");
    expect(review.getByText(/^Additional ·/)).toHaveTextContent("None → Guests");
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    await user.click(review.getByRole("button", { name: "Send to UniFi" }));
    expect(await screen.findByText(/Controller accepted, awaiting readback/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Save profiles" })).toBeDisabled();
    expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toEqual([{
      generation: "current", edge: scope.edge, op: { set_profiles: { mac: client.mac, profile: "kids", allowed: ["guests"] } },
    }]);
  });

  it("offers a UniFi device the same form, with DNS blocked when it has no profile", async () => {
    const user = userEvent.setup();
    const device = { generation: "current", edge: scope.edge, id: "sw1", name: "Office switch", model: "Switch", mac: "02:00:00:00:00:02", connected: true,
      adoption: "adopted", is_gateway: false, profiles: ["default"], allowed: ["kids"], ips: [], last_seen: client.last_seen,
      effective: [{ edge: scope.edge, assignment: "r2", ordinary: { profile: "default", selected: "device_tag" }, named: { profiles: ["default", "kids"] } }] };
    const { calls } = inventory(true, [{ path: "/unifi/devices", body: [device] }, { method: "POST", path: "/unifi/writes", status: 202, body: {} }]);
    renderApp("/unifi-devices");
    await user.click(await screen.findByRole("button", { name: device.name }, T));
    const own = await screen.findByRole("combobox", { name: "Profile" });
    await waitFor(() => expect(own).toHaveTextContent("Default"));
    expect(await screen.findByRole("checkbox", { name: "Kids" })).toBeChecked();
    expect(screen.queryByLabelText("Client alias")).toBeNull();
    expect(screen.queryByText(/tag/i)).toBeNull();
    await user.click(own);
    await user.click(await screen.findByRole("option", { name: "None (DNS blocked)" }));
    await user.click(screen.getByRole("button", { name: "Save profiles" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Send to UniFi" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toMatchObject([{ op: { set_profiles: { mac: device.mac, profile: null, allowed: ["kids"] } } }]));
  });

  it("renames a UniFi device, saying that it re-provisions", async () => {
    const user = userEvent.setup();
    const device = { generation: "current", edge: scope.edge, id: "sw1", name: "Office switch", model: "Switch", mac: "02:00:00:00:00:02", connected: true,
      adoption: "adopted", is_gateway: false, profiles: ["default"], allowed: [], ips: [], last_seen: client.last_seen,
      effective: [{ edge: scope.edge, assignment: "r2", ordinary: { profile: "default", selected: "device_tag" }, named: { profiles: ["default"] } }] };
    const { calls } = inventory(true, [{ path: "/unifi/devices", body: [device] }, { method: "POST", path: "/unifi/writes", status: 202, body: {} }]);
    renderApp("/unifi-devices");
    await user.click(await screen.findByRole("button", { name: device.name }, T));
    const name = await screen.findByLabelText("Device name");
    await waitFor(() => expect(name).toBeEnabled());
    expect(screen.getByRole("button", { name: "Rename in UniFi" })).toBeDisabled();
    await user.clear(name);
    await user.type(name, "Desk switch");
    await user.click(screen.getByRole("button", { name: "Rename in UniFi" }));
    const review = within(await screen.findByRole("alertdialog"));
    expect(review.getByText("The device will briefly re-provision.")).toBeVisible();
    await user.click(review.getByRole("button", { name: "Send to UniFi" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toMatchObject([{ op: { rename_device: { mac: device.mac, name: "Desk switch" } } }]));
  });

  it("shows several profiles set in UniFi as a conflict that choosing one resolves", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(true, [
      { path: "/unifi/clients", body: [{ ...client, profiles: ["guests", "kids"], effective: [{ ordinary: { refusal: "group_conflict" }, named: { profiles: ["guests", "kids"] }, assignment: "r2", edge: scope.edge }] }] },
      { method: "POST", path: "/unifi/writes", status: 202, body: {} },
    ]);
    renderApp("/client-devices");
    await user.click(await screen.findByRole("button", { name: client.name }, T));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("several profiles: Guests, Kids"));
    await user.click(screen.getByRole("combobox", { name: "Profile" }));
    await user.click(await screen.findByRole("option", { name: "Guests" }));
    await user.click(screen.getByRole("button", { name: "Save profiles" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Send to UniFi" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toMatchObject([{ op: { set_profiles: { profile: "guests", allowed: [] } } }]));
  });

  it.each([
    { previous_until: "2026-03-12T12:00:00Z", title: "Assignment changes are waiting on North", next: /keeps the previous assignments in place until .*2026/ },
    { previous_until: null, title: "Clients assigned to profile kids lose DNS on North", next: /Core now sends the current assignments/ },
  ])("says why assignment changes wait: $title", async ({ title, next, previous_until }) => {
    const user = userEvent.setup();
    inventory(false, [], { profiles: ["kids"], reason: "The list needs 900 MiB.", previous_until });
    renderApp("/networks");
    const shown = async () => {
      expect(await screen.findByText(title, {}, T)).toBeVisible();
      expect(screen.getByText(/doesn't have profile kids yet\. The list needs 900 MiB\./)).toBeVisible();
      expect(screen.getByText(next)).toBeVisible();
    };
    await shown();
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    expect(await screen.findByRole("region", { name: network.name }, T)).toBeVisible();
    await shown();
  });

  it("refuses to save a preview for a superseded assignment", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false, [{
      path: "/unifi/preview", method: "POST",
      body: { bindings: [], edges: [{ ...scope, read_id: "sample", token: "t-sample", before: "r1", after: "r3", truncated: false, changes: [] }] },
    }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    await user.click(editor.getByRole("combobox", { name: "Profile" }));
    await user.click(await screen.findByRole("option", { name: "Default" }));
    await user.click(editor.getByRole("button", { name: "Preview assignment" }));
    expect(await editor.findByText(/assignment has changed/)).toBeVisible();
    expect(editor.queryByRole("button", { name: "Save assignment" })).toBeNull();
    expect(calls.some((c) => c.method !== "GET" && c.path.startsWith("/unifi/bindings"))).toBe(false);
  });

  it("previews a network assignment by stable ID, then invalidates the preview when access changes", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false, [{
      path: "/unifi/preview", method: "POST",
      body: { bindings: [], edges: [{ ...scope, read_id: "sample", token: "t-sample", before: "r2", after: "r3", truncated: false, changes: [{ kind: "client", id: client.mac, name: "Lab guest", before: refused, after: granted }] }] },
    }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    expect(editor.queryByRole("button", { name: "Save assignment" })).toBeNull();
    await user.click(editor.getByRole("combobox", { name: "Profile" }));
    await user.click(await screen.findByRole("option", { name: "Default" }));
    await user.click(editor.getByRole("button", { name: "Preview assignment" }));
    expect(await editor.findByText("Lab guest")).toBeVisible();
    expect(calls.find((c) => c.path === "/unifi/preview")?.body).toMatchObject({ upsert: [{ edge: scope.edge, object: network.id, profile: "default" }] });
    await waitFor(() => expect(editor.getByRole("button", { name: "Save assignment" })).toBeEnabled());
    await user.click(editor.getByRole("combobox", { name: "Profile" }));
    await user.click(await screen.findByRole("option", { name: "None (DNS stays with UniFi)" }));
    await waitFor(() => expect(editor.queryByRole("button", { name: "Save assignment" })).toBeNull());
    expect(calls.some((c) => c.method !== "GET" && c.path.startsWith("/unifi/bindings"))).toBe(false);
  });
});

describe("Additional profiles", () => {
  const named = (id: string, profile: string, extra = {}) =>
    ({ ...binding, id, profile, additional: true, ...extra });
  const bound = (...extras: object[]): Route[] => [
    { path: "/unifi/networks", body: [{ ...network, bindings: [named("own", "default", { additional: false }), ...extras] }] },
    { method: "POST", path: "/unifi/preview", body: { bindings: [], edges: [{ ...scope, read_id: "sample", token: "t-sample", before: "r2", after: "r3", changes: [], truncated: false }] } },
    { method: "POST", path: "/unifi/bindings", body: [] },
  ];

  it("previews and saves every ticked and unticked profile together", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false, bound(named("n-kids", "kids")));
    renderApp("/networks/north/net1");
    const box = (name: string) => screen.getByRole("checkbox", { name });
    expect(await screen.findByRole("checkbox", { name: "Guests" }, T)).not.toBeChecked();
    expect(box("Kids")).toBeChecked();
    expect(box("Constructor")).not.toBeChecked();
    await user.click(box("Guests"));
    await user.click(box("Office"));
    await user.click(box("Kids"));
    expect(box("Guests")).toBeChecked();
    expect(box("Office")).toBeChecked();
    expect(box("Kids")).not.toBeChecked();
    await user.click(screen.getByRole("button", { name: "Preview assignment" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save assignment" })).toBeEnabled());
    await user.click(screen.getByRole("button", { name: "Save assignment" }));
    await waitFor(() => expect(saves(calls)).toHaveLength(1));
    const added = { generation: "current", edge: "north", object: "net1", additional: true };
    expect(saves(calls)[0]!.body).toEqual({ upsert: [{ ...added, profile: "guests" }, { ...added, profile: "office" }], delete: ["n-kids"] });
    expect(calls.find((c) => c.path === "/unifi/preview")?.body).toEqual(saves(calls)[0]!.body);
  });

  it("needs a new preview after another tick, and none once the ticks are undone", async () => {
    const user = userEvent.setup();
    inventory(false, bound());
    renderApp("/networks/north/net1");
    await user.click(await screen.findByRole("checkbox", { name: "Guests" }, T));
    await user.click(screen.getByRole("button", { name: "Preview assignment" }));
    expect(await screen.findByRole("button", { name: "Save assignment" })).toBeVisible();
    await user.click(screen.getByRole("checkbox", { name: "Office" }));
    expect(screen.queryByRole("button", { name: "Save assignment" })).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: "Office" }));
    await user.click(screen.getByRole("checkbox", { name: "Guests" }));
    expect(screen.queryByRole("button", { name: "Preview assignment" })).toBeNull();
  });

  it("confirms or removes a profile left inactive by a replaced controller", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false, bound(named("n-kids", "kids", { state: "controller_changed" })));
    renderApp("/networks/north/net1");
    const kids = await screen.findByRole("checkbox", { name: /Kids/ }, T);
    expect(kids).not.toBeChecked();
    expect(screen.getByRole("button", { name: "Preview removal" })).toBeEnabled();
    await user.click(kids);
    await user.click(screen.getByRole("button", { name: "Preview assignment" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save assignment" })).toBeEnabled());
    await user.click(screen.getByRole("button", { name: "Save assignment" }));
    await waitFor(() => expect(saves(calls)).toMatchObject([{ body: { upsert: [{ id: "n-kids", profile: "kids" }], delete: [] } }]));
  });
});

describe("Network paths", () => {
  it("opens a network at its own path and goes back to the list", async () => {
    const user = userEvent.setup();
    inventory(false);
    const { router } = renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    expect(router.state.location.href).toBe(`/networks/${scope.edge}/${network.id}`);
    await user.click(editor.getByRole("button", { name: "Networks" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/networks"));
  });

  it("reads only the edge in a network's path", async () => {
    const { calls } = inventory(false);
    renderApp(`/networks/${scope.edge}/${network.id}`);
    expect(await screen.findByRole("region", { name: network.name }, T)).toBeVisible();
    for (const path of ["/unifi/networks", "/unifi/network-policies", "/unifi/bindings"]) {
      expect(calls.find((c) => c.path === path)?.query.get("edge"), path).toBe(scope.edge);
    }
  });

  it("stays on a network's page with a retry when its edge's list cannot be read", async () => {
    inventory(false, [{ path: "/unifi/networks", status: 500, body: { code: "internal", message: "down" } }]);
    renderApp(`/networks/${scope.edge}/${network.id}`);
    const page = within(await screen.findByRole("region", { name: network.id }, T));
    expect(await page.findByRole("button", { name: /Retry/ }, T)).toBeVisible();
    expect(screen.queryByRole("combobox", { name: "Edge" })).toBeNull();
  });

  it("says when the network at a path is not listed", async () => {
    inventory(false);
    renderApp(`/networks/${scope.edge}/missing`);
    expect(await screen.findByText("Not listed", {}, T)).toBeVisible();
  });
});

describe("UniFi configuration", () => {
  it("does not fetch a missing controller or expose write actions during first setup", async () => {
    const { calls } = mockApi([{ path: "/edges", body: { items: [{ ...north, gateway_id: null }], next_cursor: null } }]);
    renderApp("/new/edge/north");
    expect(await screen.findByRole("button", { name: "Save controller" }, T)).toBeDisabled();
    expect(screen.getByText(/the edge refuses DNS/)).toBeVisible();
    expect(screen.getByLabelText("Refresh interval (seconds)")).toHaveValue(300);
    expect(screen.getByLabelText("Maximum assignment age (seconds)")).toHaveValue(86400);
    expect(screen.queryByLabelText(/Designated edge/)).toBeNull();
    expect(calls.some((c) => c.path.startsWith("/unifi/controllers/"))).toBe(false);
  });

  it("updates the edge's own controller by name and omits read-only configuration fields", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false, [{ method: "PUT", path: "/unifi/controllers/north", body: controller() }]);
    renderApp(`/unifi-devices/${GATEWAY}/unifi`);
    await user.click(await screen.findByRole("button", { name: "Save controller" }, T));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")).toMatchObject({
      path: "/unifi/controllers/north",
      body: { url: "https://console.example", api_key_secret: "key", refresh_s: 300, max_age_s: 86400 },
    }));
    expect(calls.find((c) => c.method === "PUT")?.query.get("revision")).toBe("current@" + seen);
    expect(await screen.findByText(/Configuration saved/)).toBeVisible();
  });

  it("explains that only single-site controllers are supported", async () => {
    const read = { edge: scope.edge, complete: false, observed_at: seen, read_id: "multi", received_at: seen, started_at: seen,
      capabilities: { groups: false, tags: false, port_history: false, nat: false },
      error: { code: "multi_site_unsupported", detail: "the controller lists more than one site" } };
    mockApi([
      { path: "/edges", body: { items: [north], next_cursor: null } },
      { path: "/unifi/status", body: { edges: [{
        ...scope, name: "North", controller: controller(), last_read: read, last_complete_read: null, ready: false,
        site: { freshness: "missing" }, state: "missing",
      }] } },
    ]);
    renderApp(`/unifi-devices/${GATEWAY}/unifi`);
    expect(await screen.findByText(/supports only single-site controllers/, {}, T)).toBeVisible();
  });

  it("asks for a new key when the key can only read, and warns before the connection is replaced", async () => {
    const user = userEvent.setup();
    const refused = { edge: scope.edge, complete: false, observed_at: seen, read_id: "refused", received_at: seen, started_at: seen,
      capabilities: {}, error: { code: "forbidden", detail: "the API key can only read" } };
    inventory(false, [{ path: "/unifi/status", body: { edges: [{
      ...scope, name: "North", controller: controller(), last_read: refused, last_complete_read: null, ready: false,
      site: { freshness: "missing" }, state: "missing",
    }] } }]);
    renderApp(`/unifi-devices/${GATEWAY}/unifi`);
    expect(await screen.findByText(/the API key can only read/, undefined, T)).toBeVisible();
    expect(screen.getByText(/Replace the API key with a new one of a UniFi admin/)).toBeVisible();
    await user.type(await screen.findByLabelText(/^Console URL/, undefined, T), "/x");
    expect(screen.getByText(/Redirects can keep sending DNS/)).toBeVisible();
  });

  it("warns and requires explicit confirmation before replacing a controller", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false);
    renderApp(`/unifi-devices/${GATEWAY}/unifi`);
    const url = await screen.findByLabelText("Console URL", {}, T);
    await user.clear(url);
    await user.type(url, "https://replacement.example");
    const confirm = screen.getByRole("checkbox", { name: /suspend existing assignments/ });
    expect(confirm).toBeRequired();
    await user.click(screen.getByRole("button", { name: "Save controller" }));
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
  });

  it("withholds old assignments until an explicit preview and confirmation on the new controller", async () => {
    const user = userEvent.setup();
    const old = { ...binding, state: "controller_changed" };
    const { calls } = inventory(false, [
      { path: "/unifi/networks", body: [{ ...network, bindings: [old] }] },
      { method: "POST", path: "/unifi/preview", body: { bindings: [binding], edges: [{ ...scope, read_id: "sample", token: "t-sample", before: "r2", after: "r3", changes: [], truncated: false }] } },
      { method: "POST", path: "/unifi/bindings", body: [binding] },
    ]);
    renderApp("/networks");
    const button = await screen.findByRole("button", { name: network.name }, T);
    expect(button.closest("tr")).toHaveTextContent("Awaiting confirmation");
    expect(button.closest("tr")).toHaveTextContent("Blocked");
    await user.click(button);
    const editor = within(await screen.findByRole("region", { name: network.name }));
    expect(editor.getByRole("alert")).toHaveTextContent("different controller");
    await user.click(editor.getByRole("button", { name: "Preview assignment" }));
    await waitFor(() => expect(editor.getByRole("button", { name: "Save assignment" })).toBeEnabled());
    expect(saves(calls)).toEqual([]);
    await user.click(editor.getByRole("button", { name: "Save assignment" }));
    await waitFor(() => expect(saves(calls)).toMatchObject([{ body: { upsert: [{ id: "b1", profile: "kids" }] } }]));
  });

  it("changes a renamed binding by its stable ID and saves what was previewed", async () => {
    const user = userEvent.setup();
    const existing = { ...binding, renamed: true, name_at_bind: "Previous name" };
    const { calls } = inventory(false, [
      { method: "GET", path: "/unifi/networks", body: [{ ...network, bindings: [existing] }] },
      { method: "POST", path: "/unifi/preview", body: { bindings: [], edges: [{ ...scope, read_id: "sample", token: "t-sample", before: "r2", after: "r3", changes: [], truncated: false }] } },
      { method: "POST", path: "/unifi/bindings", body: [{ ...existing, profile: "default" }] },
    ]);
    renderApp("/networks");
    expect(await screen.findByText("Previous name", {}, T)).toBeVisible();
    await user.click(screen.getByRole("button", { name: network.name }));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    await user.click(editor.getByRole("combobox", { name: "Profile" }));
    await user.click(await screen.findByRole("option", { name: "Default" }));
    await user.click(editor.getByRole("button", { name: "Preview assignment" }));
    await waitFor(() => expect(editor.getByRole("button", { name: "Save assignment" })).toBeEnabled());
    await user.click(editor.getByRole("button", { name: "Save assignment" }));
    await waitFor(() => expect(saves(calls)).toHaveLength(1));
    expect(saves(calls)[0]!.query.get("token")).toBe("t-sample");
    expect(saves(calls)[0]!.body).toMatchObject({ upsert: [{ id: "b1", profile: "default", object: network.id }] });
    // What is saved is what was previewed.
    expect(calls.find((c) => c.path === "/unifi/preview")?.body).toEqual(saves(calls)[0]!.body);
  });
});

describe("Site-specific device details", () => {
  const gateway = {
    generation: "current", edge: scope.edge, id: GATEWAY, name: "Gateway A", model: "Test model", mac: client.uplink.switch_mac, type: "udm", connected: true,
    adoption: "pending", profiles: [], allowed: [], is_gateway: true, ips: ["192.0.2.1"], last_seen: client.last_seen,
    effective: [{ edge: scope.edge, assignment: "r2", ordinary: { refusal: "pending_adoption" }, named: { profiles: [], refusal: "pending_adoption" } }],
  };
  const other = { ...gateway, name: "Access point", mac: client.mac, id: "ap", is_gateway: false, model: "AP" };

  it("opens edge management and DNS access on the gateway device", async () => {
    const user = userEvent.setup();
    inventory(false, [{ path: "/unifi/devices", body: [gateway] }]);
    renderApp("/unifi-devices");
    expect(await screen.findByText("Gateway · Test model · pending", {}, T)).toBeVisible();
    expect(screen.getByText("Pending adoption")).toBeVisible();
    expect(screen.getByText("Activation unconfirmed")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Gateway A" }));
    expect(await screen.findByRole("heading", { name: "Gateway A" }, T)).toBeVisible();
    expect(screen.getByText(client.uplink.switch_mac)).toBeVisible();
    expect(screen.getByRole("tab", { name: "Settings" })).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "DNS access" }));
    expect(await screen.findByText(/Verify adoption in UniFi/)).toBeVisible();
    expect(screen.queryByLabelText("Client alias")).toBeNull();
  });

  it("pins one gateway above matching children and filters to edges", async () => {
    const user = userEvent.setup();
    inventory(false, [{ path: "/unifi/devices", body: [other, gateway] }]);
    renderApp("/unifi-devices?q=point");
    const table = within(await screen.findByRole("table", { name: "UniFi Devices" }, T));
    expect(table.getByText("Edge")).toBeVisible();
    expect(table.queryByText("North")).toBeNull();
    expect(table.getByText("2 devices")).toBeVisible();
    await user.click(table.getByRole("button", { name: /Device/ }));
    expect(table.getAllByRole("row")[1]).toHaveTextContent("Gateway A");
    await user.click(screen.getByRole("button", { name: "Clear search" }));
    await user.click(screen.getByRole("button", { name: "Edges only" }));
    await waitFor(() => expect(table.queryByText("Access point")).toBeNull());
    expect(table.getByText("Gateway A")).toBeVisible();
  });

  it("opens the gateway's page without an assignment", async () => {
    inventory(false, [{ path: "/unifi/devices", body: [{ ...gateway, effective: [] }] }]);
    renderApp(`/unifi-devices/${GATEWAY}/access`);
    expect(await screen.findByText("No DNS assignment available", {}, T)).toBeVisible();
  });

  it("manages the edge while its inventory stalls", async () => {
    inventory(false, [{ path: "/unifi/devices", body: () => new Promise(() => {}) }]);
    renderApp(`/unifi-devices/${GATEWAY}/unifi`);
    expect(await screen.findByRole("button", { name: "Save controller" }, T)).toBeVisible();
  });

  it("takes core's word for which of two gateways is the edge's", async () => {
    inventory(false, [{ path: "/unifi/devices", body: [{ ...other, is_gateway: true }, gateway] }]);
    renderApp("/unifi-devices");
    const table = within(await screen.findByRole("table", { name: "UniFi Devices" }, T));
    await waitFor(() => expect(table.getByText("Edge").closest("tr")).toHaveTextContent("Gateway A"));
  });

  it("lists an edge without a gateway row: to finish its setup, or to check its controller", async () => {
    const edges = [{ ...north, gateway_id: null }, { ...north, id: "south", name: "South", gateway_id: "gw-south" }];
    inventory(false, [{ path: "/edges", body: { items: edges, next_cursor: null } }, { path: "/unifi/devices", body: [] }]);
    renderApp("/unifi-devices");
    expect(await screen.findByRole("link", { name: "Finish setup of North" }, T)).toHaveAttribute("href", "/new/edge/north?tab=unifi");
    expect(screen.getByRole("link", { name: "Check the UniFi connection of South" })).toHaveAttribute("href", "/unifi-devices/gw-south/unifi");
  });

  it("leaves the edges without a gateway row to UniFi Devices", async () => {
    inventory(false, [{ path: "/edges", body: { items: [{ ...north, gateway_id: null }], next_cursor: null } }, { path: "/unifi/devices", body: [] }]);
    const { router, queryClient } = renderApp("/unifi-devices");
    expect(await screen.findByRole("link", { name: "Finish setup of North" }, T)).toBeVisible();
    await act(() => router.navigate({ to: "/client-devices" }));
    expect(await screen.findByRole("button", { name: client.name }, T)).toBeVisible();
    expect(queryClient.getQueryData(["edges"])).toBeDefined();
    expect(screen.queryByRole("link", { name: "Finish setup of North" })).toBeNull();
  });

  it("reports the edge's activation after reopening its controller tab", async () => {
    const { calls } = inventory(true, [{ path: "/unifi/writes", body: [{
      ...scope, id: "write1", state: "verified", requested_at: seen, verified_at: seen,
      op: { rename_client: { mac: client.mac, name: "New name" } },
      activation: [{ edge: "north", active: false }],
    }] }]);
    renderApp(`/unifi-devices/${GATEWAY}/unifi`);
    expect(await screen.findByText("Controller verified", {}, T)).toBeVisible();
    expect(screen.getByText(/Awaiting edge activation/)).toHaveTextContent("north");
    expect(calls.find((c) => c.path === "/unifi/writes")?.query.get("edge")).toBe("north");
  });
});

describe("Network policies", () => {
  const path = "/unifi/network-policies";
  const policy = { network: network.id, ipv6: "redirect", destination: "enforce" };
  const view = {
    ...scope, generation: "current", network: network.id, name: network.name, editable: true, off_only: false, redirect: true, status_at: seen, policy,
    status: { ...policy, redirect: true, families: [
      { family: "ipv4", dns: "redirect", destination: "active", target: "192.0.2.1:5340" },
      { family: "ipv6", dns: "missing", dns_reason: "No IPv6 rule", destination: "unavailable", destination_reason: "Helper failed" },
    ] },
    nat: [{ family: "ipv6", state: "accepted", at: 1700000000 }],
  };

  it("marks the last successful checks as historical when the edge goes offline", async () => {
    const user = userEvent.setup();
    inventory(false, [{ path, body: [view] }, { path: "/edges/north/status", body: { online: false } }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    expect(await editor.findByText(/Edge offline. These results are historical/)).toBeVisible();
    expect(editor.getByText(/Last DNS check · redirect/)).toHaveTextContent("192.0.2.1:5340");
    expect(editor.getByText(/Last destination check · active/)).toBeVisible();
  });

  it("shows incomplete coverage even after controller acceptance", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false, [{ path, body: [{ ...view }] }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    expect(await editor.findByText("No IPv6 rule")).toBeVisible();
    expect(editor.getByText("Helper failed")).toBeVisible();
    expect(editor.getByText(/Controller · accepted/)).toBeVisible();
    expect(editor.getByText("192.0.2.1:5340")).toBeVisible();
    expect(editor.getByText(/This network has a DNS profile/)).toBeVisible();
    // Its page reads its own edge's.
    expect(calls.filter((c) => c.path === path).at(-1)?.query.get("edge")).toBe("north");
    expect(calls.every((c) => c.method === "GET")).toBe(true);
  });

  it("requires review to reconfirm an unchanged policy under a replacement controller", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(true, [{ path, body: [{ ...view, suspended: "Confirmed under another controller", status: null }] }, { path, method: "PUT", body: view }]);
    renderApp("/networks");
    expect(await screen.findByText("Suspended · IPv6 DNS Redirect · Enforce", {}, T)).toBeVisible();
    await user.click(screen.getByRole("button", { name: network.name }));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    expect(editor.getByText("Network policy suspended")).toBeVisible();
    await user.click(editor.getByRole("button", { name: "Review network policy" }));
    const review = within(await screen.findByRole("alertdialog"));
    expect(review.getByText(/Confirm these settings/)).toHaveTextContent(network.id);
    expect(calls.every((c) => c.method === "GET")).toBe(true);
    await user.click(review.getByRole("button", { name: "Apply policy" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT" && c.path === path)?.body).toEqual({ ...scope, generation: "current", policy }));
  });

  it("confirms both independent choices with the UniFi block warning before switching to monitor", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(true, [{ path, body: [view] }, { path, method: "PUT", body: view }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    for (const [name, option] of [["IPv6 DNS", "Reject"], ["Destination access", "Monitor"]] as const) {
      await user.click(await editor.findByRole("combobox", { name }));
      await user.click(await screen.findByRole("option", { name: option }));
    }
    await user.click(editor.getByRole("button", { name: "Review network policy" }));
    const review = within(await screen.findByRole("alertdialog"));
    expect(review.getByText(/Existing UniFi blocks still apply/)).toBeVisible();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    await user.click(review.getByRole("button", { name: "Apply policy" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT" && c.path === path)?.body).toEqual({
      ...scope, generation: "current", policy: { network: network.id, ipv6: "reject", destination: "monitor" },
    }));
  });

  it("keeps outstanding cleanup visible when the network disappears", async () => {
    inventory(true, [{ path, body: [{ ...view, status: null, nat: [{ family: "ipv4", state: "cleanup_pending" }] }] },
      { path: "/unifi/networks", body: [] }]);
    renderApp("/networks");
    expect(await screen.findByText(/Redirect cleanup pending/, {}, T)).toHaveTextContent(network.id);
  });

  it("requires confirmation before clearing a released rule and leaves owned rules for automatic cleanup", async () => {
    const user = userEvent.setup();
    const endpoint = path + "/cleanup/released-rule";
    const nat = [
      { family: "ipv6", marker: "released-rule", state: "cleanup_pending", error: { code: "released" }, rule_id: "manual" },
      { family: "ipv4", marker: "owned-rule", state: "cleanup_pending", error: { code: "remove_pending" }, rule_id: "automatic" },
    ];
    const { calls } = inventory(true, [{ path, body: [{ ...view, nat }] }, { path: endpoint, method: "DELETE", status: 204 }]);
    renderApp("/networks");
    expect(await screen.findByText("manual", {}, T)).toBeVisible();
    expect(screen.getByText("automatic")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Review cleanup" }));
    const review = within(await screen.findByRole("alertdialog"));
    expect(review.getByText(/verify the rule in UniFi/)).toBeVisible();
    expect(calls.every((c) => c.method === "GET")).toBe(true);
    await user.click(review.getByRole("button", { name: "Dismiss reminder" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "DELETE").map((c) => c.path)).toEqual([endpoint]));
  });

  it("offers only removal for a disabled network with a saved policy", async () => {
    const user = userEvent.setup();
    inventory(true, [{ path, body: [{ ...view, off_only: true, reason: "Network disabled" }] }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    expect(await editor.findByRole("button", { name: "Turn off policy" })).toBeEnabled();
    expect(editor.queryByRole("combobox", { name: "Destination access" })).toBeNull();
    expect(editor.queryByRole("combobox", { name: "IPv6 DNS" })).toBeNull();
  });

  it("leaves port 53 of a network without a profile to UniFi, with no IPv6 choice", async () => {
    const user = userEvent.setup();
    inventory(true, [{ path, body: [{ ...view, redirect: false, policy: { ...policy, ipv6: "reject" }, status: null, nat: [] }] }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const editor = within(await screen.findByRole("region", { name: network.name }));
    expect(await editor.findByText(/does not redirect this network’s port 53/)).toBeVisible();
    expect(editor.getByRole("combobox", { name: "Destination access" })).toBeEnabled();
    expect(editor.queryByRole("combobox", { name: "IPv6 DNS" })).toBeNull();
  });

  it("offers only removal for a saved policy missing from the latest read", async () => {
    const user = userEvent.setup();
    const missing = { ...view, name: null, status: null, nat: [] };
    const off = { network: network.id, ipv6: "reject", destination: "off" };
    const { calls } = inventory(true, [{ path, body: [missing] }, { path, method: "PUT", body: { ...missing, policy: off } },
      { path: "/unifi/networks", body: [] }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: "Turn off policy" }, T));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Turn off policy" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ ...scope, generation: "current", policy: off }));
  });
});
