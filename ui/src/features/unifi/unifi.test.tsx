import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 5000 };
const scope = { site: "site-a", edge: "north" };
const seen = "2026-03-10T12:00:00Z";
const refused = { ordinary: null, named: [], reason: "refused", refusal: "network_unassigned", alerts: [] };
const granted = { ordinary: "kids", named: ["kids"], reason: "group_profile", refusal: null, alerts: [] };
const network = {
  ...scope, id: "net1", name: "Classroom", vlan: 21, subnets: ["192.0.2.1/24"], purpose: "corporate",
  binding_id: null, profile: null, additional_profiles: [], status: "blocked", warnings: [],
};
const group = { ...scope, kind: "client_group", id: "group-a", name: "Pupils", members: 1, binding_id: "b1", profile: "kids", warnings: [] };
const client = {
  ...scope, mac: "02:00:00:00:00:01", name: "Lab guest", display_name: "Lab guest", hostname: "guest", ips: ["192.0.2.44"],
  network_id: network.id, network_name: network.name, connected: true, wired: true, last_seen: seen,
  location: { state: "observed", switch_name: "Lab switch", port: 3, port_label: "Workbench" },
  groups: [{ id: "unmapped", name: "Other", profile: null }], oui: null, effective: refused,
};
function inventory(writes: boolean, extra: Route[] = []) {
  return mockApi([
    ...extra,
    { path: "/unifi/status", body: {
      controller: { edge: scope.edge, state: "ok", last_success: seen, last_attempt: seen, error: null,
        capabilities: { groups: true, tags: true, port_history: true, nat: true, role: writes ? "admin" : "readonly", writes } },
      sites: [{ site: scope.site, name: "Campus", observed_at: seen, revision: "r2" }],
      edges: [{ ...scope, issued: "r2", applied: "r1", observed_at: seen, expires_at: "2026-03-11T12:00:00Z", age_s: 5, freshness: "current" }],
    } },
    { path: "/unifi/clients", body: [client] },
    { path: "/unifi/networks", body: [network] },
    { path: "/unifi/groups", body: [group, { ...group, id: "unmapped", binding_id: null, name: "Other", profile: null }] },
  ]);
}

describe("UniFi assignments", () => {
  it("keeps reads scoped to the selected edge and shows controller permissions separately from activation", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false);
    renderApp("/client-devices?edge=north");
    const open = await screen.findByRole("button", { name: client.display_name }, T);
    expect(calls.find((c) => c.path === "/unifi/clients")?.query.get("edge")).toBe("north");
    expect(screen.getByText("Awaiting activation")).toBeVisible();
    expect(screen.getByText("Lab switch · Port 3 · Workbench")).toBeVisible();
    expect(screen.getByText("No network profile")).toBeVisible();
    await user.click(open);
    const sheet = within(await screen.findByRole("dialog"));
    expect(sheet.getByLabelText("Client alias")).toBeDisabled();
    expect(await sheet.findByRole("checkbox", { name: /Pupils/ })).toBeDisabled();
    expect(sheet.queryByRole("checkbox", { name: /Other/ })).toBeNull();
    expect(calls.filter((c) => c.method !== "GET")).toEqual([]);
  });

  it("writes only mapped membership deltas and distinguishes accepted from activated", async () => {
    const user = userEvent.setup();
    const op = { set_client_groups: { mac: client.mac, add: [group.id], remove: [] } };
    const accepted = { site: scope.site, id: "command1", requested_at: seen, op, state: "accepted", error: null, created_object: null, activated_edges: [] };
    const { calls } = inventory(true, [
      { method: "POST", path: "/unifi/writes", status: 202, body: accepted },
      { path: "/unifi/writes", body: [accepted] },
    ]);
    renderApp("/client-devices");
    await user.click(await screen.findByRole("button", { name: client.display_name }, T));
    await user.click(await screen.findByRole("checkbox", { name: /Pupils/ }));
    const save = screen.getByRole("button", { name: "Update membership in UniFi" });
    await user.click(save);
    expect(await screen.findByText(/Controller accepted, awaiting readback/)).toBeVisible();
    expect(save).toBeDisabled();
    expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toEqual([{ site: scope.site, op }]);
  });

  it("previews a network assignment by stable ID, then invalidates the preview when access changes", async () => {
    const user = userEvent.setup();
    const { calls } = inventory(false, [{
      path: "/unifi/preview", method: "POST",
      body: { edges: [scope.edge], errors: [], changes: [{ edge: scope.edge, subject: "client", mac: client.mac, name: "Lab guest", before: refused, after: granted }] },
    }]);
    renderApp("/networks");
    await user.click(await screen.findByRole("button", { name: network.name }, T));
    const sheet = within(await screen.findByRole("dialog"));
    expect(sheet.queryByRole("button", { name: "Save assignment" })).toBeNull();
    await user.click(sheet.getByRole("combobox", { name: "DNS profile" }));
    await user.click(await screen.findByRole("option", { name: "Default" }));
    await user.click(sheet.getByRole("button", { name: "Preview assignment" }));
    expect(await sheet.findByText("Lab guest")).toBeVisible();
    expect(calls.find((c) => c.path === "/unifi/preview")?.body).toMatchObject({ upsert: [{ ...scope, kind: "network", object: network.id, profile: "default" }] });
    expect(sheet.getByRole("button", { name: "Save assignment" })).toBeEnabled();
    await user.click(sheet.getByRole("combobox", { name: "DNS profile" }));
    await user.click(await screen.findByRole("option", { name: "Blocked" }));
    await waitFor(() => expect(sheet.queryByRole("button", { name: "Save assignment" })).toBeNull());
    expect(calls.some((c) => c.path.startsWith("/unifi/bindings"))).toBe(false);
  });
});
