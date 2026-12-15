// The alert about a UniFi group member without a client record: what it shows, and its removals.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { WriteView } from "@/api/schema";
import type { Alert } from "@/api/types";
import { mockApi, mutations, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };
const mac = "02:00:00:00:00:09";
const seen = "2026-03-10T12:00:00Z";
const alert: Alert = {
  id: 7, type: "operational", severity: "warning", kind: "unifi_member_without_client", area: "health",
  dedupe_key: "unifi_member_without_client:north:" + mac, title: "UniFi group member has no client record",
  details: { edge: "north", generation: "current", mac, groups: [{ id: "group-a", name: "Pupils", profile: "kids" }, { id: "group-b", name: "Printers", profile: null }] },
  edge: "north", feed_provider: null, feed: null, bundle: null, first_seen: seen, last_seen: seen, count: 1, state: "open", resolved_by_hand: false,
};
const op = { set_client_groups: { mac, add: [], remove: ["group-b"], if_no_record: true } };

function open(writes: boolean, more: Route[] = []) {
  const read = { edge: "north", complete: true, observed_at: seen, read_id: "sample", received_at: seen, started_at: seen,
    capabilities: { groups: true, tags: true, port_history: true, nat: true, role: writes ? "admin" : "readonly" } };
  const api = mockApi([
    { path: "/alerts/7", body: { alert, history: [], history_dropped: 0, device_context: null } },
    { path: "/unifi/status", body: { edges: [{
      edge: "north", name: "North", last_read: read, last_complete_read: read, writes_enabled: writes, state: "active",
      controller: { generation: "current", edge: "north", url: "https://console.example", api_key_secret: "key", api_key_set: true, updated_at: seen, refresh_s: 300, max_age_s: 86400 },
    }] } },
    ...more,
  ]);
  renderApp("/alerts/7");
  return api;
}

const row = async (group: string) => within((await screen.findByText(group, undefined, T)).closest("li")!);
const removal = async (group: string) => (await row(group)).getByRole("button", { name: "Remove from group" });

describe("a UniFi group member without a client record", () => {
  it("shows its groups and their profiles, and keeps the MAC out of every link", async () => {
    open(false);
    expect((await row("Pupils")).getByText(/kids/i)).toBeVisible();
    expect((await row("Printers")).getByText("No profile")).toBeVisible();
    expect(screen.getByText(/may still apply if the device reconnects/)).toBeVisible();
    for (const a of screen.getAllByRole("link")) expect(decodeURIComponent(a.getAttribute("href") ?? "")).not.toContain(mac);
  });

  it("offers no removal with a key that can only read", async () => {
    open(false);
    expect(await removal("Pupils")).toBeDisabled();
    expect(await screen.findByText(/^Read only\./)).toBeVisible();
  });

  it("removes one membership once confirmed, and can be tried again after it failed", async () => {
    const user = userEvent.setup();
    const failed: WriteView = { id: "w1", edge: "north", op, requested_at: seen, state: "failed", error: { code: "timeout", detail: "The controller did not answer." }, activation: [] };
    const { calls } = open(true, [
      { method: "POST", path: "/unifi/writes", status: 202, body: { ...failed, state: "requested", error: null } },
      { method: "GET", path: "/unifi/writes", body: [failed] },
    ]);
    await waitFor(async () => expect(await removal("Printers")).toBeEnabled(), T);
    await user.click(await removal("Printers"));
    const review = () => within(screen.getByRole("alertdialog"));
    for (const what of ["north", mac, "Printers"]) expect(screen.getByRole("alertdialog")).toHaveTextContent(what);
    await user.click(review().getByRole("button", { name: "Cancel" }));
    expect(mutations(calls)).toEqual([]);
    await user.click(await removal("Printers"));
    await user.click(review().getByRole("button", { name: "Send to UniFi" }));
    expect(await (await row("Printers")).findByText("The controller did not answer.", undefined, T)).toBeVisible();
    expect(mutations(calls)).toMatchObject([{ method: "POST", path: "/unifi/writes", body: { generation: "current", edge: "north", op } }]);
    expect(await removal("Printers")).toBeEnabled();
  });
});
