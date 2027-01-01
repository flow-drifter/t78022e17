// What the console says fits what is: a failure, a range that is gone, encrypted DNS that is off, how severe an alert is.
import { act, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, reply, type Route } from "@/test/mock-api";
import { makeClient, makeClientRoutes, makeDevice, renderLive } from "./clients-test-fixtures";

afterEach(() => {
  vi.useRealTimers();
});

it("shows a failure with the warning sign, and for longer than a success", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  mockApi([]);
  renderLive("/settings/retention/nonexistent-field");
  const toast = (await screen.findByText("This setting is unavailable for the current configuration.")).closest(".toast")!;
  expect(toast.querySelector("svg")).toHaveClass("amber");
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(toast).toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(6_000));
  expect(toast).not.toBeInTheDocument();
});

it("writes an alert's severity in its row", async () => {
  const alert = (id: number, severity: string) => ({
    id, severity, title: `Alert ${id}`, kind: "feed_down", dedupe_key: `k${id}`, type: "operational", area: "health", state: "open",
    edge: null, bundle: null, feed: null, feed_provider: null, first_seen: "2026-12-19T10:00:00Z", last_seen: "2026-12-19T10:05:00Z",
    count: 1, resolved_by_hand: false, details: {},
  });
  mockApi([{ path: "/alerts", body: { items: [alert(1, "critical"), alert(2, "warning"), alert(3, "info")], next_cursor: null } }]);
  renderLive("/alerts");
  const table = await screen.findByRole("table", { name: "Alerts" });
  const severity = async (title: string) => (await within(table).findByText(title)).closest("tr")!.querySelectorAll("td")[1];
  expect(await severity("Alert 1")).toHaveTextContent(/^Critical$/);
  expect(await severity("Alert 2")).toHaveTextContent(/^Warning$/);
  expect(await severity("Alert 3")).toHaveTextContent(/^Info$/);
});

it("shows a range that is no longer kept as expired in both charts of Overview", async () => {
  const gone = () => reply(422, { error: { code: "range_not_retained", message: "not kept", details: { retained_from: "2026-11-25T00:00:00Z" } } });
  mockApi([{ path: "/metrics", body: gone }]);
  renderLive("/overview?from=2026-11-20T00:00:00Z&to=2026-11-21T00:00:00Z");
  const card = async (title: RegExp) => within((await screen.findByRole("heading", { name: title, level: 3 })).closest<HTMLElement>(".dash-card")!);
  for (const title of [/^DNS activity/, /^Record changes/]) {
    expect(await (await card(title)).findByText("Expired")).toBeInTheDocument();
    expect((await card(title)).getByRole("button", { name: "Reset to last 24 hours" })).toBeInTheDocument();
    expect((await card(title)).queryByRole("alert")).toBeNull();
  }
});

describe("while no encrypted DNS hostname is set", () => {
  const settings = fixtures["/settings"];
  const withName = (name: string): Route => ({
    path: "/settings",
    body: { ...settings, settings: { ...settings.settings, edge_dns: { ...settings.settings.edge_dns, name } } },
  });
  // Two default profiles: ordinary DNS is refused, and named requests are allowed.
  const conflict = {
    profiles: ["home", "kids"],
    effective: [{ edge: "e1", assignment: "a1", ordinary: { profile: null, selected: null, refusal: "group_conflict" }, named: { profiles: ["home", "kids"], refusal: null } }],
  };
  const routes = () => makeClientRoutes({ clients: () => [makeClient(conflict)], unifiDevices: () => [makeDevice(conflict)] });
  const claim = /DoH and DoT that name one of its profiles still work/;

  it.each(["/client-devices", "/unifi-devices"])("the sign in %s doesn't say that named profiles work", async (page) => {
    mockApi([withName(""), ...routes()]);
    const off = renderLive(page);
    const sign = await screen.findByRole("button", { name: /^Conflicting default profiles/ });
    await waitFor(() => expect(sign).toHaveAccessibleName("Conflicting default profiles. Ordinary DNS is refused."));
    off.unmount();

    mockApi([withName("dns.home.arpa"), ...routes()]);
    renderLive(page);
    expect(await screen.findByRole("button", { name: claim })).toBeInTheDocument();
  });

  it.each([
    ["a client", "/client-devices/02:00:00:00:01:01"],
    ["a UniFi device", "/unifi-devices/dev%3Ae1%3Aap-1"],
  ])("the panel of %s says Off and leads to the setting", async (_kind, page) => {
    mockApi([withName(""), ...routes()]);
    renderLive(page);
    const link = await screen.findByRole("link", { name: "set an encrypted DNS hostname" });
    expect(link).toHaveAttribute("href", "/administration/encrypted-dns-hostname");
    expect(screen.getByText(/amed DoH \/ DoT profiles$/).nextElementSibling).toHaveTextContent(/^Off$/);
    expect(screen.queryByText("Named DoH / DoT access only")).toBeNull();
  });
});
