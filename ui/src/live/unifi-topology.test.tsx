import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, it } from "vitest";
import type { NetworkView, UnifiDeviceView } from "@/api/types";
import { mockApi, type Call } from "@/test/mock-api";
import { findPanel, makeClient, makeClientRoutes, makeDevice, makeSeen, renderLive, T0 } from "./clients-test-fixtures";
import { makeTotals } from "./queries-test-helpers";

const GATEWAY = "02:00:00:00:00:01";
const SWITCH = "02:00:00:00:00:02";

const device = (id: string, name: string, mac: string, more: Partial<UnifiDeviceView> = {}) => makeDevice({ id, name, mac, ...more });
const DEVICES = [
  device("gw-1", "Dream Machine", GATEWAY, { is_gateway: true }),
  device("sw-1", "Rack switch", SWITCH, { uplink: { switch_mac: GATEWAY, port: 2 } }),
  device("ap-1", "Hall AP", "02:00:00:00:00:03", { uplink: { switch_mac: SWITCH.toUpperCase(), port: 7, port_name: "Hall" } }),
  device("ap-2", "Attic AP", "02:00:00:00:00:04", { uplink: { switch_mac: SWITCH, port: 8 }, connected: false }),
  // Another gateway's device with the same switch address.
  device("ap-9", "Cabin AP", "02:00:00:00:00:05", { edge: "e2", uplink: { switch_mac: SWITCH, port: 1 } }),
];

function network(id: string, name: string, more: Partial<NetworkView> = {}): NetworkView {
  return { edge: "e1", generation: "g1", id, name, bindings: [], ...more };
}

const GATEWAY_ROUTES = [
  { path: "/edges/e1/status", body: { edge: "e1", name: "Office gateway", online: true, last_seen: T0, conditions: [] } },
  { path: "/edges/e1/resolved", body: { revision: "r1", stored: { id: "e1" }, inherited: {}, effective: { id: "e1" } } },
];

const section = async (title: string | RegExp) => within((await screen.findByText(title)).closest("section") as HTMLElement);
const links = (part: { queryAllByRole: (role: string) => HTMLElement[] }) =>
  part.queryAllByRole("link").map((link) => [link.textContent, link.getAttribute("href")]);

it("says what a UniFi device is connected to, and which devices are behind it", async () => {
  mockApi(makeClientRoutes({ unifiDevices: () => DEVICES }));
  renderLive("/unifi-devices/dev:e1:sw-1");
  const details = await section("UniFi device details");
  await waitFor(() => expect(details.getByRole("link", { name: "Dream Machine" })).toHaveAttribute("href", "/unifi-devices/e1"));
  expect(details.getByText("Connected to").closest("div")).toHaveTextContent("Dream Machine · Port 2");
  expect(links(await section("Connected UniFi devices (2)"))).toEqual([
    ["Attic APOffline · Port 8", "/unifi-devices/ap-2"],
    ["Hall APOnline · Port 7", "/unifi-devices/ap-1"],
  ]);
});

it("lists a gateway's networks and the UniFi devices behind it", async () => {
  mockApi(
    makeClientRoutes({
      unifiDevices: () => DEVICES,
      extra: GATEWAY_ROUTES,
      networks: [network("n2", "Lab", { vlan: 40, enabled: false }), network("n1", "Home"), network("w", "Uplink", { purpose: "wan" })],
    }),
  );
  renderLive("/unifi-devices/e1");
  expect(links(await section("Networks (2)"))).toEqual([
    ["Home", "/networks/n1"],
    ["LabDisabled · VLAN 40", "/networks/n2"],
  ]);
  expect(links(await section("Connected UniFi devices (1)"))).toEqual([["Rack switchOnline · Port 2", "/unifi-devices/sw-1"]]);
});

it("shows a UniFi device's own queries", async () => {
  const asked: URLSearchParams[] = [];
  mockApi(
    makeClientRoutes({
      unifiDevices: () => DEVICES,
      extra: [
        {
          path: "/logs/totals",
          body: ({ query }: Call) => {
            asked.push(query);
            return makeTotals(query.get("from") ?? T0, query.get("to") ?? T0);
          },
        },
        { path: "/logs", body: { items: [], next_cursor: null } },
      ],
    }),
  );
  renderLive("/unifi-devices/dev:e1:sw-1");
  fireEvent.click(await screen.findByRole("tab", { name: "Activity" }));
  const panel = within(await findPanel("Activity"));
  expect(await panel.findByText("Block rate 30.0%")).toBeInTheDocument();
  expect([asked[0]?.get("edge"), asked[0]?.get("device")]).toEqual(["e1", "sw-1"]);
  expect(panel.getByRole("link", { name: "View in Queries" })).toHaveAttribute("href", "/queries?gateway=e1&device=sw-1");
});

it("draws each client's queries over time beside their number", async () => {
  mockApi(
    makeClientRoutes({
      clients: () => [makeClient(), makeClient({ id: "c2", mac: "02:00:00:00:01:02", name: "Quiet phone" })],
      seen: ({ query }) => ({
        items: [
          makeSeen({
            key: "02:00:00:00:01:01", mac: "02:00:00:00:01:01", queries: 5, blocked: 1,
            ...(query.get("activity") === "true" && { activity: { queries: [0, 4, 1], blocked: [0, 1, 0] } }),
          }),
        ],
        next_cursor: null, total: 1, complete: true, activity: { start: 1_797_674_400, step_s: 3600 },
      }),
    }),
  );
  renderLive("/client-devices");
  const chart = await screen.findByRole("figure", { name: "5 (1 blocked), at most 4 in 1 hour. Each client’s chart has its own scale." });
  expect([...chart.querySelectorAll(".bar-stack")].map((bar) => (bar as HTMLElement).style.height)).toEqual(["100%", "25%"]);
  await waitFor(() => expect(screen.getAllByRole("figure")).toHaveLength(1));
});
