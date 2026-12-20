// Cached UniFi thumbnails on current inventory rows, inspector headers and saved alert device context
// (#1388, #1404).
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { mockApi } from "@/test/mock-api";
import { makeClient, makeClientRoutes, makeDevice, renderLive } from "./clients-test-fixtures";

const ICONS = "/api/ui/v1/unifi/icons/";
const CLIENT_HASH = "1".repeat(64);
const DEVICE_HASH = "2".repeat(64);
const SAVED_HASH = "3".repeat(64);
const GATEWAY_HASH = "4".repeat(64);

function thumbnailIn(el: HTMLElement) {
  return el.querySelector("img.device-art");
}

describe("cached UniFi thumbnails", () => {
  it("shows a record's cached thumbnail on inventory rows and the device inspector, and generic art otherwise", async () => {
    mockApi(
      makeClientRoutes({
        clients: () => [
          makeClient({ id: "c1", mac: "02:00:00:00:10:01", name: "Studio Mac", icon: CLIENT_HASH }),
          makeClient({ id: "c2", mac: "02:00:00:00:10:02", name: "Guest Phone", icon: "https://controller.example/phone.png" }),
          makeClient({ id: "c3", mac: "02:00:00:00:10:03", name: "Kitchen Speaker", icon: null }),
        ],
        unifiDevices: () => [makeDevice({ icon: DEVICE_HASH }), makeDevice({ id: "sw-1", mac: "02:00:00:00:00:03", name: "Core Switch", type: "usw", icon: null })],
      }),
    );

    const clients = renderLive("/clients");
    const studio = await screen.findByRole("link", { name: "Studio Mac" });
    expect(thumbnailIn(studio)).toHaveAttribute("src", ICONS + CLIENT_HASH);
    for (const name of ["Guest Phone", "Kitchen Speaker"]) {
      const link = screen.getByRole("link", { name });
      expect(link.querySelector("img")).toBeNull();
      expect(link.querySelector("svg.device-art")).toBeInTheDocument();
    }
    expect(document.querySelector('img[src^="http"], img[src^="//"]')).toBeNull();
    clients.unmount();

    const devices = renderLive("/unifi");
    const ap = await screen.findByRole("link", { name: "Hallway AP" });
    expect(thumbnailIn(ap)).toHaveAttribute("src", ICONS + DEVICE_HASH);
    const sw = screen.getByRole("link", { name: "Core Switch" });
    expect(sw.querySelector("img")).toBeNull();
    expect(sw.querySelector("svg.device-art")).toBeInTheDocument();
    devices.unmount();

    renderLive("/unifi/dev%3Ae1%3Aap-1");
    const heading = await screen.findByRole("heading", { name: "Hallway AP" });
    const identity = heading.closest<HTMLElement>(".identity")!;
    expect(thumbnailIn(identity)).toHaveAttribute("src", ICONS + DEVICE_HASH);
    expect(thumbnailIn(identity)).toHaveAttribute("width", "36");
  });

  it("shows the client's cached thumbnail in the Client Devices inspector header, and the generic glyph otherwise", async () => {
    mockApi(
      makeClientRoutes({
        clients: () => [
          makeClient({ id: "c1", mac: "02:00:00:00:10:01", name: "Studio Mac", icon: CLIENT_HASH }),
          makeClient({ id: "c2", mac: "02:00:00:00:10:02", name: "Guest Phone", icon: "https://controller.example/phone.png" }),
        ],
      }),
    );
    const cached = renderLive("/clients/e1%7Cc1");
    const identity = (await screen.findByRole("heading", { name: "Studio Mac" })).closest<HTMLElement>(".identity")!;
    const img = thumbnailIn(identity)!;
    expect(img).toHaveAttribute("src", ICONS + CLIENT_HASH);
    expect(img).toHaveAttribute("alt", "");
    expect(img).toHaveAttribute("referrerpolicy", "no-referrer");
    // A thumbnail that fails to load falls back to the same glyph as a client without one.
    fireEvent.error(img);
    expect(identity.querySelector("img")).toBeNull();
    expect(identity.querySelector("svg.lucide-monitor-smartphone")).toBeInTheDocument();
    cached.unmount();

    renderLive("/clients/e1%7Cc2");
    const external = (await screen.findByRole("heading", { name: "Guest Phone" })).closest<HTMLElement>(".identity")!;
    expect(external.querySelector("img")).toBeNull();
    expect(external.querySelector("svg.lucide-monitor-smartphone")).toBeInTheDocument();
    expect(document.querySelector('img[src^="http"], img[src^="//"]')).toBeNull();
  });

  it("shows a primary gateway's cached thumbnail on its UniFi Devices row and inspector, and the router glyph otherwise", async () => {
    const routes = (icon: string | null) =>
      makeClientRoutes({
        edges: [
          { id: "e1", name: "Office gateway", gateway_id: "gw-1", online: true },
          { id: "e2", name: "Lab gateway", gateway_id: "gw-2", online: true },
        ],
        unifiDevices: () => [
          makeDevice({ id: "gw-1", mac: "02:00:00:00:00:01", name: "Office UDM", model: "UDM-Pro", type: "udm", is_gateway: true, icon }),
          makeDevice({ edge: "e2", id: "gw-2", mac: "02:00:00:00:00:09", name: "Lab UDM", model: "UDM", type: "udm", is_gateway: true, icon: null }),
        ],
        extra: [{ method: "GET", path: "/edges/e1/status", body: { edge: "e1", online: true, conditions: [] } }],
      });

    mockApi(routes(GATEWAY_HASH));
    const list = renderLive("/unifi");
    const office = await screen.findByRole("link", { name: "Office gateway" });
    await waitFor(() => expect(thumbnailIn(office)).toHaveAttribute("src", ICONS + GATEWAY_HASH));
    const lab = screen.getByRole("link", { name: "Lab gateway" });
    expect(lab.querySelector("img")).toBeNull();
    expect(lab.querySelector("svg.lucide-router")).toBeInTheDocument();
    // The gateway's own device stays merged into its gateway row.
    expect(screen.queryByRole("link", { name: "Office UDM" })).toBeNull();
    list.unmount();

    const inspector = renderLive("/unifi/e1");
    const identity = (await screen.findByRole("heading", { name: "Office gateway" })).closest<HTMLElement>(".identity")!;
    await waitFor(() => expect(thumbnailIn(identity)).toHaveAttribute("src", ICONS + GATEWAY_HASH));
    expect(thumbnailIn(identity)).toHaveAttribute("width", "36");
    fireEvent.error(thumbnailIn(identity)!);
    expect(identity.querySelector("img")).toBeNull();
    expect(identity.querySelector("svg.lucide-router")).toBeInTheDocument();
    inspector.unmount();

    mockApi(routes("https://controller.example/udm.png"));
    renderLive("/unifi/e1");
    const generic = (await screen.findByRole("heading", { name: "Office gateway" })).closest<HTMLElement>(".identity")!;
    // Only once the gateway's device has loaded does its icon decide the artwork.
    await screen.findByText("Edge-verified gateway-originated traffic only");
    expect(generic.querySelector("svg.lucide-router")).toBeInTheDocument();
    expect(document.querySelector("img.device-art")).toBeNull();
  });

  it("shows the thumbnail saved with an alert's device context, not the device's current one", async () => {
    const alert = {
      id: 401,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e1:02:00:00:00:10:01:malware.example",
      title: "Blocked malware.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e1",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-19T10:00:00Z",
      last_seen: "2026-12-19T10:05:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: { name: "malware.example.", edge: "e1", device: "02:00:00:00:10:01" },
    };
    const context = {
      at: alert.first_seen,
      confidence: "high",
      edge: "e1",
      flags: [],
      identity: "mac",
      location: "wireless",
      mac: "02:00:00:00:10:01",
      membership: [],
      name: "Studio Mac",
      neighbours: [],
      network: "Office LAN",
      parents: [],
      record: "rec-401",
      resolved_at: alert.first_seen,
    };
    const routes = (icon: string | null) =>
      makeClientRoutes({
        clients: () => [makeClient({ id: "c1", mac: "02:00:00:00:10:01", name: "Studio Mac", icon: CLIENT_HASH })],
        extra: [
          {
            method: "GET",
            path: "/alerts/401",
            body: { alert, device_id: "c1", device_context: { ...context, icon }, history: [], history_dropped: 0 },
          },
        ],
      });

    mockApi(routes(SAVED_HASH));
    const saved = renderLive("/alerts/401");
    const row = (await screen.findByText("Device context at first alert")).parentElement!;
    await waitFor(() => expect(thumbnailIn(row)).toHaveAttribute("src", ICONS + SAVED_HASH));
    expect(within(row).getByText(/Studio Mac/)).toBeInTheDocument();
    saved.unmount();

    mockApi(routes(null));
    renderLive("/alerts/401");
    const generic = (await screen.findByText("Device context at first alert")).parentElement!;
    expect(generic.querySelector("img")).toBeNull();
    expect(generic.querySelector("svg.device-art")).toBeInTheDocument();
  });
});
