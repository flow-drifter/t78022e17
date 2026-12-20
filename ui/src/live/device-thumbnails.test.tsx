// Cached UniFi thumbnails on current inventory rows and on saved alert device context (#1388).
import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { mockApi } from "@/test/mock-api";
import { makeClient, makeClientRoutes, makeDevice, renderLive } from "./clients-test-fixtures";

const ICONS = "/api/ui/v1/unifi/icons/";
const CLIENT_HASH = "1".repeat(64);
const DEVICE_HASH = "2".repeat(64);
const SAVED_HASH = "3".repeat(64);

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
