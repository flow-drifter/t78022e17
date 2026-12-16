import { parseEdgeSearch } from "@/features/edges/search";
import { MonitorSmartphoneIcon, RouterIcon } from "lucide-react";
import { parseDeviceSearch, parseDeviceTab } from "@/features/devices/search";
import { parseInventorySearch } from "@/features/unifi/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

function infrastructureSearch(s: Record<string, unknown>): ReturnType<typeof parseInventorySearch> & { edgesOnly?: boolean } {
  return { ...parseInventorySearch(s), edgesOnly: s.edgesOnly === true || undefined };
}

/** Devices: the UniFi clients and devices with their profiles, and what the query log saw. */
export const routes = [
  page("/client-devices", () => import("@/features/unifi/inventory"), "ClientsPage", parseInventorySearch),
  page("/unifi-devices", () => import("@/features/unifi/inventory"), "InfrastructurePage", infrastructureSearch),
  // One reported device: the edge whose controller reported it, then the controller's ID of it.
  page("/client-devices/$edgeId/$id", () => import("@/features/unifi/inventory"), "ClientsPage", s => ({ ...parseDeviceSearch(s), ...parseInventorySearch(s), ...parseDeviceTab(s) })),
  page("/unifi-devices/$edgeId/$id", () => import("@/features/unifi/inventory"), "InfrastructurePage", s => ({ ...infrastructureSearch(s), ...parseEdgeSearch(s) })),
  page("/devices", () => import("@/features/devices/devices-page"), "DevicesPage"),
  // A record names a device by the controller's ID alone: this opens its page in one of the two lists.
  page("/devices/$id", () => import("@/features/devices/device-page"), "DevicePage", parseDeviceSearch),
  page("/profiles/$profileId/devices", () => import("@/features/devices/profile-devices-page"), "ProfileDevicesPage", parseDeviceSearch),
];

export const nav: NavEntry[] = [
  { group: "protect", order: 10, to: "/client-devices", label: "Client Devices", icon: MonitorSmartphoneIcon, owns: ["/devices", "/devices/"] },
  { group: "protect", order: 12, to: "/unifi-devices", label: "UniFi Devices", icon: RouterIcon, owns: ["/edges", "/edges/", "/new/edge"] },
];
