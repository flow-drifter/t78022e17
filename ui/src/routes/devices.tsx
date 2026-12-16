import { parseEdgeSearch } from "@/features/edges/search";
import { MonitorSmartphoneIcon, RouterIcon } from "lucide-react";
import { parseDeviceSearch, parseDeviceTab } from "@/features/devices/search";
import { parseInventorySearch } from "@/features/unifi/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

function infrastructureSearch(s: Record<string, unknown>): ReturnType<typeof parseInventorySearch> & { edgesOnly?: boolean } {
  return { ...parseInventorySearch(s), edgesOnly: s.edgesOnly === true || undefined };
}

/** A client's page: its tab, the range of its activity, and the search to go back to. Its edge is the device's own. */
function clientSearch(s: Record<string, unknown>) {
  const { edge: _edge, ...range } = parseDeviceSearch(s);
  return { ...range, ...parseInventorySearch(s), ...parseDeviceTab(s) };
}

/** Devices: the UniFi clients and devices, with their profiles and what each asked for. */
export const routes = [
  page("/client-devices", () => import("@/features/unifi/inventory"), "ClientsPage", parseInventorySearch),
  page("/unifi-devices", () => import("@/features/unifi/inventory"), "InfrastructurePage", infrastructureSearch),
  // One reported device, by the controller's ID of it.
  page("/client-devices/$id", () => import("@/features/unifi/inventory"), "ClientsPage", clientSearch),
  page("/unifi-devices/$id", () => import("@/features/unifi/inventory"), "InfrastructurePage", s => ({ ...infrastructureSearch(s), ...parseEdgeSearch(s) })),
  // A record does not say which of the two lists has its device: this opens the device's page there.
  page("/devices/$id", () => import("@/features/devices/device-page"), "DevicePage", parseDeviceSearch),
];

export const nav: NavEntry[] = [
  { group: "protect", order: 10, to: "/client-devices", label: "Client Devices", icon: MonitorSmartphoneIcon, owns: ["/devices/"] },
  { group: "protect", order: 12, to: "/unifi-devices", label: "UniFi Devices", icon: RouterIcon, owns: ["/edges", "/edges/", "/new/edge"] },
];
