import { MonitorSmartphoneIcon, RouterIcon } from "lucide-react";
import { parseDeviceSearch } from "@/features/devices/search";
import { parseInventorySearch } from "@/features/unifi/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Devices: the UniFi clients and devices with their profiles, and what the query log saw. */
export const routes = [
  page("/client-devices", () => import("@/features/unifi/inventory"), "ClientsPage", parseInventorySearch),
  page("/unifi-devices", () => import("@/features/unifi/inventory"), "InfrastructurePage", parseInventorySearch),
  // One reported device: the edge whose controller reported it, then the controller's ID of it.
  page("/client-devices/$edgeId/$id", () => import("@/features/unifi/inventory"), "ClientsPage", parseInventorySearch),
  page("/unifi-devices/$edgeId/$id", () => import("@/features/unifi/inventory"), "InfrastructurePage", parseInventorySearch),
  page("/devices", () => import("@/features/devices/devices-page"), "DevicesPage"),
  // A device's key is its MAC or its address: one path segment, dots and
  // colons included (core serves the UI document for any path outside assets/).
  page("/devices/$deviceKey", () => import("@/features/devices/device-page"), "DevicePage", parseDeviceSearch),
  page("/profiles/$profileId/devices", () => import("@/features/devices/profile-devices-page"), "ProfileDevicesPage", parseDeviceSearch),
];

export const nav: NavEntry[] = [
  { group: "protect", order: 10, to: "/client-devices", label: "Client Devices", icon: MonitorSmartphoneIcon, owns: ["/devices", "/devices/"] },
  { group: "protect", order: 12, to: "/unifi-devices", label: "UniFi Devices", icon: RouterIcon },
];
