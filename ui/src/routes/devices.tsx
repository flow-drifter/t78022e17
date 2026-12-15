import { MonitorSmartphoneIcon, RouterIcon } from "lucide-react";
import { parseDeviceSearch, parseDevicesSearch, parseNewClientSearch } from "@/features/devices/search";
import { parseInventorySearch } from "@/features/unifi/search";
import type { NavEntry } from "@/nav/types";
import { moved, page } from "./route";

/** Devices: who gets which protection? Seen devices and the client entries that name them. */
export const routes = [
  page("/client-devices", () => import("@/features/unifi/inventory"), "ClientsPage", parseInventorySearch),
  page("/unifi-devices", () => import("@/features/unifi/inventory"), "InfrastructurePage", parseInventorySearch),
  // One reported device: the edge whose controller reported it, then its MAC.
  page("/client-devices/$edgeId/$mac", () => import("@/features/unifi/inventory"), "ClientsPage", parseInventorySearch),
  page("/unifi-devices/$edgeId/$mac", () => import("@/features/unifi/inventory"), "InfrastructurePage", parseInventorySearch),
  page("/devices", () => import("@/features/devices/devices-page"), "DevicesPage", parseDevicesSearch),
  // A device's key is its client's name, its MAC or its address: one path segment, dots and
  // colons included (core serves the UI document for any path outside assets/).
  page("/devices/$deviceKey", () => import("@/features/devices/device-page"), "DevicePage", parseDeviceSearch),
  page("/clients/$clientName", () => import("@/features/devices/client-page"), "ClientPage"),
  page("/new/client", () => import("@/features/devices/client-page"), "NewClientPage", parseNewClientSearch),
  page("/profiles/$profileId/devices", () => import("@/features/devices/profile-devices-page"), "ProfileDevicesPage", parseDeviceSearch),
  // The old collection address. (The old `/clients/device` and `/clients/profile/…` are not kept:
  // a static segment there would hide the clients named "device" and "profile".)
  moved("/clients", () => ({ to: "/devices" })),
];

export const nav: NavEntry[] = [
  { group: "protect", order: 10, to: "/client-devices", label: "Client Devices", icon: MonitorSmartphoneIcon, owns: ["/devices", "/devices/", "/clients/", "/new/client"] },
  { group: "protect", order: 12, to: "/unifi-devices", label: "UniFi Devices", icon: RouterIcon },
];
