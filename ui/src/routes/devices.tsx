import { MonitorSmartphoneIcon } from "lucide-react";
import { parseDeviceSearch, parseDevicesSearch, parseNewClientSearch } from "@/features/devices/search";
import type { NavEntry } from "@/nav/types";
import { moved, page } from "./route";

/** Devices: who gets which protection? Seen devices and the client entries that name them. */
export const routes = [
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

export const nav: NavEntry[] = [{ group: "protect", order: 10, to: "/devices", label: "Devices", icon: MonitorSmartphoneIcon, owns: ["/clients/", "/new/client"] }];
