import { WaypointsIcon } from "lucide-react";
import type { NavEntry } from "@/nav/types";
import { parseInventorySearch } from "@/features/unifi/search";
import { page } from "./route";

/** Network assignments are scoped to an edge and site. */
export const routes = [
  page("/networks", () => import("@/features/unifi/networks"), "SiteNetworksPage", parseInventorySearch),
  page("/networks/controller", () => import("@/features/unifi/controller"), "ControllerPage"),
  page("/network-lists", () => import("@/features/networks/networks-page"), "NetworksPage"),
  page("/networks/$networkId", () => import("@/features/networks/network-page"), "NetworkPage"),
  page("/new/network", () => import("@/features/networks/network-page"), "NewNetworkPage"),
];

export const nav: NavEntry[] = [{ group: "protect", order: 15, to: "/networks", label: "Networks", icon: WaypointsIcon }];
