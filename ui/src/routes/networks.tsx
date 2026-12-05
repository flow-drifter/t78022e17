import { WaypointsIcon } from "lucide-react";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Networks: named sets of addresses that profiles, edges and Settings refer to (decision record 0220). */
export const routes = [
  page("/networks", () => import("@/features/networks/networks-page"), "NetworksPage"),
  page("/networks/$networkId", () => import("@/features/networks/network-page"), "NetworkPage"),
  page("/new/network", () => import("@/features/networks/network-page"), "NewNetworkPage"),
];

export const nav: NavEntry[] = [{ group: "network", order: 25, to: "/networks", label: "Networks", icon: WaypointsIcon, owns: ["/new/network"] }];
