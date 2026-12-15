import { WaypointsIcon } from "lucide-react";
import type { NavEntry } from "@/nav/types";
import { parseInventorySearch } from "@/features/unifi/search";
import { page } from "./route";

/** Network assignments are scoped to an edge, which reads its own controller (edge page, UniFi tab). */
export const routes = [
  page("/networks", () => import("@/features/unifi/networks"), "SiteNetworksPage", parseInventorySearch),
];

export const nav: NavEntry[] = [{ group: "protect", order: 8, to: "/networks", label: "Networks", icon: WaypointsIcon }];
