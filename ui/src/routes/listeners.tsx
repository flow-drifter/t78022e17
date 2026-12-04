import { CableIcon } from "lucide-react";
import { parseNewListenerSearch } from "@/features/listeners/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Listeners: the addresses and protocols edges answer on. */
export const routes = [
  page("/listeners", () => import("@/features/listeners/listeners-page"), "ListenersPage"),
  page("/listeners/$listenerId", () => import("@/features/listeners/listener-page"), "ListenerPage"),
  page("/new/listener", () => import("@/features/listeners/listener-page"), "NewListenerPage", parseNewListenerSearch),
];

export const nav: NavEntry[] = [{ group: "network", order: 20, to: "/listeners", label: "Listeners", icon: CableIcon, owns: ["/new/listener"] }];
