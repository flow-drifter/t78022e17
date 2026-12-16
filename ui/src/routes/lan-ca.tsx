import { ShieldCheckIcon } from "lucide-react";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** LAN CA: the root that signs the edges' certificates and core's web certificate, and its zones. */
export const routes = [page("/lan-ca", () => import("@/features/lan-ca/lan-ca-page"), "LanCaPage")];

export const nav: NavEntry[] = [{ group: "network", order: 50, to: "/lan-ca", label: "LAN CA", icon: ShieldCheckIcon }];
