import { BadgeCheckIcon } from "lucide-react";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Trust stores: the certificate authorities upstreams, providers and HTTPS proxies trust, beside the public ones or in their place. */
export const routes = [
  page("/trust-stores", () => import("@/features/trust-stores/trust-stores-page"), "TrustStoresPage"),
  page("/trust-stores/$storeId", () => import("@/features/trust-stores/trust-store-page"), "TrustStorePage"),
  page("/new/trust-store", () => import("@/features/trust-stores/trust-store-page"), "NewTrustStorePage"),
];

export const nav: NavEntry[] = [{ group: "network", order: 35, to: "/trust-stores", label: "Trust stores", icon: BadgeCheckIcon, owns: ["/new/trust-store"] }];
