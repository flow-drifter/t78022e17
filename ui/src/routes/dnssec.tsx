import { KeyRoundIcon } from "lucide-react";
import { parseDnssecSearch } from "@/features/dnssec/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** DNSSEC audit: what validation found. */
export const routes = [
  page("/dnssec", () => import("@/features/dnssec/dnssec-page"), "DnssecPage", parseDnssecSearch),
];

export const nav: NavEntry[] = [{ group: "network", order: 40, to: "/dnssec", label: "DNSSEC audit", icon: KeyRoundIcon }];
