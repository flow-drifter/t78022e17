import { GaugeIcon } from "lucide-react";
import { parseInvestigationSearch } from "@/lib/time-range";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Overview: does anything need a person, and is the network protected right now? */
export const routes = [page("/", () => import("@/features/overview/overview-page"), "OverviewPage", parseInvestigationSearch)];

export const nav: NavEntry[] = [{ group: "overview", order: 10, to: "/", label: "Overview", icon: GaugeIcon }];
