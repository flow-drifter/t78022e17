import { TimerIcon } from "lucide-react";
import type { NavEntry } from "@/nav/types";
import { parseAllowsSearch } from "@/features/temporary-allows/search";
import { page } from "./route";

/** Temporary allows: who is allowed what, until when. */
export const routes = [
  page("/temporary-allows", () => import("@/features/temporary-allows/temporary-allows-page"), "TemporaryAllowsPage", parseAllowsSearch),
];

export const nav: NavEntry[] = [{ group: "investigate", order: 30, to: "/temporary-allows", label: "Temporary allows", icon: TimerIcon }];
