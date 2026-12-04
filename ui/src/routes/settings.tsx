import { SettingsIcon } from "lucide-react";
import { parseTabSearch } from "@/lib/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Settings of Picket itself. */
export const routes = [
  page("/settings", () => import("@/features/settings/settings-page"), "SettingsPage", parseTabSearch),
];

export const nav: NavEntry[] = [{ group: "system", order: 30, to: "/settings", label: "Settings", icon: SettingsIcon }];
