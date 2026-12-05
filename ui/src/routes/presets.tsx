import { LayersIcon } from "lucide-react";
import type { NavEntry } from "@/nav/types";
import { PRESET_TAB, type PresetsTab } from "@/features/presets/preset-link";
import { page } from "./route";

const TABS = new Set<string>(Object.values(PRESET_TAB));

/** Presets (#12): every preset the release ships, by kind, with what each sets and what names it. */
export const routes = [page("/presets", () => import("@/features/presets/presets-page"), "PresetsPage", (s): { tab?: PresetsTab } => ({ tab: typeof s.tab === "string" && TABS.has(s.tab) ? (s.tab as PresetsTab) : undefined }))];

export const nav: NavEntry[] = [{ group: "system", order: 17, to: "/presets", label: "Presets", icon: LayersIcon }];
