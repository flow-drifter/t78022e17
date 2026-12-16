import { RadarIcon } from "lucide-react";
import { parseLookupProviderSearch } from "@/features/lists/search";
import { parseNewFromPresetSearch, parsePresetsSearch } from "@/features/presets/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Lookup providers: external reputation services asked about names. */
export const routes = [
  page("/lookup-providers", () => import("@/features/lookup-providers/providers-page"), "LookupProvidersPage", parsePresetsSearch),
  // Creation never shares a path position with an id: `/lookup-providers/new` is the provider named "new".
  page("/new/lookup-provider", () => import("@/features/lookup-providers/provider-page"), "NewLookupProviderPage", parseNewFromPresetSearch),
  // The tab, and the range and edge of the Activity tab.
  page("/lookup-providers/$providerId", () => import("@/features/lookup-providers/provider-page"), "LookupProviderPage", parseLookupProviderSearch),
];

export const nav: NavEntry[] = [{ group: "lists", order: 50, to: "/lookup-providers", label: "Lookup providers", icon: RadarIcon, owns: ["/new/lookup-provider"] }];
