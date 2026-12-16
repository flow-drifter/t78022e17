import { NetworkIcon } from "lucide-react";
import { parseNewFromPresetSearch, parsePresetsSearch } from "@/features/presets/search";
import type { NavEntry } from "@/nav/types";
import { moved, page } from "./route";

/** Upstreams: how answers are resolved. Upstream groups, single upstreams and forward zones. */
export const routes = [
  page("/upstreams", () => import("@/features/upstreams/upstreams-page"), "UpstreamsPage", parsePresetsSearch),
  page("/upstreams/$upstreamId", () => import("@/features/upstreams/upstream-page"), "UpstreamPage"),
  page("/new/upstream", () => import("@/features/upstreams/upstream-page"), "NewUpstreamPage", parseNewFromPresetSearch),
  page("/upstream-groups/$groupId", () => import("@/features/upstreams/group-page"), "UpstreamGroupPage"),
  page("/new/upstream-group", () => import("@/features/upstreams/group-page"), "NewUpstreamGroupPage", parseNewFromPresetSearch),
  page("/forward-zones/$zoneId", () => import("@/features/upstreams/zone-page"), "ForwardZonePage"),
  page("/new/forward-zone", () => import("@/features/upstreams/zone-page"), "NewForwardZonePage"),
  // The three collections share one page. (`/upstreams?tab=groups` of the old page lands there too.)
  moved("/upstream-groups", () => ({ to: "/upstreams", search: {} })),
  moved("/forward-zones", () => ({ to: "/upstreams", search: {} })),
];

export const nav: NavEntry[] = [
  { group: "network", order: 30, to: "/upstreams", label: "Upstreams", icon: NetworkIcon, owns: ["/upstream-groups", "/forward-zones", "/new/upstream", "/new/upstream-group", "/new/forward-zone"] },
];
