import { RouterIcon } from "lucide-react";
import { parseEdgeSearch, parseEdgesSearch, parseNewEdgeSearch } from "@/features/edges/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Edges: where filtering is enforced. */
export const routes = [
  page("/edges", () => import("@/features/edges/edges-page"), "EdgesPage", parseEdgesSearch),
  // The old page's tabs (`?tab=system`, `events`, `config`, `listeners`) are read as the new ones.
  page("/edges/$edgeId", () => import("@/features/edges/edge-page"), "EdgePage", parseEdgeSearch),
  page("/new/edge", () => import("@/features/edges/new-edge-page"), "NewEdgePage", parseNewEdgeSearch),
];

export const nav: NavEntry[] = [{ group: "network", order: 10, to: "/edges", label: "Edges", icon: RouterIcon, owns: ["/new/edge"] }];
