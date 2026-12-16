import { parseEdgeSearch, parseNewEdgeSearch } from "@/features/edges/search";
import { page } from "./route";

/** Adding an edge. One that is set up is managed on its gateway's page (routes/devices.tsx). */
export const routes = [
  page("/new/edge", () => import("@/features/edges/new-edge-page"), "NewEdgePage", parseNewEdgeSearch),
  page("/new/edge/$edgeId", () => import("@/features/edges/setup-page"), "EdgeSetupPage", parseEdgeSearch),
];
