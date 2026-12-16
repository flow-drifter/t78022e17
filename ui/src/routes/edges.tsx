import { createRoute, lazyRouteComponent, redirect } from "@tanstack/react-router";
import { gateways, reportQuery } from "@/features/unifi/reports";
import { parseEdgeSearch, parseEdgesSearch, parseNewEdgeSearch } from "@/features/edges/search";
import { page, rootRoute } from "./route";

/** Edges: where filtering is enforced. */
export const routes = [
  page("/edges", () => import("@/features/edges/edges-page"), "EdgesPage", parseEdgesSearch),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/edges/$edgeId",
    validateSearch: parseEdgeSearch,
    component: lazyRouteComponent(() => import("@/features/edges/edge-page"), "EdgePage"),
    beforeLoad: async ({ context, params: { edgeId }, search, cause }) => {
      // Resolve on entry only. A first controller read must not interrupt an open settings form.
      if (cause === "stay") return;
      const reports = await context.queryClient.query({ ...reportQuery(true, edgeId), retry: false }).catch(() => []);
      const id = gateways(reports).get(edgeId)?.id;
      if (id) redirect({ to: "/unifi-devices/$edgeId/$id", params: { edgeId, id }, search, replace: true, throw: true });
    },
  }),
  page("/new/edge", () => import("@/features/edges/new-edge-page"), "NewEdgePage", parseNewEdgeSearch),
];
