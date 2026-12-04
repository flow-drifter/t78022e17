import { createRootRouteWithContext, createRoute, lazyRouteComponent, redirect } from "@tanstack/react-router";
import type { QueryClient } from "@tanstack/react-query";

// The pieces every area's route module is built from (DESIGN §5, §10). An area declares its
// routes and sidebar items in `routes/<area>.tsx` with `page` and `moved`; `routes/index.ts`
// lists the areas and `router.tsx` assembles them. The root's shell and error pages are set in
// `router.tsx`, so this module stays free of the shell and the sidebar can read the areas.

export const rootRoute = createRootRouteWithContext<{ queryClient: QueryClient }>()();

type Search = Record<string, unknown>;

/**
 * A page at `path`, its module loaded when first visited. `validateSearch` reads the page's URL
 * state (range, scope, filters, tab, open record), so Back, reload and links restore it; its
 * result is the type `Link search={…}` and `useSearch` are checked against.
 */
export function page<const TPath extends string, TSearch extends object = Record<string, unknown>>(
  path: TPath,
  load: () => Promise<Record<string, unknown>>,
  name: string,
  validateSearch?: (s: Search) => TSearch,
) {
  return createRoute({
    getParentRoute: () => rootRoute,
    path,
    component: lazyRouteComponent(load as never, name as never),
    validateSearch: (validateSearch ?? (() => ({}))) as (s: Search) => TSearch,
  });
}

/**
 * An old path that now lives elsewhere: links and bookmarks keep working. `to` gets the old
 * path's parameters and search and gives the new location.
 */
export function moved<const TPath extends string>(path: TPath, to: (at: { params: Record<string, string>; search: Search }) => { to: string; params?: Record<string, string>; search?: Search }) {
  return createRoute({
    getParentRoute: () => rootRoute,
    path,
    beforeLoad: ({ params, search }) => {
      const target = to({ params, search });
      redirect({ to: target.to, params: target.params, search: target.search ?? search, replace: true, throw: true } as never);
    },
  });
}
