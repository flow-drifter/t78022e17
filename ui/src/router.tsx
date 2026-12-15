import { createRouter, type RouterHistory } from "@tanstack/react-router";
import type { QueryClient } from "@tanstack/react-query";
import { AppShell } from "@/components/layout/app-shell";
import { PageError, PagePending } from "@/components/layout/route-states";
import { NotFoundPage } from "@/pages/not-found";
import { routes } from "@/routes";
import { rootRoute } from "@/routes/route";

// The route tree is assembled here and nowhere else; each area declares its own routes in
// `routes/<area>.tsx` (DESIGN §5, §10), so areas change in parallel without touching this file.
rootRoute.update({ component: () => <AppShell />, notFoundComponent: NotFoundPage });

export const routeTree = rootRoute.addChildren(routes);

export function createAppRouter(queryClient: QueryClient, history?: RouterHistory) {
  return createRouter({
    routeTree,
    context: { queryClient },
    history,
    defaultPreload: "intent",
    scrollRestoration: true,
    // A page that fails to load or render says so inside the shell, with a way on (DESIGN §3).
    defaultErrorComponent: PageError,
    defaultPendingComponent: PagePending,
    defaultPendingMs: 300,
    // MACs and IPv6 addresses in a path read as typed (`/client-devices/e-home/02:00:00:00:00:14`).
    pathParamsAllowedCharacters: [":"],
  });
}

// Every `Link`, `navigate` and `useSearch` is checked against the routes above.
declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
