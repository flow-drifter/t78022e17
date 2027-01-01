import { createContext, useContext } from "react";
import type { PanelRoute } from "../../console/primitives";
import type { LinkProps, PanelKind } from "../../console/routes";

/** The panels of the page that have an address of their own, such as `/feeds/new`. */
export interface CreateRoutes {
  /** The one that is open. */
  kind: PanelKind | undefined;
  link: (kind: PanelKind) => LinkProps;
  close: () => void;
}

export const CreateRouteContext = createContext<CreateRoutes | null>(null);

/** Opens and closes a page's panel by its address, so that Back, reload and a shared link work. */
export function useCreateRoute(kind: PanelKind = "New"): PanelRoute {
  const routes = useContext(CreateRouteContext);
  if (!routes) throw new Error("No page around this panel");
  return { open: routes.kind === kind, link: routes.link(kind), close: routes.close };
}
