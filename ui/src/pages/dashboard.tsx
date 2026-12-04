import { useNavigate, useSearch } from "@tanstack/react-router";
import { allowedWindows, clampWindow, useWindowBound } from "@/components/common/window-picker";
import type { Window } from "@/api/types";
import type { WindowSearch } from "@/lib/search";

/**
 * The window and edge of a page that has not moved to the investigation model yet
 * (components/patterns/investigation.tsx). Overview, which this file once held, is
 * features/overview; this hook goes when the last page using it is rebuilt.
 */
export function useWindowState(kind: "dashboard" | "metrics" = "dashboard") {
  const search: WindowSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const allowed = allowedWindows(useWindowBound(kind));
  const window = clampWindow(search.window ?? "24h", allowed);
  const edge = search.edge ?? "all";
  const set = (patch: WindowSearch) =>
    void navigate({ to: ".", search: (prev: Record<string, unknown>) => ({ ...prev, ...patch }), replace: true });
  return { window, edge, allowed, setWindow: (w: Window) => set({ window: w }), setEdge: (e: string) => set({ edge: e }) };
}
