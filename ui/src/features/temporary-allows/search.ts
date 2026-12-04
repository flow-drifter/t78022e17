// `/temporary-allows` URL state: the edge whose allows are shown (every edge without it).
import { searchText } from "@/lib/time-range";

export interface AllowsSearch {
  edge?: string;
  /** One allow to point at: its id on its edge (with `edge`). */
  allow?: string;
}

export function parseAllowsSearch(s: Record<string, unknown>): AllowsSearch {
  return { edge: searchText(s.edge, 128), allow: searchText(s.allow, 128) };
}
