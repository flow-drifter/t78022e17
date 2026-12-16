import { searchText } from "@/lib/time-range";

export function parseInventorySearch(s: Record<string, unknown>): { q?: string } {
  return { q: searchText(s.q, 128) };
}

/** Site and edge IDs scope the object. Names can repeat, even within a site. */
export function inventoryKey(...parts: string[]): string {
  return parts.map(encodeURIComponent).join("/");
}
