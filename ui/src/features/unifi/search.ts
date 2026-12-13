import { searchText } from "@/lib/time-range";

export function parseInventorySearch(s: Record<string, unknown>): { edge?: string; record?: string; q?: string } {
  const edge = searchText(s.edge, 128);
  return { edge: edge === "all" ? undefined : edge, record: searchText(s.record, 2048), q: searchText(s.q, 128) };
}

/** Site and edge IDs scope the object. Names can repeat, even within a site. */
export function inventoryKey(...parts: string[]): string {
  return parts.map(encodeURIComponent).join("/");
}
