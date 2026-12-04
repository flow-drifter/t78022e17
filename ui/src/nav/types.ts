import type { LinkProps } from "@tanstack/react-router";
import type { LucideIcon } from "lucide-react";

/** The sidebar's groups, in order (DESIGN §2). A group with no heading stands alone. */
export const NAV_GROUPS = [
  { id: "overview", label: null },
  { id: "investigate", label: "Investigate" },
  { id: "protect", label: "Protect" },
  { id: "lists", label: "Lists and lookups" },
  { id: "network", label: "Network" },
  { id: "system", label: "System" },
] as const;

export type NavGroupId = (typeof NAV_GROUPS)[number]["id"];

/**
 * A figure on a sidebar item: only things that need action (DESIGN §2). `n` is null when the
 * figure could not be read, which the sidebar shows as "?" and never as nothing (#130).
 */
export interface NavCount {
  n: number | null;
  /** What the figure counts, for a screen reader: "3 open alerts". */
  label: string;
}

/**
 * A sidebar item, declared by the area that owns the page in its `routes/<area>.tsx`. The shell
 * reads these and is not edited when an area adds, renames or moves a page.
 */
export interface NavEntry {
  group: NavGroupId;
  /** Position within the group, lowest first. Leave gaps (10, 20, …). */
  order: number;
  to: LinkProps["to"] & string;
  label: string;
  icon: LucideIcon;
  /**
   * Paths outside `to` whose pages belong to this item (a create page under `/new/…`, an object
   * reached from this collection). A prefix ending in "/" owns everything beneath it.
   */
  owns?: string[];
  /** A hook that gives the item's figure. Called on every render of the sidebar item. */
  useCount?: () => NavCount | null;
}
