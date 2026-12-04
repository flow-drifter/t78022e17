import { navEntries } from "@/routes";
import { NAV_GROUPS, type NavEntry } from "@/nav/types";

export type { NavCount, NavEntry } from "@/nav/types";

export interface NavGroup {
  id: string;
  /** The group's heading; none for the Overview item, which stands alone. */
  label: string | null;
  items: NavEntry[];
}

/** The sidebar (DESIGN §2): the areas' items in their groups, ordered within each. */
export function navGroups(entries: NavEntry[] = navEntries): NavGroup[] {
  return NAV_GROUPS.map((g) => ({
    id: g.id,
    label: g.label,
    items: entries.filter((e) => e.group === g.id).sort((a, b) => a.order - b.order),
  })).filter((g) => g.items.length > 0);
}

export const NAV: NavGroup[] = navGroups();

const under = (path: string, prefix: string) => (prefix.endsWith("/") ? path.startsWith(prefix) : path === prefix || path.startsWith(`${prefix}/`));

/**
 * The sidebar item a path is in: one that owns it (a create page, an object reached from the
 * item's collection), else its own page or one beneath it. The longest match wins.
 */
export function navItemFor(path: string, entries: NavEntry[] = navEntries): string | null {
  let best: { to: string; length: number } | null = null;
  for (const e of entries) {
    const prefixes = [...(e.owns ?? []), ...(e.to === "/" ? [] : [e.to])];
    for (const p of prefixes) if (under(path, p) && (!best || p.length > best.length)) best = { to: e.to, length: p.length };
    if (e.to === "/" && path === "/" && !best) best = { to: "/", length: 1 };
  }
  return best?.to ?? null;
}
