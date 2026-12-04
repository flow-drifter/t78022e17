import type { EdgeStatusView } from "@/api/types";

// An edge's network interfaces as the edge reports them (`EdgeStatusView.interfaces`, #125, #7,
// API-NEEDS A-13). This module is the one place that reads the inventory, for the pickers, the
// edge page's list and the addresses offered for a listener's bind.
// Whether a listener fits an edge is not decided from it here: core checks a draft against the
// same report (`POST /listener-checks`, features/listeners/checks.ts).

export interface EdgeInterface {
  name: string;
  /** Administratively up. Null: the edge did not say. */
  up: boolean | null;
  /** Up with a carrier: traffic can pass. Null: the edge did not say. */
  carrier: boolean | null;
  /** bridge, vlan, ethernet, …; null when the edge did not say. */
  kind: string | null;
  mac: string | null;
  addresses: string[];
}

/** When a report was in force, and what it lists. */
interface Report {
  /**
   * When core last heard from the edge with this report in force: about now while it hears from
   * the edge, its last word otherwise.
   */
  reportedAt: string | null;
  /** Since when the edge has seen its interfaces as listed (its clock). */
  since: string | null;
  items: EdgeInterface[];
  /** It has more interfaces or addresses than the report carries: what is not listed is not known to be missing. */
  truncated: boolean;
}

export type Inventory =
  /**
   * The edge reported its interfaces. `ok`: core hears from it, so this is what it sees now.
   * `stale`: core has not heard from it for a while (it is offline, or core restarted and it has
   * not come back), so this is its last report; it may list nothing.
   */
  | ({ state: "ok" | "stale" } & Report)
  /** The edge has not reported its interfaces yet. */
  | { state: "never" }
  /**
   * The edge says it cannot list its interfaces now. `items` are its last read before that, if
   * core kept one: they are shown as such, never offered or checked against.
   */
  | ({ state: "unavailable" } & Partial<Report>)
  /** The edge's status was not read, or holds no inventory in this shape. */
  | { state: "unread" };

const text = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

function itemsOf(raw: unknown): EdgeInterface[] {
  const items: EdgeInterface[] = [];
  for (const it of Array.isArray(raw) ? (raw as unknown[]) : []) {
    const i = (it ?? {}) as Record<string, unknown>;
    const name = text(i.name);
    if (!name) continue;
    items.push({
      name,
      up: typeof i.up === "boolean" ? i.up : null,
      carrier: typeof i.carrier === "boolean" ? i.carrier : null,
      kind: text(i.kind),
      mac: text(i.mac),
      addresses: Array.isArray(i.addresses) ? i.addresses.filter((a): a is string => typeof a === "string") : [],
    });
  }
  return items;
}

/** The inventory in an edge's status, read defensively: anything not in core's shape is "unread". */
export function inventoryOf(status: EdgeStatusView | undefined): Inventory {
  const raw = (status as { interfaces?: unknown } | undefined)?.interfaces;
  if (raw === null || typeof raw !== "object") return { state: "unread" };
  const r = raw as { state?: unknown; reported_at?: unknown; since?: unknown; items?: unknown; truncated?: unknown };
  if (r.state === "never") return { state: "never" };
  const report = { reportedAt: text(r.reported_at), since: text(r.since), items: itemsOf(r.items), truncated: r.truncated === true };
  if (r.state === "unavailable") return { state: "unavailable", ...report };
  if ((r.state !== "ok" && r.state !== "stale") || !Array.isArray(r.items)) return { state: "unread" };
  return { state: r.state, ...report };
}

/** Whether an inventory lists interfaces to choose from and check against. */
export const hasInventory = (inv: Inventory): inv is Extract<Inventory, { items: EdgeInterface[] }> => inv.state === "ok" || inv.state === "stale";

/**
 * An interface's link in words: up with a carrier (traffic can pass), up without one (no cable or
 * peer), or administratively down. Of an offline edge's report it is what the edge last saw.
 */
export function linkWords(it: Pick<EdgeInterface, "up" | "carrier">): { tone: "ok" | "attention" | "neutral"; word: string } {
  if (it.up === false) return { tone: "neutral", word: "Down" };
  if (it.up === true && it.carrier === true) return { tone: "ok", word: "Up" };
  if (it.up === true && it.carrier === false) return { tone: "attention", word: "Up, no carrier" };
  // Up, and the edge did not say whether it has a carrier.
  if (it.up === true) return { tone: "neutral", word: "Up" };
  return { tone: "neutral", word: "State not reported" };
}

/** Linux's rule for an interface name, as core checks it: 1 to 15 visible characters, no slash or colon. */
export function isInterfaceName(s: string): boolean {
  return s.length >= 1 && s.length <= 15 && /^[\x21-\x7e]+$/.test(s) && !/[/:]/.test(s);
}

/** A reported address (`192.168.1.1/24`) without its prefix length. */
export const addressOnly = (a: string): string => a.replace(/\/\d+$/, "");
