import * as React from "react";

/** What a row's button does: `up`, `down`, `remove`, or a name of the list's own (`enforce`). */
export const LIST_ACTION = "data-list-action";
const LIST_ROW = "data-list-row";

/** The move buttons' actions: when one cannot be used (the row is at the list's end), the other keeps the focus on the row. */
const OTHER: Record<string, string> = { up: "down", down: "up" };

/**
 * Keeps the keyboard focus inside a list whose rows are moved and removed by their own buttons
 * (DESIGN §8). A button that moves its row or takes it out of the list loses the focus with the
 * change: the row's element is moved or removed, or the button becomes disabled at the list's
 * end, and the next key press would start from the top of the page.
 *
 * Each row spreads `row(id)` on its element and marks its buttons with `data-list-action`. After
 * a change of the list:
 *
 * - the row is still listed (it moved): the focus stays on the same button, or, when that one is
 *   now disabled, on the row's other move button, so repeated moves from the keyboard keep going;
 * - the row is gone (removed, or moved to another list by an action of the list's own): the focus
 *   goes to the same button of the next row, else of the previous one, else to `fallback` (the
 *   list's add control).
 *
 * Only a focus that was on a row's button and went nowhere is moved: one the reader put somewhere
 * else stays there. A list inside a row keeps its own focus: a row's buttons are the ones whose
 * nearest row it is.
 */
export function useListFocus(ids: readonly string[], fallback: () => HTMLElement | null | undefined) {
  const rows = React.useRef(new Map<string, HTMLElement>());
  const held = React.useRef<{ id: string; action: string } | null>(null);
  const before = React.useRef(ids);
  React.useEffect(() => {
    const prev = before.current;
    before.current = ids;
    const h = held.current;
    if (!h) return;
    const button = (id: string, action: string): HTMLButtonElement | null => {
      const el = rows.current.get(id);
      for (const b of el?.querySelectorAll<HTMLButtonElement>(`button[${LIST_ACTION}]`) ?? []) if (b.getAttribute(LIST_ACTION) === action && b.closest(`[${LIST_ROW}]`) === el) return b;
      return null;
    };
    const usable = (b: HTMLButtonElement | null) => (b && !b.disabled ? b : null);
    const active = document.activeElement;
    const nowhere = !active || active === document.body || !active.isConnected;
    if (ids.includes(h.id)) {
      const own = button(h.id, h.action);
      // Still on its button, and the button still works: nothing to do.
      if (own && !own.disabled && active === own) return;
      // The reader put the focus somewhere else.
      if (!nowhere && active !== own) return;
      const to = usable(own) ?? usable(button(h.id, OTHER[h.action] ?? "")) ?? usable(button(h.id, "remove"));
      if (!to) return;
      held.current = { id: h.id, action: to.getAttribute(LIST_ACTION) ?? h.action };
      to.focus();
      return;
    }
    held.current = null;
    if (!nowhere) return;
    const at = prev.indexOf(h.id);
    const neighbour = at < 0 ? undefined : (prev.slice(at + 1).find((id) => ids.includes(id)) ?? prev.slice(0, at).reverse().find((id) => ids.includes(id)));
    const to = neighbour === undefined ? null : (usable(button(neighbour, h.action)) ?? usable(button(neighbour, "remove")));
    if (to && neighbour !== undefined) {
      held.current = { id: neighbour, action: to.getAttribute(LIST_ACTION) ?? h.action };
      to.focus();
    } else fallback()?.focus();
  });
  /** For a row's element: registers it, and notes which of its buttons holds the focus. */
  const row = (id: string) => ({
    [LIST_ROW]: "",
    ref: (el: HTMLElement | null) => {
      if (el) rows.current.set(id, el);
      else rows.current.delete(id);
    },
    onFocus: (e: React.FocusEvent) => {
      const b = (e.target as HTMLElement).closest(`button[${LIST_ACTION}]`);
      // A button of a list inside this row is that list's.
      held.current = b && b.closest(`[${LIST_ROW}]`) === e.currentTarget ? { id, action: b.getAttribute(LIST_ACTION) ?? "" } : null;
    },
    // The focus went to something else. With no target it went nowhere (the row was moved or
    // removed, or the window lost the focus): the row is kept, for the change that follows.
    onBlur: (e: React.FocusEvent) => {
      if (e.relatedTarget) held.current = null;
    },
  });
  return { row };
}
