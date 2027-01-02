import { useRef, type MouseEvent } from "react";

const CONTROLS = "a, button, input, select, textarea, label, summary, [role=button]";
/** How far the mouse moves in a click that isn't a drag. */
const STILL_PX = 4;

/** The link of the list row that an event is on, unless it is on another control in the row. */
function linkAt(target: EventTarget): HTMLAnchorElement | null {
  if (!(target instanceof Element)) return null;
  const link = target.closest(".grid tbody tr")?.querySelector<HTMLAnchorElement>(":scope > td:first-child > a[href]") ?? null;
  const control = target.closest(CONTROLS);
  return !control || control.contains(link) ? link : null;
}

/**
 * Lets the text of lists and panels be selected, although the whole row opens: dragging over a link
 * selects its text instead of moving the link, and a click that ends a selection opens nothing.
 */
export function useRowLinks() {
  const following = useRef(false);
  const pressed = useRef({ x: 0, y: 0 });

  /** Clicks the row's link as if it was clicked itself, with the keys that were held. */
  function open(link: HTMLAnchorElement, held: Partial<MouseEventInit> = {}) {
    following.current = true;
    link.dispatchEvent(new window.MouseEvent("click", { bubbles: true, cancelable: true, detail: 1, ...held }));
    following.current = false;
  }

  /** Whether the click ended a selection. One that was there before stays when a link is clicked. */
  const selected = (event: MouseEvent) =>
    (event.detail > 1 || Math.hypot(event.clientX - pressed.current.x, event.clientY - pressed.current.y) > STILL_PX) &&
    Boolean(window.getSelection()?.toString());

  return {
    onMouseDownCapture(event: MouseEvent) {
      pressed.current = { x: event.clientX, y: event.clientY };
      if (!(event.target instanceof Element)) return;
      const link = event.target.closest("a");
      if (link?.closest(".workspace, .inspector")) link.draggable = false;
      // The middle button scrolls or pastes otherwise, and Firefox marks a cell with Ctrl.
      const newTab = event.button === 1 || event.ctrlKey || event.metaKey;
      if (newTab && !link && linkAt(event.target)) event.preventDefault();
    },
    onClickCapture(event: MouseEvent) {
      if (following.current || !(event.target instanceof Element)) return;
      const anchor = event.target.closest("a");
      const link = linkAt(event.target);
      if (!anchor && !link) return;
      const newTab = event.ctrlKey || event.metaKey;
      if (!newTab && event.detail > 0 && selected(event)) {
        event.preventDefault();
        event.stopPropagation();
        return;
      }
      // The browser follows the link itself.
      if (anchor || !link || event.shiftKey || event.altKey) return;
      open(link, { ctrlKey: event.ctrlKey, metaKey: event.metaKey });
    },
    onAuxClick(event: MouseEvent) {
      const link = linkAt(event.target);
      if (event.button !== 1 || !link || (event.target as Element).closest("a")) return;
      // Each system takes one of the two for a new tab.
      open(link, { ctrlKey: true, metaKey: true });
    },
  };
}
