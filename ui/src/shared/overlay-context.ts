import { createContext, useContext } from "react";

export const ShellOverlayContext = createContext<boolean>(true);

export function useShellOverlay(): boolean {
  return useContext(ShellOverlayContext);
}

/**
 * Set while a notice in the same column says that Core can't be reached: the notes below it then
 * don't repeat it. A dialog covers that notice, so its content starts again without one.
 */
export const UnreachableShown = createContext(false);

/** Where a full page shows the buttons of its changed forms: across its bottom, outside what scrolls. */
export const SaveDock = createContext<HTMLElement | null>(null);

/** Where a list page shows the buttons that add a record: in the page's heading, beside its title. */
export const HeadingActions = createContext<HTMLElement | null>(null);

/** Where a list page shows its Filter button: at the end of the page's heading. */
export const HeadingTools = createContext<HTMLElement | null>(null);
