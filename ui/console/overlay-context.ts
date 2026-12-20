import { createContext, useContext } from "react";

export const ShellOverlayContext = createContext<boolean>(true);

export function useShellOverlay(): boolean {
  return useContext(ShellOverlayContext);
}
