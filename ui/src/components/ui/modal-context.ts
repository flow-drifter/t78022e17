import { createContext } from "react";

// A popup inside a Radix modal must participate in its focus trap and Escape handling.
export const InModal = createContext(false);
