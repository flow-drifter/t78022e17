import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

/** The type scale of the design system (index.css `--text-*`; DESIGN §7). */
export const TEXT_SIZES = ["title", "section", "body", "small", "caption"] as const;

// The type-scale classes are font sizes: without this, `text-body text-muted-foreground` would
// be read as two colours and the size dropped.
const twMerge = extendTailwindMerge({
  extend: { classGroups: { "font-size": [{ text: [...TEXT_SIZES] }] } },
});

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
