import { ArrowDown, ArrowUp } from "lucide-react";

/** A sortable column's `aria-sort`. */
export function sortAriaValue(active: boolean, desc: boolean): "ascending" | "descending" | "none" {
  if (!active) return "none";
  return desc ? "descending" : "ascending";
}

export function SortIcon({ active, desc }: Readonly<{ active: boolean; desc: boolean }>) {
  if (!active) return null;
  return desc ? <ArrowDown size={13} aria-hidden /> : <ArrowUp size={13} aria-hidden />;
}
