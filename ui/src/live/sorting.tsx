import { ArrowDown, ArrowUp } from "lucide-react";

/** A sortable column's `aria-sort`. */
export function sortAriaValue(active: boolean, desc: boolean): "ascending" | "descending" | "none" {
  if (!active) return "none";
  return desc ? "descending" : "ascending";
}

/** A list's order as its address names it: the column, behind a "-" when it runs downwards. */
export function readSort<Column extends string>(
  value: string | undefined,
  columns: readonly { column: Column }[],
  usual: { column: Column; desc: boolean },
): { column: Column; desc: boolean } {
  const desc = value?.startsWith("-") ?? false;
  const found = columns.find(({ column }) => column === value?.slice(desc ? 1 : 0));
  return found ? { column: found.column, desc } : usual;
}

/** Empty for the usual order, which the address leaves out. */
export function writeSort(sort: { column: string; desc: boolean }, usual: { column: string; desc: boolean }): string {
  if (sort.column === usual.column && sort.desc === usual.desc) return "";
  return (sort.desc ? "-" : "") + sort.column;
}

export function SortIcon({ active, desc }: Readonly<{ active: boolean; desc: boolean }>) {
  if (!active) return null;
  return desc ? <ArrowDown size={13} aria-hidden /> : <ArrowUp size={13} aria-hidden />;
}
