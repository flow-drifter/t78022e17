import { ArrowDown, ArrowUp } from "lucide-react";
import type { ReactNode } from "react";
import { cleanLiveFilters, type LiveFilters } from "../../console/routes";

/** A sortable column's `aria-sort`. */
export function sortAriaValue(active: boolean, desc: boolean): "ascending" | "descending" | "none" {
  if (!active) return "none";
  return desc ? "descending" : "ascending";
}

export function SortIcon({ active, desc }: Readonly<{ active: boolean; desc: boolean }>) {
  if (!active) return null;
  return desc ? <ArrowDown size={13} aria-hidden /> : <ArrowUp size={13} aria-hidden />;
}

interface Sort {
  column: string;
  desc: boolean;
}

/** A list's order as its address names it: the column, behind a "-" when it runs downwards. */
function readSort(value: string | undefined, columns: readonly { column: string }[], usual: Sort): Sort {
  const desc = value?.startsWith("-") ?? false;
  const column = value?.slice(desc ? 1 : 0) ?? "";
  return columns.some((known) => known.column === column) ? { column, desc } : usual;
}

/** Empty for the usual order, which the address leaves out. */
function writeSort(sort: Sort, usual: Sort): string {
  if (sort.column === usual.column && sort.desc === usual.desc) return "";
  return (sort.desc ? "-" : "") + sort.column;
}

type SortValue = string | number | null | undefined;

/** A column of a list that Core gives whole. One that comes in pages can't be sorted by the rows read so far. */
export interface SortableColumn<Row> {
  column: string;
  name: string;
  label?: ReactNode;
  help?: string;
  className?: string;
  /** What its rows are compared by. Rows without one, or with a "—", stay last in both directions. */
  value: (row: Row) => SortValue;
  /** The first click puts the largest or newest first. */
  desc?: boolean;
}

/** What a list needs to keep its order in the address. */
export interface ListRoute {
  filters?: LiveFilters;
  onRouteChange: (patch: { filters?: LiveFilters }) => void;
}

const TONES = ["red", "amber", "blue", "green"];
/** States by how urgent their colour is, then by their words. */
export function stateValue({ tone = "", label }: { tone?: string; label: ReactNode }): SortValue {
  if (typeof label !== "string" || label === "—") return null;
  return `${TONES.includes(tone) ? TONES.indexOf(tone) : TONES.length} ${label}`;
}

/** A time as `relativeTime` takes it: text, or seconds. */
export function timeValue(at: string | number | null | undefined): SortValue {
  if (typeof at === "string") return Date.parse(at);
  return at ? at * 1000 : null;
}

const words = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const isMissing = (value: SortValue) => value === undefined || value === null || value === "" || value === "—" || Number.isNaN(value);

function compareValues(a: SortValue, b: SortValue, desc: boolean): number {
  const missing = Number(isMissing(a)) - Number(isMissing(b));
  if (missing !== 0 || isMissing(a)) return missing;
  const order = typeof a === "number" && typeof b === "number" ? a - b : words.compare(String(a), String(b));
  return desc ? -order : order;
}

/** A list's rows in the order that its address names, and the headings that change it. Equal rows go by the first column. */
export function sortedList<Row>(
  rows: readonly Row[],
  columns: readonly [SortableColumn<Row>, ...SortableColumn<Row>[]],
  { filters, onRouteChange }: ListRoute,
  start?: Sort,
) {
  const [names] = columns;
  const usual = start ?? { column: names.column, desc: false };
  const sort = readSort(filters?.sort, columns, usual);
  const by = columns.find(({ column }) => column === sort.column) ?? names;
  return {
    rows: rows
      .map((row) => ({ row, value: by.value(row), name: names.value(row) }))
      .sort((a, b) => compareValues(a.value, b.value, sort.desc) || compareValues(a.name, b.name, false))
      .map(({ row }) => row),
    columns: columns.map(({ column, value: _, desc = false, ...heading }) => {
      const active = sort.column === column;
      const toggle = () => {
        const next = writeSort({ column, desc: active ? !sort.desc : desc }, usual);
        onRouteChange({ filters: cleanLiveFilters({ ...filters, sort: next }) });
      };
      return { ...heading, sort: { active, desc: sort.desc, toggle } };
    }),
  };
}
