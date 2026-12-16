import * as React from "react";
import { ArrowDownIcon, ArrowUpIcon, ChevronDownIcon, ChevronsUpDownIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { cn } from "@/lib/utils";

/** Below Tailwind's `sm`: where the table's columns have set widths and every detail column is folded away. */
const NARROW = "(max-width: 639.98px)";

function useNarrow(): boolean {
  return React.useSyncExternalStore(
    (fn) => {
      const mq = window.matchMedia(NARROW);
      mq.addEventListener("change", fn);
      return () => mq.removeEventListener("change", fn);
    },
    () => window.matchMedia(NARROW).matches,
    () => false,
  );
}

/** The widths a detail column can first appear as a column at. `more` keeps it in the disclosure at every width. */
export type Breakpoint = "sm" | "md" | "lg" | "xl" | "more";

export interface Column<R> {
  id: string;
  /** The column's heading, and the label of its value in a row's disclosure. */
  header: string;
  cell: (row: R) => React.ReactNode;
  /**
   * What the column is to the row (DESIGN §7 "Tables at phone width"):
   * - `primary`: what identifies the row. Always visible.
   * - `status`: the row's state or the reason for it. Always visible.
   * - `action`: the row's main action. Always visible.
   * - `detail`: everything else. A column from `from` up; below that width it is in the row's
   *   disclosure ("More"), so nothing is lost and nothing scrolls sideways.
   */
  priority: "primary" | "status" | "action" | "detail";
  /** The width from which a `detail` column is a column. Default `sm`. */
  from?: Breakpoint;
  /**
   * For a `primary`, `status` or `action` column: not shown below `sm`, and not in the row's
   * disclosure either, because the page shows its value inside another column at that width (a
   * state under the row's name, where a name, a state and an action do not fit side by side).
   * The heading and the cells are `display: none` there, so they are out of the accessibility
   * tree, and the disclosure does not span them.
   */
  hiddenBelowSm?: boolean;
  /** Compares two rows for this column; giving it makes the heading a sort button. */
  sort?: (a: R, b: R) => number;
  align?: "right";
  /** The heading is for screen readers only (an action column). */
  headerHidden?: boolean;
  className?: string;
}

export interface Sort {
  id: string;
  dir: "asc" | "desc";
}

export interface Selection<R> {
  selected: ReadonlySet<string>;
  onChange: (next: Set<string>) => void;
  /** What a row is called by its checkbox: "Select hagezi-pro". */
  label: (row: R) => string;
  /** The actions on the selected rows, shown in the bar above the table while any is selected. */
  actions: (keys: string[]) => React.ReactNode;
  /** Rows that cannot be selected. */
  disabled?: (row: R) => boolean;
}

const SORT_HEADING = {
  asc: { aria: "ascending", icon: ArrowUpIcon },
  desc: { aria: "descending", icon: ArrowDownIcon },
  none: { aria: "none", icon: ChevronsUpDownIcon },
} as const;

const ORDER: Breakpoint[] = ["sm", "md", "lg", "xl", "more"];
// Written out in full: Tailwind finds class names by reading the source.
const COLUMN_FROM: Record<Breakpoint, string> = { sm: "hidden sm:table-cell", md: "hidden md:table-cell", lg: "hidden lg:table-cell", xl: "hidden xl:table-cell", more: "hidden" };
// Once all detail columns are visible the disclosure disappears and the last data cell
// becomes the outside edge of the table.
const END_GUTTER_FROM: Record<Breakpoint, string> = { sm: "sm:pe-4", md: "md:pe-4", lg: "lg:pe-4", xl: "xl:pe-4", more: "" };
const CELL_BELOW: Record<Breakpoint, string> = { sm: "sm:hidden", md: "md:hidden", lg: "lg:hidden", xl: "xl:hidden", more: "" };
const ROW_BELOW: Record<Breakpoint, string> = { sm: "sm:hidden", md: "md:hidden", lg: "lg:hidden", xl: "xl:hidden", more: "" };

/**
 * The rows to show, in order: `ordered` (the sorted rows) grouped by `groupOf` with groups in the
 * order they first appear in `rows`, then cut to `limit`; and the runs of shown rows that share a
 * group (one run of all of them without groups).
 */
function arrange<R>(rows: R[], ordered: R[], groupOf?: (row: R) => string, limit?: number, parent?: (row: R) => boolean) {
  const groups = new Map<string, R[]>();
  if (groupOf) {
    for (const r of rows) groups.set(groupOf(r), []);
    for (const r of ordered) {
      const group = groups.get(groupOf(r));
      if (parent?.(r)) group?.unshift(r);
      else group?.push(r);
    }
  }
  const arranged = groupOf ? [...groups.values()].flat() : ordered;
  const sorted = limit === undefined ? arranged : arranged.slice(0, limit);
  const segments: { key?: string; rows: R[] }[] = [];
  for (const r of sorted) {
    const key = groupOf?.(r);
    const last = segments.at(-1);
    if (last && last.key === key) last.rows.push(r);
    else segments.push({ key, rows: [r] });
  }
  return { groups, sorted, segments };
}

/**
 * The table every collection uses (DESIGN §6.12). One table in the document at every width: the
 * identifying column, the status column and the row's action are always visible; lower-priority
 * columns fold into a per-row disclosure below their breakpoint, so nothing scrolls sideways at
 * phone width. Sorting is by heading buttons with `aria-sort`; a selection brings up a bar with
 * the bulk actions; "load more" sits under the rows.
 *
 * Filters live in the page's URL (its `validateSearch`), not here: the table shows the rows it is
 * given.
 */
export function CollectionTable<R>({
  label,
  columns,
  rows,
  rowKey,
  rowLabel,
  empty,
  sort: sortProp,
  onSortChange,
  selection,
  selectedRow,
  onRowClick,
  rowClickable = () => true,
  more,
  group,
  className,
}: {
  /** The table's accessible name. */
  label: string;
  columns: Column<R>[];
  rows: R[];
  rowKey: (row: R) => string;
  /** What a row is called in its disclosure button: "More about ads.example". */
  rowLabel: (row: R) => string;
  /** Shown in place of the table when there are no rows. */
  empty?: React.ReactNode;
  /** The sort, when the page keeps it (in its URL). Left out, the table keeps its own. */
  sort?: Sort | null;
  onSortChange?: (sort: Sort | null) => void;
  selection?: Selection<R>;
  /** The row whose detail is open. */
  selectedRow?: string;
  /** Opens the row (its detail). The row's primary cell must still hold a link or button for the keyboard. */
  onRowClick?: (row: R) => void;
  /** Whether `onRowClick` applies to a row; every row by default. */
  rowClickable?: (row: R) => boolean;
  /** For a complete local dataset, limit rendering after sorting so later rows remain searchable. */
  more?: { limit?: number; hasMore: boolean; loading: boolean; onMore: () => void; label: string };
  /**
   * Rows in groups, each under a heading row (a site's rows under its edge). Groups keep the order
   * they first appear in `rows`; a sort orders the rows within each group.
   */
  group?: { parent?: (row: R) => boolean; key: (row: R) => string; heading: (key: string, rows: R[]) => React.ReactNode };
  className?: string;
}) {
  const [ownSort, setOwnSort] = React.useState<Sort | null>(null);
  const sort = sortProp !== undefined ? sortProp : ownSort;
  const setSort = onSortChange ?? setOwnSort;
  const [open, setOpen] = React.useState<ReadonlySet<string>>(new Set());
  const id = React.useId();
  const narrow = useNarrow();

  const details = columns.filter((c) => c.priority === "detail");
  // The disclosure is needed below the widest breakpoint any detail column waits for.
  const widest = details.reduce<Breakpoint | null>((m, c) => (m === null || ORDER.indexOf(c.from ?? "sm") > ORDER.indexOf(m) ? (c.from ?? "sm") : m), null);

  const ordered = React.useMemo(() => {
    const col = sort && columns.find((c) => c.id === sort.id);
    if (!sort || !col?.sort) return rows;
    const by = col.sort;
    const out = [...rows].sort(by);
    return sort.dir === "desc" ? out.reverse() : out;
  }, [rows, sort, columns]);

  if (rows.length === 0 && empty) return <>{empty}</>;

  const { groups, sorted, segments } = arrange(rows, ordered, group?.key, more?.limit, group?.parent);
  const selectable = selection ? sorted.filter((r) => !selection.disabled?.(r)) : [];
  const allSelected = selection !== undefined && selectable.length > 0 && selectable.every((r) => selection.selected.has(rowKey(r)));
  const someSelected = selection !== undefined && selection.selected.size > 0;
  const toggleAll = () => selection?.onChange(allSelected ? new Set() : new Set(selectable.map(rowKey)));
  const toggle = (key: string) => {
    if (!selection) return;
    const next = new Set(selection.selected);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    selection.onChange(next);
  };
  const cycle = (c: Column<R>) => setSort(sort?.id !== c.id ? { id: c.id, dir: "asc" } : sort.dir === "asc" ? { id: c.id, dir: "desc" } : null);
  // A row's disclosure spans the columns that exist at this width. With set widths (below `sm`)
  // a span over folded columns would make them columns again and take their share of the width.
  const hidden = columns.filter((c) => c.priority !== "detail" && c.hiddenBelowSm).length;
  const span = (narrow ? columns.length - details.length - hidden : columns.length) + (selection ? 1 : 0) + (widest ? 1 : 0);

  const endGutter = widest ? END_GUTTER_FROM[widest] : "last:pe-4";

  return (
    <div data-slot="collection" className={cn("space-y-2", className)}>
      {selection && someSelected && (
        <div role="region" aria-label="Selected rows" data-slot="bulk-bar" className="flex flex-wrap items-center gap-2 rounded-md border border-primary/40 bg-accent px-3 py-2 text-body">
          <span className="font-medium" aria-live="polite">
            {selection.selected.size} selected
          </span>
          <span className="flex flex-wrap items-center gap-2">{selection.actions([...selection.selected])}</span>
          <Button type="button" variant="ghost" size="sm" className="ml-auto" onClick={() => selection.onChange(new Set())}>
            Clear selection
          </Button>
        </div>
      )}
      <div className="collection-frame">
        {/* Below `sm` the columns' widths are set, not measured: the table is exactly as wide as the
            screen, whatever a cell holds (DESIGN §7). The primary and status columns share what the
            fixed-width ones leave. */}
        <table aria-label={label} className="w-full text-left text-body max-sm:table-fixed">
          <thead>
            <tr className="border-b text-small text-muted-foreground">
              {selection && (
                <th scope="col" className="w-10 py-2 ps-4">
                  <Checkbox checked={allSelected ? true : someSelected ? "indeterminate" : false} onCheckedChange={toggleAll} aria-label="Select all rows" disabled={selectable.length === 0} />
                </th>
              )}
              {columns.map((c, i) => {
                const direction = sort?.id === c.id ? sort.dir : "none";
                const { aria, icon: SortIcon } = SORT_HEADING[direction];
                let heading: React.ReactNode = c.header;
                if (c.headerHidden) {
                  heading = <span className="sr-only">{c.header}</span>;
                } else if (c.sort) {
                  heading = (
                    <button type="button" onClick={() => cycle(c)} className="-mx-1 inline-flex h-7 items-center gap-1 rounded px-1 hover:text-foreground">
                      {c.header}
                      <SortIcon className={cn("size-3.5", direction === "none" && "opacity-60")} aria-hidden />
                    </button>
                  );
                }
                return (
                  <th
                    key={c.id}
                    scope="col"
                    aria-sort={c.sort ? aria : undefined}
                    className={cn(
                      "px-3 py-2 font-medium max-sm:px-2 first:ps-4",
                      i === columns.length - 1 && endGutter,
                      c.priority === "detail" && COLUMN_FROM[c.from ?? "sm"],
                      c.priority !== "detail" && c.hiddenBelowSm && "max-sm:hidden",
                      c.priority === "action" && "max-sm:w-24",
                      c.align === "right" && "text-right tabular-nums",
                      c.className,
                    )}
                  >
                    {heading}
                  </th>
                );
              })}
              {widest && (
                <th scope="col" className={cn("w-13 py-2 pe-4", ROW_BELOW[widest])}>
                  <span className="sr-only">More</span>
                </th>
              )}
            </tr>
          </thead>
          {/* A group is its own row group (`tbody`), so its heading's `scope="rowgroup"` covers its rows only. */}
          {segments.map((segment) => (
            <tbody key={segment.key ?? ""} className={cn(group && "border-b last:border-0")}>
              {group && segment.key !== undefined && !(group.parent && segment.rows.some(group.parent)) && (
                <tr data-slot="row-group" className="border-b bg-muted/50">
                  <th colSpan={span} scope="rowgroup" className="px-4 py-2 text-left text-small font-normal">
                    {group.heading(segment.key, groups.get(segment.key) ?? [])}
                  </th>
                </tr>
              )}
              {segment.rows.map((r) => {
                const key = rowKey(r);
                const expanded = open.has(key);
                const detailId = `${id}-${key}`;
                const click = onRowClick && rowClickable(r) ? () => onRowClick(r) : undefined;
                return (
                  <React.Fragment key={key}>
                    <tr
                      data-state={selectedRow === key || selection?.selected.has(key) ? "selected" : undefined}
                      onClick={click}
                      className={cn("border-b transition-colors last:border-0 hover:bg-muted/50 data-[state=selected]:bg-muted", group?.parent?.(r) && "bg-muted/50", click && "cursor-pointer", expanded && "border-b-0")}
                    >
                      {selection && (
                        <td className="py-2 ps-4 align-top" onClick={(e) => e.stopPropagation()}>
                          <Checkbox checked={selection.selected.has(key)} onCheckedChange={() => toggle(key)} aria-label={selection.label(r)} disabled={selection.disabled?.(r)} />
                        </td>
                      )}
                      {columns.map((c, i) => (
                        <td
                          key={c.id}
                          className={cn(
                            "px-3 py-2 align-top max-sm:px-2 first:ps-4",
                            i === columns.length - 1 && endGutter,
                            // Long names wrap anywhere rather than widen the table past the screen.
                            c.priority === "primary" && "min-w-0 [overflow-wrap:anywhere]",
                            c.priority !== "action" && "max-sm:break-words",
                            c.priority === "detail" && COLUMN_FROM[c.from ?? "sm"],
                            c.priority !== "detail" && c.hiddenBelowSm && "max-sm:hidden",
                            c.align === "right" && "text-right tabular-nums",
                            c.className,
                          )}
                          onClick={c.priority === "action" ? (e) => e.stopPropagation() : undefined}
                        >
                          {c.cell(r)}
                        </td>
                    ))}
                    {widest && (
                      <td className={cn("py-1.5 pe-4 text-right align-top", ROW_BELOW[widest])} onClick={(e) => e.stopPropagation()}>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          aria-expanded={expanded}
                          aria-controls={detailId}
                          aria-label={`${expanded ? "Less" : "More"} about ${rowLabel(r)}`}
                          onClick={() =>
                            setOpen((s) => {
                              const next = new Set(s);
                              if (next.has(key)) next.delete(key);
                              else next.add(key);
                              return next;
                            })
                          }
                        >
                          <ChevronDownIcon className={cn("transition-transform", expanded && "rotate-180")} />
                        </Button>
                      </td>
                    )}
                  </tr>
                  {widest && expanded && (
                    <tr id={detailId} data-slot="row-detail" className={cn("border-b bg-muted/30 last:border-0", ROW_BELOW[widest])}>
                      <td colSpan={span} className="px-4 pt-0 pb-3">
                        <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-small">
                          {details.map((c) => (
                            <div key={c.id} className={cn("contents", CELL_BELOW[c.from ?? "sm"])}>
                              <dt className={cn("text-muted-foreground", CELL_BELOW[c.from ?? "sm"])}>{c.header}</dt>
                              <dd className={cn("min-w-0 [overflow-wrap:anywhere]", CELL_BELOW[c.from ?? "sm"])}>{c.cell(r)}</dd>
                            </div>
                          ))}
                        </dl>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
          </tbody>
          ))}
        </table>
      </div>
      {more?.hasMore && (
        <Button variant="outline" onClick={more.onMore} disabled={more.loading}>
          {more.loading ? "Loading…" : more.label}
        </Button>
      )}
    </div>
  );
}
