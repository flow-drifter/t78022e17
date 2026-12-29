import { Children, isValidElement, type ReactElement, type ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import type { LinkProps } from "../../console/routes";
import { shouldSelectLiveRow } from "./helpers";
import { ListCount, Loading } from "./loading";
import { sortAriaValue, SortIcon } from "./sorting";

export type ListColumn =
  | string
  | {
      name: string;
      label?: ReactNode;
      className?: string;
      /** For a column that sorts the list. */
      sort?: { active: boolean; desc: boolean; toggle: () => void };
    };

function ColumnHeader({ column }: Readonly<{ column: Exclude<ListColumn, string> }>) {
  const { sort } = column;
  const label = column.label ?? column.name;
  return (
    <th className={column.className} aria-sort={sort && sortAriaValue(sort.active, sort.desc)}>
      {sort ? (
        <button type="button" onClick={sort.toggle}>
          {label}
          <SortIcon active={sort.active} desc={sort.desc} />
        </button>
      ) : (
        label
      )}
    </th>
  );
}

/** The parts every list page shares: tools, notices, table, loading and empty states, count. */
export function ListPage({
  label,
  className,
  tools,
  notes,
  columns,
  query,
  loading,
  empty,
  count,
  countPending = query.isPending,
  more,
  children,
}: Readonly<{
  /** The table's accessible name. */
  label: string;
  className?: string;
  tools: ReactNode;
  notes?: ReactNode;
  columns: readonly ListColumn[];
  query: Readonly<{ isPending: boolean; error: unknown }>;
  loading: string;
  /** What to say without rows. Leave it out while there are rows. */
  empty?: ReactNode;
  count: ReactNode;
  /** When the count needs more than the rows do. */
  countPending?: boolean;
  /** Beside the count, such as Load more. */
  more?: ReactNode;
  children: ReactNode;
}>) {
  const nothingRead = Boolean(query.error) && Children.count(children) === 0;
  return (
    <>
      <div className="log-tools">{tools}</div>
      {notes}
      <div className="grid-scroll">
        <table aria-label={label} className={className ? `grid ${className}` : "grid"}>
          <thead>
            <tr>
              {columns.map((column) =>
                typeof column === "string" ? (
                  <th key={column}>{column}</th>
                ) : (
                  <ColumnHeader key={column.name} column={column} />
                ),
              )}
            </tr>
          </thead>
          <tbody>{children}</tbody>
        </table>
        {query.isPending && <Loading layout="list">{loading}</Loading>}
        {!query.isPending && !query.error && empty && <p className="log-empty">{empty}</p>}
      </div>
      <footer className="live-pager">
        {!nothingRead && <ListCount pending={countPending}>{count}</ListCount>}
        {more}
      </footer>
    </>
  );
}

/** One object of a list page. Its first cell links to it, and so does the rest of the row. */
export function ListRow({
  id,
  selected,
  link,
  select,
  icon,
  name,
  children,
}: Readonly<{
  id: string;
  selected: boolean;
  link: LinkProps;
  select: (id: string) => void;
  icon: LucideIcon | ReactElement;
  name: ReactNode;
  children: ReactNode;
}>) {
  const Icon = isValidElement(icon) ? undefined : (icon);
  return (
    <tr
      aria-selected={selected || undefined}
      onClick={(event) => {
        if (shouldSelectLiveRow(event)) select(id);
      }}
    >
      <td>
        <a className="row-link" {...link}>
          {Icon ? <Icon size={16} /> : (icon as ReactElement)}
          {typeof name === "string" ? <span title={name}>{name}</span> : name}
        </a>
      </td>
      {children}
    </tr>
  );
}
