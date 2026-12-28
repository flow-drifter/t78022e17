import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import type { LinkProps } from "../../console/routes";
import { shouldSelectLiveRow } from "./helpers";
import { ListCount, Loading } from "./loading";

export type ListColumn = string | { name: string; label?: ReactNode; className?: string };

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
  /** Beside the count, such as Load more. */
  more?: ReactNode;
  children: ReactNode;
}>) {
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
                  <th key={column.name} className={column.className}>
                    {column.label ?? column.name}
                  </th>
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
        <ListCount pending={query.isPending}>{count}</ListCount>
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
  icon: Icon,
  name,
  children,
}: Readonly<{
  id: string;
  selected: boolean;
  link: LinkProps;
  select: (id: string) => void;
  icon: LucideIcon;
  name: ReactNode;
  children: ReactNode;
}>) {
  return (
    <tr
      aria-selected={selected || undefined}
      onClick={(event) => {
        if (shouldSelectLiveRow(event)) select(id);
      }}
    >
      <td>
        <a className="row-link" {...link}>
          <Icon size={16} />
          {typeof name === "string" ? <span>{name}</span> : name}
        </a>
      </td>
      {children}
    </tr>
  );
}
