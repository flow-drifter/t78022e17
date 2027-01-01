import { Children, isValidElement, useContext, useLayoutEffect, useRef, type ReactElement, type ReactNode } from "react";
import { createPortal } from "react-dom";
import type { LucideIcon } from "lucide-react";
import { HeadingActions, HeadingTools } from "../../console/overlay-context";
import { SettingHelp } from "../../console/primitives";
import type { LinkProps } from "../../console/routes";
import { useListColumns } from "./list-columns";
import { ListCount, Loading } from "./loading";
import { sortAriaValue, SortIcon } from "./sorting";

export type ListColumn =
  | string
  | {
      name: string;
      label?: ReactNode;
      /** What a (?) beside the heading says. */
      help?: string;
      className?: string;
      /** For a column that sorts the list. */
      sort?: { active: boolean; desc: boolean; toggle: () => void };
    };

export function ColumnHeader({ column }: Readonly<{ column: Exclude<ListColumn, string> }>) {
  const { sort, help, name } = column;
  const label = column.label ?? name;
  return (
    // The (?) is not part of the heading's name.
    <th className={column.className} aria-label={help && name} aria-sort={sort && sortAriaValue(sort.active, sort.desc)}>
      {sort ? (
        <button type="button" onClick={sort.toggle}>
          {label}
          <SortIcon active={sort.active} desc={sort.desc} />
        </button>
      ) : (
        label
      )}
      {help && <SettingHelp label={name} help={help} />}
    </th>
  );
}

/** The parts every list page shares: actions, filters, notices, table, loading and empty states, count. */
export function ListPage({
  label,
  className,
  actions,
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
  /** The buttons that add a record. They stand beside the page's title. */
  actions?: ReactNode;
  /** The filters. */
  tools?: ReactNode;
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
  const heading = useContext(HeadingActions);
  const headingTools = useContext(HeadingTools);
  const { menu, className: shown } = useListColumns(label, columns.map((column) => (typeof column === "string" ? column : column.name)));
  const nothingRead = Boolean(query.error) && Children.count(children) === 0;
  return (
    <>
      {heading && createPortal(actions, heading)}
      {tools}
      {headingTools && createPortal(menu, headingTools)}
      {notes}
      <div className="grid-scroll">
        <table aria-label={label} className={["grid", className, shown].filter(Boolean).join(" ")}>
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

/** One object of a list page. Its first cell links to it, and so does the rest of the row (`useRowLinks`). */
export function ListRow({
  selected,
  link,
  icon,
  name,
  children,
}: Readonly<{
  selected: boolean;
  link: LinkProps;
  icon: LucideIcon | ReactElement;
  name: ReactNode;
  children: ReactNode;
}>) {
  const Icon = isValidElement(icon) ? undefined : (icon);
  const row = useRef<HTMLTableRowElement>(null);
  // The panel that opens takes some of the list's width, which can make the rows above taller.
  useLayoutEffect(() => {
    if (selected) row.current?.scrollIntoView({ block: "nearest" });
  }, [selected]);
  return (
    <tr ref={row} aria-selected={selected || undefined}>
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
