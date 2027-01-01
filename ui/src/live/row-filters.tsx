import type { ReactNode } from "react";
import { escapeControl } from "@/lib/text";
import type { LiveFilterKey } from "../../console/routes";
import { capitalise, type FilterKind } from "../../console/table";
import { ListFilters } from "./filter-menu";
import { liveListCount } from "./helpers";
import type { ListRoute } from "./sorting";

interface RowValue {
  /** As the address has it. Left out, the label is used. */
  value?: string;
  label: string;
}

/** A filter of a list that Core gives whole. It offers what the rows have, by the words that the list shows. */
interface RowFilter<Row> {
  kind: FilterKind;
  param: LiveFilterKey;
  /** What a row counts as. More than one for what it can have several of. */
  of: (row: Row) => RowValue | readonly RowValue[];
  /** What `of` goes by besides the row. Until it is read, nobody knows which rows match. */
  needs?: readonly { query: Readonly<{ data: unknown; isPending: boolean }>; noun: string }[];
}

const addressOf = ({ value, label }: RowValue) => value ?? label.toLowerCase().replaceAll(" ", "-");

/**
 * The rows that the address's filters take, with the Filter button, the list's count and what an empty list says.
 * `read` is the list's own query, as `ListPage` takes it.
 */
export function filteredRows<Row>(
  read: Readonly<{ isPending: boolean; error: unknown }>,
  rows: readonly Row[],
  [singular, plural]: readonly [string, string],
  filters: readonly RowFilter<Row>[],
  { filters: chosen, onRouteChange }: ListRoute,
): { rows: readonly Row[]; tools: ReactNode; count: string; noMatch: string; query: typeof read } {
  const active = filters.filter(({ param }) => chosen?.[param]);
  const valuesOf = ({ of }: RowFilter<Row>, row: Row) => [of(row)].flat();
  const unread = active.flatMap(({ needs = [] }) => needs).find(({ query }) => query.data === undefined);
  const visible = unread ? [] : rows.filter((row) =>
    active.every((filter) => valuesOf(filter, row).some((value) => addressOf(value) === chosen?.[filter.param])),
  );
  const items = filters.map((filter) => {
    const labels = new Map(rows.flatMap((row) => valuesOf(filter, row)).map((value) => [addressOf(value), value.label]));
    const options = Array.from(labels, ([value, label]) => ({ value, label })).sort((a, b) => a.label.localeCompare(b.label));
    return { kind: filter.kind, param: filter.param, value: chosen?.[filter.param] ?? "", options };
  });
  return {
    rows: visible,
    tools: <ListFilters items={items} filters={chosen} onChange={onRouteChange} />,
    count: liveListCount(visible.length, rows.length, singular, plural),
    noMatch: unread ? `${capitalise(unread.noun)} could not be loaded. Retry above to use this filter.` : `No matching ${plural}.`,
    query: { isPending: read.isPending || (!read.error && unread?.query.isPending === true), error: read.error },
  };
}

/** How something reaches the internet, as a value to filter by. */
export function proxyRoute(proxy: string | null | undefined, proxies: readonly { id?: string; name?: string | null }[]): RowValue {
  // No proxy has this ID.
  if (!proxy) return { value: "-", label: "Direct" };
  return { value: proxy, label: escapeControl(proxies.find(({ id }) => id === proxy)?.name || proxy) };
}
