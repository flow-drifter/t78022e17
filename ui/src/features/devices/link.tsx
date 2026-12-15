import type * as React from "react";
import { Link } from "@tanstack/react-router";
import type { QueriesSearch } from "@/features/queries/search";

/** The range, the edge and the other filters a link carries on. */
type Search = QueriesSearch;

/**
 * The query log filter for a device: the controller's ID core gave beside its MAC, else the address
 * it asked from. Null when there is neither, so nothing finds its queries.
 */
export function deviceFilter(id: string | null | undefined, address: string | null | undefined): { device: string } | { source: string } | null {
  if (id) return { device: id };
  return address ? { source: address } : null;
}

/** A device's name: a link to its page when a controller lists it, else to the queries from its address when that is given. */
export function DeviceLink({ id, address, search, className, children }: Readonly<{ id: string | null | undefined; address?: string | null; search?: Search; className?: string; children: React.ReactNode }>) {
  if (id)
    return (
      <Link to="/devices/$id" params={{ id }} search={search} className={className}>
        {children}
      </Link>
    );
  if (address)
    return (
      <Link to="/queries" search={{ ...search, source: address }} className={className}>
        {children}
      </Link>
    );
  return <>{children}</>;
}

/** A link to a device's queries, saying when they are those of its address instead. */
export function DeviceQueries({ id, address, search, className, children }: Readonly<{ id: string | null | undefined; address: string | null | undefined; search?: Search; className?: string; children: React.ReactNode }>) {
  const filter = deviceFilter(id, address);
  if (!filter) return null;
  return (
    <Link to="/queries" search={{ ...search, ...filter }} className={className}>
      {children}
      {"source" in filter && " (by its address)"}
    </Link>
  );
}
