import { parseInvestigationSearch, searchText as str, type InvestigationSearch } from "@/lib/time-range";

/**
 * The Queries page's state, all of it in the URL (DESIGN §5, §6.1): the range and scope every
 * investigation page shares, the filters, and the record that is open. Old links
 * (`/query-log?window=…&qname=…`) are read into it.
 */
export interface QueriesSearch extends InvestigationSearch {
  /** The controller's ID of a device. */
  device?: string;
  /** The source address a query came from. */
  source?: string;
  name?: string;
  match?: "exact" | "suffix" | "substring";
  decision?: string;
  profile?: string;
  bundle?: string;
  /** The record open over the list. */
  record?: string;
}

export function parseQueriesSearch(s: Record<string, unknown>): QueriesSearch {
  const m = str(s.match);
  return {
    ...parseInvestigationSearch(s),
    device: str(s.device, 256),
    source: str(s.source, 256),
    name: str(s.name, 1024) ?? str(s.qname, 1024),
    match: m === "exact" || m === "suffix" || m === "substring" ? m : undefined,
    decision: str(s.decision, 32),
    profile: str(s.profile, 128),
    bundle: str(s.bundle, 128),
    record: str(s.record, 256),
  };
}

/** The filters core's log search takes, without the interval. */
export function logFilters(s: QueriesSearch) {
  return {
    edge: s.edge,
    // Core finds the device's MAC by its ID. `source_addr` is the source address, whichever device
    // the record names.
    source_addr: s.source,
    device: s.device,
    qname: s.name,
    match: s.name ? (s.match ?? "suffix") : undefined,
    // As the URL says: a value core does not take is its 400, shown as the page's error.
    decision: s.decision as "allow" | "block" | "rewrite" | "refused" | "servfail" | undefined,
    profile: s.profile,
    bundle: s.bundle,
  };
}

/** How many filters narrow the list (the range is not one). */
export function filterCount(s: QueriesSearch): number {
  return [s.edge, s.device, s.source, s.name, s.decision, s.profile, s.bundle].filter(Boolean).length;
}
