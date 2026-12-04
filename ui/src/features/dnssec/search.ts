// `/dnssec` URL state: the outcome shown, the result open over the list, and the range of the
// activity chart (the shared investigation range).
import { parseInvestigationSearch, searchText, type InvestigationSearch } from "@/lib/time-range";

export const OUTCOMES = ["bogus", "indeterminate", "insecure", "secure"] as const;
export type Outcome = (typeof OUTCOMES)[number];

export interface DnssecSearch extends InvestigationSearch {
  /** The outcome listed: failed validation without it; `all` for every outcome. */
  outcome?: Exclude<Outcome, "bogus"> | "all";
  /** The result open over the list: its id. */
  result?: string;
}

export function parseDnssecSearch(s: Record<string, unknown>): DnssecSearch {
  const o = searchText(s.outcome, 16);
  return {
    ...parseInvestigationSearch(s),
    outcome: o === "all" || o === "indeterminate" || o === "insecure" || o === "secure" ? o : undefined,
    result: searchText(s.result, 32),
  };
}
