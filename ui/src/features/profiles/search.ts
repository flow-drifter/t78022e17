import { parseStep } from "@/lib/step";
import { parseInvestigationSearch, searchText as str, type InvestigationSearch } from "@/lib/time-range";

/** A profile's page: the open tab. */
export interface ProfileSearch {
  tab?: "protection" | "settings" | "history";
  /** The part of an editing tab that is open. */
  step?: string;
}

export function parseProfileSearch(s: Record<string, unknown>): ProfileSearch {
  return { step: parseStep(s.step), tab: s.tab === "protection" || s.tab === "settings" || s.tab === "history" ? s.tab : undefined };
}

/** `/new/profile`: the profile the new one starts as a copy of. */
export interface NewProfileSearch {
  from?: string;
}

export function parseNewProfileSearch(s: Record<string, unknown>): NewProfileSearch {
  return { from: str(s.from, 128) };
}

/** A trial's results: the range and edge every investigation page shares, and the device the reader came from, by the controller's ID of it. */
export interface TrialSearch extends InvestigationSearch {
  device?: string;
}

export function parseTrialSearch(s: Record<string, unknown>): TrialSearch {
  return { ...parseInvestigationSearch(s), device: str(s.device, 256) };
}
