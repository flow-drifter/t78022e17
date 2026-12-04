import { parseInvestigationSearch, searchText as str, type InvestigationSearch } from "@/lib/time-range";

/** `/devices`: which tab is open. */
export interface DevicesSearch {
  tab?: "clients";
}

export function parseDevicesSearch(s: Record<string, unknown>): DevicesSearch {
  return { tab: s.tab === "clients" ? "clients" : undefined };
}

/** A device's or a profile's activity: the range and scope every investigation page shares (DESIGN §6.1). */
export type DeviceSearch = InvestigationSearch;

export const parseDeviceSearch = parseInvestigationSearch;

/** `/new/client`: the seen device the new entry starts from, and the profile chosen for it. */
export interface NewClientSearch {
  device?: string;
  profile?: string;
}

export function parseNewClientSearch(s: Record<string, unknown>): NewClientSearch {
  return { device: str(s.device, 256), profile: str(s.profile, 128) };
}
