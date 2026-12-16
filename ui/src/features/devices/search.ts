import { parseInvestigationSearch, type InvestigationSearch } from "@/lib/time-range";

/** A device's or a profile's activity: the range and scope every investigation page shares (DESIGN §6.1). */
export type DeviceSearch = InvestigationSearch;

export const parseDeviceSearch = parseInvestigationSearch;

/** A device's page opens on what it is and its access; its activity is the other tab. */
export const parseDeviceTab = (s: Record<string, unknown>): { tab?: "activity" } => ({ tab: s.tab === "activity" ? "activity" : undefined });
