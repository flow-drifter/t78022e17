// The Alerts pages' state, all of it in the URL (DESIGN §5): the tab (the alert's area), the
// filters, and on an alert's page the evidence copy that is open.
import type { AlertArea } from "@/lib/terms";
import { searchText, toUrlInstant, type InvestigationSearch } from "@/lib/time-range";

export const SEVERITIES = ["critical", "warning", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

// A type, not an interface: it is passed where a link takes any search (Record<string, unknown>).
export type AlertsSearch = {
  /** The area shown: Traffic is the bare address. */
  tab?: "lists" | "health";
  /** Which alerts by state: open without it. */
  state?: "resolved" | "all";
  severity?: Severity;
  /** One kind, within its own area's tab. A link may name the kind alone: the page then opens the tab of the kind's area (core's catalogue says which). */
  kind?: string;
  /** Only alerts about this edge, or this bundle (links from their pages). */
  edge?: string;
  bundle?: string;
};

export function parseAlertsSearch(s: Record<string, unknown>): AlertsSearch {
  const state = searchText(s.state, 16);
  const severity = searchText(s.severity, 16);
  const kind = searchText(s.kind, 64);
  return {
    tab: s.tab === "lists" || s.tab === "health" ? s.tab : undefined,
    state: state === "resolved" || state === "all" ? state : undefined,
    severity: (SEVERITIES as readonly string[]).includes(severity ?? "") ? (severity as Severity) : undefined,
    kind,
    edge: searchText(s.edge, 128),
    bundle: searchText(s.bundle, 128),
  };
}

/** The tab a search shows. */
export function areaOf(s: AlertsSearch): AlertArea {
  return s.tab ?? "traffic";
}

/** The search of a link to the list's tab for an area. */
export function areaSearch(area: AlertArea): AlertsSearch {
  return { tab: area === "traffic" ? undefined : area };
}

/**
 * The search of a link to "all alerts", from the top bar and Overview: the tab with the most open
 * alerts, so the link never lands on an empty Traffic tab while another tab holds what is open.
 * Traffic when nothing is open, when the open alerts are not read, and on a tie.
 */
export function busiestAreaSearch(open: readonly { area: string }[] | undefined): AlertsSearch {
  const order: readonly [AlertArea, ...AlertArea[]] = ["traffic", "lists", "health"];
  // An area this version has no tab for is counted with System health, where its alerts show.
  const n = (a: AlertArea) => (open ?? []).filter((x) => (order.includes(x.area as AlertArea) ? x.area : "health") === a).length;
  return areaSearch(order.reduce((best, a) => (n(a) > n(best) ? a : best), order[0]));
}

/**
 * The search of a link to the alerts of one kind, on its area's tab. Without the area (the
 * catalogue is not read yet) the link names the kind alone and the Alerts page finds the tab.
 */
export function kindSearch(kind: string, area?: AlertArea): AlertsSearch {
  return { ...(area ? areaSearch(area) : {}), kind };
}

export interface AlertSearch {
  /** The evidence copy open over the page: its record's id. */
  copy?: string;
}

export function parseAlertSearch(s: Record<string, unknown>): AlertSearch {
  return { copy: searchText(s.copy, 512) };
}

/** A replay can raise an alert days after the query. Never centre a search on the raise time. */
export function requestScope(edge: string | undefined, answeredAt: string | undefined): InvestigationSearch {
  const time = answeredAt ? Date.parse(answeredAt) : NaN;
  if (!Number.isFinite(time)) return { edge };
  const radius = 5 * 60_000;
  return { edge, from: toUrlInstant(new Date(time - radius)), to: toUrlInstant(new Date(time + radius)) };
}
