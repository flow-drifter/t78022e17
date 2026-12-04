import { BellIcon } from "lucide-react";
import { useOpenAlerts } from "@/api/queries";
import { parseAlertSearch, parseAlertsSearch } from "@/features/alerts/search";
import { OPEN_ALERTS_READ } from "@/features/attention/attention";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Alerts: what Picket noticed, by where it comes from, with the evidence. */
export const routes = [
  page("/alerts", () => import("@/features/alerts/alerts-page"), "AlertsPage", parseAlertsSearch),
  page("/alerts/$alertId", () => import("@/features/alerts/alert-page"), "AlertDetailPage", parseAlertSearch),
];

/**
 * What the sidebar says beside Alerts: the open alerts read. The read stops at OPEN_ALERTS_READ,
 * and a count that reached it is "at least" that many, as in the top bar and on Overview.
 */
export function openAlertsCount(read: number): { n: number; label: string } {
  if (read >= OPEN_ALERTS_READ) return { n: read, label: `At least ${read.toLocaleString("en-US")} open alerts` };
  return { n: read, label: `${read.toLocaleString("en-US")} open ${read === 1 ? "alert" : "alerts"}` };
}

export const nav: NavEntry[] = [
  {
    group: "investigate",
    order: 20,
    to: "/alerts",
    label: "Alerts",
    icon: BellIcon,
    // The open alerts, as the Alerts page lists them. Not read is "not known", never none.
    useCount: () => {
      const q = useOpenAlerts();
      if (q.data) return openAlertsCount(q.data.length);
      return q.isPending ? null : { n: null, label: "Open alerts could not be read" };
    },
  },
];
