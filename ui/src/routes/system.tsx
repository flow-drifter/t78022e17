import { RouteIcon, CpuIcon, InboxIcon, HistoryIcon, KeyRoundIcon, ListOrderedIcon, ScrollTextIcon } from "lucide-react";
import { parseDiagnosticsSearch } from "@/features/diagnostics/search";
import { parseInvestigationSearch } from "@/lib/time-range";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** System: is Picket itself healthy (Status, Queues, Diagnostics), the credentials it holds (Secrets), and who changed what (History). */
export const routes = [
  page("/system", () => import("@/features/status/status-page"), "StatusPage", parseInvestigationSearch),
  page("/system/queues", () => import("@/features/queues/queues-page"), "QueuesPage", (s): { record?: string; window?: "1h" | "6h" | "24h" | "72h" } => ({
    record: typeof s.record === "string" && s.record ? s.record : undefined,
    window: s.window === "1h" || s.window === "6h" || s.window === "24h" || s.window === "72h" ? s.window : undefined,
  })),
  page("/system/diagnostics", () => import("@/features/diagnostics/diagnostics-page"), "DiagnosticsPage", parseDiagnosticsSearch),
  page("/proxies", () => import("@/features/proxies/proxies-page"), "ProxiesPage"),
  page("/sqs-queues", () => import("@/features/sqs-queues/sqs-queues-page"), "SqsQueuesPage"),
  page("/secrets", () => import("@/features/secrets/secrets-page"), "SecretsPage"),
  page("/history", () => import("@/features/history/history-page"), "HistoryPage"),
];

export const nav: NavEntry[] = [
  { group: "system", order: 10, to: "/system", label: "Status", icon: CpuIcon },
  { group: "system", order: 12, to: "/system/queues", label: "Queues", icon: ListOrderedIcon },
  { group: "system", order: 13, to: "/system/diagnostics", label: "Diagnostics", icon: ScrollTextIcon },
  { group: "system", order: 15, to: "/secrets", label: "Secrets", icon: KeyRoundIcon },
  { group: "system", order: 16, to: "/proxies", label: "Proxies", icon: RouteIcon },
  { group: "system", order: 17, to: "/sqs-queues", label: "SQS queues", icon: InboxIcon },
  { group: "system", order: 40, to: "/history", label: "History", icon: HistoryIcon },
];
