import type { components } from "@/api/schema";

export type Severity = components["schemas"]["DiagSeverity"];
export type EdgeProcess = components["schemas"]["EdgeProcess"];
export const PROCESSES: EdgeProcess[] = ["edge", "helper", "updater"];
export const SEVERITIES: Severity[] = ["error", "warn", "info", "debug", "trace"];
export const WINDOWS = ["15m", "1h", "6h", "24h", "72h", "all"] as const;
export type DiagWindow = (typeof WINDOWS)[number];
export type BoundedDiagWindow = Exclude<DiagWindow, "all">;
export const WINDOW_SECONDS: Record<BoundedDiagWindow, number> = {
  "15m": 900,
  "1h": 3600,
  "6h": 21600,
  "24h": 86400,
  "72h": 259200,
};
export const MAX_DIAG_QUERY_CHARS = 256;

export function diagWindowLabel(win: DiagWindow): string {
  if (win === "all") return "All kept";
  if (win === "15m") return "Last 15 minutes";
  return win === "1h" ? "Last hour" : `Last ${win.slice(0, -1)} hours`;
}
