import type { components } from "@/api/schema";

export type Severity = components["schemas"]["DiagSeverity"];
export const SEVERITIES: Severity[] = ["error", "warn", "info", "debug", "trace"];
export const WINDOWS = ["15m", "1h", "6h", "24h"] as const;
export type DiagWindow = (typeof WINDOWS)[number];
export const WINDOW_SECONDS: Record<DiagWindow, number> = {
  "15m": 900,
  "1h": 3600,
  "6h": 21600,
  "24h": 86400,
};

/** The Diagnostics page's URL state: core's lines, or with `edge` that edge's. Follow is on unless `follow` is false. */
export interface DiagnosticsSearch {
  edge?: string;
  severity?: Severity;
  window?: DiagWindow;
  q?: string;
  follow?: boolean;
}

export function parseDiagnosticsSearch(s: Record<string, unknown>): DiagnosticsSearch {
  const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);
  return {
    edge: str(s.edge),
    severity: SEVERITIES.find((v) => v === s.severity),
    window: WINDOWS.find((v) => v === s.window),
    q: str(s.q),
    follow: s.follow === false || s.follow === "false" ? false : undefined,
  };
}
