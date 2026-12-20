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
  return win === "all" ? "All kept" : `Last ${win}`;
}

/** The Diagnostics page's URL state: core's lines, or with `edge` that edge's (its `process`'s, picket-edge by default). Follow is on unless `follow` is false. */
export interface DiagnosticsSearch {
  edge?: string;
  process?: EdgeProcess;
  severity?: Severity;
  window?: DiagWindow;
  q?: string;
  follow?: boolean;
}

export function parseDiagnosticsSearch(s: Record<string, unknown>): DiagnosticsSearch {
  const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);
  return {
    edge: str(s.edge),
    process: PROCESSES.find((v) => v === s.process),
    severity: SEVERITIES.find((v) => v === s.severity),
    window: WINDOWS.find((v) => v === s.window),
    q: str(s.q),
    follow: s.follow === false || s.follow === "false" ? false : undefined,
  };
}
