// What a query record's page shows beside the record itself: the time each step took, and the
// lookup the Kids profile makes before it answers (demo/protect.ts). Both follow from what the
// record says, so the steps fit in its time and end in its answer.
import type { components } from "../src/api/schema";
import type { LogRecord } from "../src/api/types";

type Schemas = components["schemas"];
type Span = Schemas["TraceSpan"];

/** What the edge spends besides the filter and the upstream's answer: the steps `traceOf` draws after them. */
export const STEPS_US = 20;

const upstreamOf = (r: LogRecord) => r.upstream as { cached: boolean; group: string; ms: number; upstream: string | null; cause?: string } | null;

/** The verdicts the record was answered with: an allowed or blocked name is not looked up. */
export function lookupsOf(r: LogRecord): Schemas["LookupView"][] {
  const u = upstreamOf(r);
  if (r.profile !== "kids" || r.reason || !u) return [];
  return [{ provider: "q9", verdict: "clean", source: u.cached ? "cache" : "provider", ms: u.cached ? null : Math.ceil(u.ms / 2), score: null, reason: null, detail: null, timed_out: false, retry: false }];
}

/** The record's request waterfall, as the edge draws it. */
export function traceOf(r: LogRecord): Schemas["RequestTrace"] {
  const us = r.us as { filter: number; total: number };
  const u = upstreamOf(r);
  const spans: Span[] = [];
  let at = 0;
  /** Adds a step that starts where the last one ended, unless it runs beside the next (`wait` false). */
  const step = (operation: string, duration_us: number, outcome: string, more: Partial<Span> = {}, wait = true) => {
    spans.push({ id: spans.length, operation, start_us: at, duration_us, outcome, ...more });
    if (wait) at += duration_us;
  };
  step("admission", 4, r.decision === "refused" ? "refused" : "admitted");
  if (r.decision !== "refused") {
    const listed = r.reason ? "allow" : "pass";
    step("query_filter", us.filter, r.decision === "block" ? "block" : listed);
  }
  if (u) {
    for (const l of lookupsOf(r)) step("provider", l.ms === null ? 2 : l.ms * 1000, "clean", { source: l.provider, role: "nonblocking", cached: l.ms === null, fail_mode: "open" }, false);
    step("answer_cache", 3, u.cached ? "fresh" : "miss", { source: u.group });
    if (!u.cached) {
      const outcome = u.cause ?? "answer";
      step("resolution", u.ms * 1000, outcome, { source: u.group }, false);
      step("upstream_attempt", u.ms * 1000, outcome, { parent: spans.length - 1, source: u.upstream ?? "cloudflare--dot-v4a", role: "primary" });
    }
    if (r.decision === "allow") {
      step("response_checks", 5, "pass");
      step("firewall", 4, "allowed");
    }
  }
  step("reply", 4, "ready");
  return { spans, truncated: false, delivery: { start_us: us.total, end_us: us.total + 40, outcome: r.proto === "doh" ? "http_handoff" : "sent" } };
}
