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

/** One step: it starts where the last one ended, and the next starts beside it if it is not waited for. */
type Step = Omit<Span, "id" | "start_us"> & { beside?: boolean };
const step = (operation: string, duration_us: number, outcome: string, more: Partial<Step> = {}): Step => ({ operation, duration_us, outcome, ...more });

const lookupStep = (l: Schemas["LookupView"]): Step =>
  step("provider", l.ms === null ? 2 : l.ms * 1000, "clean", { source: l.provider, role: "nonblocking", cached: l.ms === null, fail_mode: "open", beside: true });

/** The steps between the filter and the reply: none for a query the edge answered by itself. `first` is the first one's id. */
function answerSteps(r: LogRecord, first: number): Step[] {
  const u = upstreamOf(r);
  if (!u) return [];
  const steps = lookupsOf(r).map(lookupStep);
  steps.push(step("answer_cache", 3, u.cached ? "fresh" : "miss", { source: u.group }));
  if (!u.cached) {
    const outcome = u.cause ?? "answer";
    const parent = first + steps.length;
    steps.push(
      step("resolution", u.ms * 1000, outcome, { source: u.group, beside: true }),
      step("upstream_attempt", u.ms * 1000, outcome, { parent, source: u.upstream ?? "cloudflare--dot-v4a", role: "primary" }),
    );
  }
  if (r.decision === "allow") steps.push(step("response_checks", 5, "pass"), step("firewall", 4, "allowed"));
  return steps;
}

function filterOutcome(r: LogRecord) {
  if (r.decision === "block") return "block";
  if (r.decision === "rewrite") return "rewrite";
  return r.reason ? "allow" : "pass";
}

/** The record's request waterfall, as the edge draws it. */
export function traceOf(r: LogRecord & { traceTruncated?: boolean }): Schemas["RequestTrace"] {
  const us = r.us as { filter: number; total: number };
  const steps =
    r.decision === "refused"
      ? [step("admission", 4, "refused")]
      : [step("admission", 4, "admitted"), step("query_filter", us.filter, filterOutcome(r)), ...answerSteps(r, 2)];
  let at = 0;
  const spans = [...steps, step("reply", 4, "ready")].map(({ beside, ...s }, id): Span => {
    const start_us = at;
    if (!beside) at += s.duration_us;
    return { id, start_us, ...s };
  });
  return { spans, truncated: r.traceTruncated ?? false, delivery: { start_us: us.total, end_us: us.total + 40, outcome: r.proto === "doh" ? "http_handoff" : "sent" } };
}
