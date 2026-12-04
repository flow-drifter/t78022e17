import { escapeControl } from "@/lib/text";
import type { LogDetail } from "./evidence";

type Trace = NonNullable<LogDetail["trace"]>;
export type Span = Trace["spans"][number];
export const words = (s: string) => escapeControl(s.replaceAll("_", " "));

function stoppedAtAnswer(attempt: Span, winner: Span) {
  const answered = winner.start_us + winner.duration_us;
  // An open span can be retained with the recorder's initial zero duration and "cancelled" outcome.
  return attempt.outcome === "cancelled" && attempt.duration_us > 0
    && (attempt.role === "hedge" || winner.role === "hedge")
    && attempt.start_us <= answered && answered <= attempt.start_us + attempt.duration_us;
}

/** Link both rows of an observed race to the resolver that answered it. */
export function raceWinners(trace: Trace, children: ReadonlyMap<number | null, Span[]>) {
  const winners = new Map<number, Span>();
  if (trace.truncated) return winners;
  for (const parent of trace.spans) {
    if (parent.operation !== "resolution" || parent.outcome !== "answer") continue;
    const attempts = (children.get(parent.id) ?? []).filter(s => s.operation === "upstream_attempt");
    const [winner, otherAnswer] = attempts.filter(s => s.outcome === "answer");
    if (!winner || otherAnswer) continue;
    for (const attempt of attempts.filter(s => stoppedAtAnswer(s, winner))) {
      winners.set(winner.id, winner);
      winners.set(attempt.id, winner);
    }
  }
  return winners;
}

function recordedOutcome(s: Span) {
  const parts = [];
  if (s.cached) parts.push("Cached");
  if (s.operation === "provider" && s.cached === false) parts.push("Live");
  if (s.role) parts.push(words(s.role));
  return [...parts, words(s.outcome)].join(" · ");
}

export function rowOutcome(s: Span, winner?: Span) {
  if (winner) return winner.id === s.id ? "Answered first" : "Stopped";
  if (s.operation !== "provider") return recordedOutcome(s);
  switch (s.outcome) {
    case "timeout": return s.role === "blocking" ? "Timed out · Blocking" : "Timed out";
    case "clean": return s.cached ? "Cached · Clean" : "Clean";
    default: return recordedOutcome(s);
  }
}
