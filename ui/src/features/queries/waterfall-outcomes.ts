import { escapeControl } from "@/lib/text";
import type { LogDetail } from "./evidence";

type Trace = NonNullable<LogDetail["trace"]>;
export type Span = Trace["spans"][number];
export const words = (s: string) => escapeControl(s.replaceAll("_", " "));

export type ResolverRace = { winner: Span; stopped: Span };

function resolverRace(attempts: Span[]): ResolverRace | undefined {
  const [winner, otherAnswer] = attempts.filter(s => s.outcome === "answer");
  const [stopped, otherCancellation] = attempts.filter(s => s.outcome === "cancelled");
  if (!winner || otherAnswer || !stopped || otherCancellation) return;
  const roles = [winner.role, stopped.role];
  if (!roles.includes("hedge") || !(roles.includes("primary") || roles.includes("retry"))) return;
  const answered = winner.start_us + winner.duration_us;
  // An open span can be retained with the recorder's initial zero duration and "cancelled" outcome.
  if (stopped.duration_us > 0 && stopped.start_us <= answered && answered <= stopped.start_us + stopped.duration_us) {
    return { winner, stopped };
  }
}

/** Link both rows of an observed race to the resolver that answered it. */
export function resolverRaces(trace: Trace, children: ReadonlyMap<number | null, Span[]>) {
  const races = new Map<number, ResolverRace>();
  if (trace.truncated) return races;
  for (const parent of trace.spans) {
    if (parent.operation !== "resolution" || parent.outcome !== "answer") continue;
    const attempts = (children.get(parent.id) ?? []).filter(s => s.operation === "upstream_attempt");
    const race = resolverRace(attempts);
    if (!race) continue;
    races.set(race.winner.id, race);
    races.set(race.stopped.id, race);
  }
  return races;
}

function recordedOutcome(s: Span) {
  const parts = [];
  if (s.cached) parts.push("Cached");
  if (s.operation === "provider" && s.cached === false) parts.push("Live");
  if (s.role) parts.push(words(s.role));
  return [...parts, words(s.outcome)].join(" · ");
}

export function rowOutcome(s: Span, race?: ResolverRace) {
  if (race) return race.winner.id === s.id ? "Answered first" : "Stopped";
  if (s.operation !== "provider") return recordedOutcome(s);
  switch (s.outcome) {
    case "timeout": return s.role === "blocking" ? "Timed out · Blocking" : "Timed out";
    case "clean": return s.cached ? "Cached · Clean" : "Clean";
    default: return recordedOutcome(s);
  }
}
