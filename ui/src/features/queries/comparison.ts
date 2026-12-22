// What core found when it compared a logged block with one change to the deciding feed alone
// (docs/decisions/0320): the words for a record's `attribution.comparisons`.
import type { LogDetail } from "@/api/types";
import { stageText } from "./reason";

export type Comparison = NonNullable<LogDetail["attribution"]>["comparisons"][number];

const INCONCLUSIVE: Record<string, string> = {
  not_reproduced: "replay did not reproduce the logged decision",
  evidence: "the answer is missing, truncated or was not kept whole",
  temporary_allow: "a temporary allow decided part of the answer",
  versions: "the gateway was between two versions of a bundle",
  budget: "the answer has too many values that this feed's rules concern",
};

/** The change that was tried. */
export function comparisonCause(c: Pick<Comparison, "cause">): string {
  return c.cause === "answer_policy"
    ? "Without this feed's checks of the answer, since it exempts the name asked for"
    : "With this exception applied, which the shared bundle leaves out";
}

/** What the change would have done to the recorded answer. */
export function comparisonOutcome(c: Pick<Comparison, "result" | "reason" | "remaining">): string {
  switch (c.result) {
    case "pass":
      return "Nothing else blocks the recorded answer.";
    case "candidate":
      return "The query was blocked before it was resolved, and nothing else blocks its name. What the answer would have been isn't known.";
    case "blocked": {
      const left = c.remaining;
      if (!left) return "Another block remains.";
      return `Still blocked at ${left.value}, ${stageText(left.stage)}, by ${left.rule} of feed ${left.feed} in bundle ${left.bundle}.`;
    }
    default:
      return `It can't be told: ${INCONCLUSIVE[c.reason ?? ""] ?? "the evidence is incomplete"}.`;
  }
}
