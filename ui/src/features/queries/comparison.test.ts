import { describe, expect, it } from "vitest";
import { comparisonCause, comparisonOutcome } from "./comparison";

describe("a logged block compared with the deciding feed's own exceptions", () => {
  it("says which change was tried", () => {
    expect(comparisonCause({ cause: "unsupported_exception" })).toMatch(/exception applied/);
    expect(comparisonCause({ cause: "answer_policy" })).toMatch(/exempts the name asked for/);
  });

  it("names the block that remains, with its stage, rule, feed and bundle", () => {
    const remaining = { stage: "cname", value: "cdn.later.example", bundle: "b-main", feed: "f-other", rule: "||later.example^" };
    expect(comparisonOutcome({ result: "blocked", remaining })).toBe(
      "Still blocked at cdn.later.example, a name the answer pointed to (CNAME), by ||later.example^ of feed f-other in bundle b-main.",
    );
  });

  it("tells a whole answer from a query blocked before resolution, and gives the reason it can't tell", () => {
    expect(comparisonOutcome({ result: "pass" })).toBe("Nothing else blocks the recorded answer.");
    expect(comparisonOutcome({ result: "candidate" })).toMatch(/before it was resolved/);
    expect(comparisonOutcome({ result: "inconclusive", reason: "evidence" })).toBe(
      "It can't be told: the answer is missing, truncated or was not kept whole.",
    );
    expect(comparisonOutcome({ result: "inconclusive", reason: "something new" })).toBe(
      "It can't be told: the evidence is incomplete.",
    );
  });
});
