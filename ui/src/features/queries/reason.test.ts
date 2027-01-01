import { describe, expect, it } from "vitest";
import { reasonWords, stageText, uncheckedWords } from "./reason";

// A record's reason in words.

describe("why a query got its decision", () => {
  it("names the bundle and the entry, and says whether it blocked, allowed or rewrote", () => {
    const block = reasonWords("block", { step: 3, bundle: "b1", key: "ads.example" }, "kids");
    expect(block.short).toBe("Block bundle");
    expect(block.subject).toEqual({ kind: "bundle", id: "b1" });
    expect(block.sentence).toBe("The block bundle b1 matched on the entry ads.example, and the profile kids uses that bundle, so the query was blocked.");
    expect(reasonWords("allow", { step: 2, bundle: "ok" }).sentence).toBe("The allow bundle ok matched, so the query was allowed even if a block bundle lists the name.");
    expect(reasonWords("rewrite", { bundle: "b1" }).short).toBe("Rewrite rule");
  });

  it("calls what decided by its name, and still points to it by its ID", () => {
    const names: Record<string, string> = { b1: "Everyday", p1: "Reputation", kids: "Children" };
    const nameOf = (_: string, id: string) => names[id] ?? id;
    const bundle = reasonWords("block", { step: 3, bundle: "b1" }, "kids", undefined, nameOf);
    expect(bundle.sentence).toBe("The block bundle Everyday matched, and the profile Children uses that bundle, so the query was blocked.");
    expect(bundle.subject).toEqual({ kind: "bundle", id: "b1" });
    const lookup = reasonWords("block", { step: 4, provider: "p1" }, "kids", [{ provider: "p1", verdict: "timeout" }], nameOf);
    expect(lookup.sentence).toContain("The lookup provider Reputation did not answer in time, and the profile Children blocks");
    expect(lookup.subject).toEqual({ kind: "provider", id: "p1" });
    expect(uncheckedWords("servfail", null, ["b1", "gone"], nameOf)?.sentence).toContain("against Everyday, gone, so");
  });

  it("says an exception rule passed the name over its own bundle only, not that an allow bundle matched", () => {
    // Step 3 with an answer: an exception inside a block bundle (edge dns/filter.rs `ladder`).
    const r = reasonWords("allow", { step: 3, bundle: "b1", key: "ads.example" }, "kids");
    expect(r.short).toBe("Exception rule");
    expect(r.subject).toEqual({ kind: "bundle", id: "b1" });
    expect(r.sentence).toBe("An exception rule in the block bundle b1 matched on the entry ads.example, which passes the name over that bundle only. No other block bundle of the profile kids blocked it, so the query was allowed.");
    expect(reasonWords("allow", { step: 2, bundle: "b1" }).short).toBe("Allow bundle");
  });

  it("says when the match was not on the name asked for, with what matched", () => {
    const r = reasonWords("block", { bundle: "b1", stage: "cname", value: "tracker.example" });
    expect(r.sentence).toContain("It matched a name the answer pointed to (CNAME) (tracker.example), not the name asked for.");
    expect(reasonWords("block", { bundle: "b1", stage: "query" }).sentence).not.toContain("not the name asked for");
    expect(reasonWords("block", { bundle: "b1", cold: true }).sentence).toContain("on-disk part");
  });

  it("names a lookup provider, a temporary allow, a forward zone and a name the edge answers", () => {
    expect(reasonWords("block", { kind: "lookup", provider: "lp1" })).toMatchObject({ short: "Lookup provider", subject: { kind: "provider", id: "lp1" } });
    const lookup = (verdict: string) =>
      reasonWords("block", { kind: "lookup", provider: "lp1" }, "kids", [
        { provider: "lp0", verdict: "block" },
        { provider: "lp1", verdict },
      ]);
    expect(lookup("block")).toMatchObject({ short: "Lookup provider" });
    expect(lookup("block").sentence).toContain("gave a block verdict");
    // Refused under fail mode closed: an outage of the provider, not its verdict.
    for (const [verdict, words] of [
      ["timeout", "did not answer in time"],
      ["error", "could not be asked, or its answer was an error"],
      ["rejected", "rejected the request, or is paused after rejecting an earlier one"],
      ["unknown", "had no verdict on the name"],
    ] as const) {
      expect(lookup(verdict)).toMatchObject({ short: "No lookup verdict", subject: { kind: "provider", id: "lp1" } });
      expect(lookup(verdict).sentence).toContain(`The lookup provider lp1 ${words}, and the profile kids blocks a query`);
      expect(lookup(verdict).sentence).not.toContain("gave a block verdict");
    }
    expect(reasonWords("allow", { kind: "temp_allow", allow_id: "a-7" })).toMatchObject({ short: "Temporary allow", subject: { kind: "allow", id: "a-7" } });
    expect(reasonWords("allow", { kind: "forward" }).short).toBe("Forward zone");
    expect(reasonWords("allow", { kind: "local" }).short).toBe("Answered by the edge");
  });

  it("says which bundles a refused name could not be checked against", () => {
    const r = uncheckedWords("servfail", null, ["b1", "b2"]);
    expect(r).toMatchObject({ short: "Refused: not checked", subject: { kind: "bundle", id: "b1" } });
    expect(r?.sentence).toContain("against b1, b2");
    expect(uncheckedWords("servfail", null, [])).toBeUndefined();
    expect(uncheckedWords("servfail", { step: 2, bundle: "ok" }, ["b1"])).toBeUndefined();
    expect(uncheckedWords("allow", null, ["b1"])).toBeUndefined();
  });

  it("says what is known when no reason was reported, and never invents a rule", () => {
    expect(reasonWords("allow", null).short).toBe("No rule matched");
    expect(reasonWords("allow", { step: 6 }, "kids").sentence).toBe("No rule of the bundles the profile kids uses matched, so the query was allowed.");
    expect(reasonWords("refused", undefined).short).toBe("Not admitted");
    expect(reasonWords("servfail", null).short).toBe("No answer");
    expect(reasonWords("block", null).short).toBe("Not reported");
    expect(reasonWords("block", {}).short).toBe("Not reported");
    expect(reasonWords("block", "text").short).toBe("Not reported");
  });

  it("puts every stage in words, also one it does not know", () => {
    expect(stageText("answer_ip")).toBe("an address in the answer");
    expect(stageText("svcb_hint")).toBe("an address hint in the answer (SVCB/HTTPS)");
    expect(stageText("svcb")).toBe("a target in the answer (SVCB/HTTPS)");
    expect(stageText("new_stage")).toBe("the new stage stage");
    expect(stageText(undefined)).toBe("the query");
  });
});
