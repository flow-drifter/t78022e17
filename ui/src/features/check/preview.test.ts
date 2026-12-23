// What a profile's lists say about a name, composed from each bundle's Explain answer in the
// edge's order (preview.ts). The cases are the edge's (apps/picket-edge/src/dns/filter.rs `ladder`,
// pipeline.rs); core's query preview (API-NEEDS A-16, #183) is to answer the same table.
import { describe, expect, it } from "vitest";
import type { Explanation, ForwardZoneDef, ProfileDef } from "@/api/types";
import { answersWithRecords, bundlesToExplain, headline, isAddress, isLocalZone, outcomeName, previewFromLists, underZone, validateBundleCheckInput, validateDomainInput, validateRecordedName, wireName, type Built, type LookupScope, type Preview } from "./preview";

const explained = (
  outcome: unknown,
  matches: { feed: string; rule: string; line?: number | null }[] = [],
  feed_runs: Record<string, number> = { f: 1 },
  built: Built = "same",
) => ({ outcome, matches, feed_runs, built }) as unknown as Explanation;
const none = explained("none");
const block = explained("block", [{ feed: "ads", rule: "||ads.example^", line: 12 }]);
const allow = explained("allow", [{ feed: "manual-allow", rule: "ads.example", line: 3 }]);
const exception = explained("exception", [{ feed: "ads", rule: "@@||ads.example^", line: 40 }]);
const rewrite = explained({ rewrite: { cname: "safe.example" } }, [{ feed: "safe", rule: "ads.example CNAME safe.example", line: 1 }]);
const mapping = explained({ host_mapping: ["192.0.2.7"] }, [{ feed: "hosts", rule: "192.0.2.7 ads.example", line: 2 }]);
const inScope = explained("in_scope");

const profile = (p: Partial<ProfileDef>): ProfileDef => ({ id: "kids", name: "Kids", ...p });
const run = (
  p: Partial<ProfileDef>,
  explanations: Record<string, Explanation | undefined>,
  more: { name?: string; zones?: ForwardZoneDef[]; lookups?: LookupScope[]; missing?: string[]; qtype?: string } = {},
): Preview =>
  previewFromLists({ name: more.name ?? "ads.example", profile: profile(p), forwardZones: more.zones ?? [], explanations, missing: more.missing, qtype: more.qtype }, more.lookups);
const results = (p: Preview) => p.steps.map((s) => `${s.step}:${s.id}=${s.result}`);

describe("the order the edge consults a profile's lists in", () => {
  it("allow bundles come first: the first allow decides, and nothing after it is consulted", () => {
    const p = run({ allow: ["a1", "a2"], block: ["b1"], trial_bundles: ["t1"] }, { a1: none, a2: allow, b1: block, t1: block }, { lookups: [{ provider: "q9", skips: [], onlyIn: [] }] });
    expect(p.decision).toEqual({ kind: "allow", bundle: "a2" });
    expect(results(p)).toEqual(["allow_bundle:a1=passes", "allow_bundle:a2=decides", "block_bundle:b1=skipped", "trial_bundle:t1=skipped", "lookup:q9=skipped"]);
    expect(p.steps[2]!.note).toBe("Allow bundles are checked before block bundles.");
    // A trial counts only requests the profile answers through its block bundles (core logs/trial.rs).
    expect(p.steps[3]!.note).toMatch(/^Not counted: an allow bundle/);
    expect(p.steps[4]!.note).toBe("Lookup providers are not asked after an allow bundle.");
    expect(headline(p, "ads.example", "Kids")).toBe("With today's list content, the lists of profile Kids allow ads.example: a2 matches (feed manual-allow, rule ads.example, line 3), and allow bundles are checked before block bundles.");
  });

  it("an allow bundle's block rule does not allow: only its allow outcome counts", () => {
    const p = run({ allow: ["a1"], block: ["b1"] }, { a1: block, b1: none });
    expect(p.decision).toEqual({ kind: "none", exception: null });
    expect(results(p)).toEqual(["allow_bundle:a1=passes", "block_bundle:b1=passes"]);
  });

  it("the first block bundle that blocks decides; later ones are not consulted", () => {
    const p = run({ block: ["b1", "b2", "b3"] }, { b1: none, b2: block, b3: block });
    expect(p.decision).toEqual({ kind: "block", bundle: "b2" });
    expect(results(p)).toEqual(["block_bundle:b1=passes", "block_bundle:b2=decides", "block_bundle:b3=skipped"]);
    expect(headline(p, "ads.example", "Kids")).toBe("With today's list content, the lists of profile Kids block ads.example: b2 matches first (feed ads, rule ||ads.example^, line 12).");
  });

  it("a rewrite or a host mapping decides too, as a replaced answer, never as a block", () => {
    for (const e of [rewrite, mapping]) {
      const p = run({ block: ["b1", "b2"] }, { b1: e, b2: block });
      expect(p.decision).toEqual({ kind: "replace", bundle: "b1", records: true });
      expect(results(p)).toEqual(["block_bundle:b1=decides", "block_bundle:b2=skipped"]);
      expect(headline(p, "ads.example", "Kids")).toMatch(/^With today's list content, the lists of profile Kids answer ads\.example with a replaced answer: a rule of b1 matches first/);
    }
  });

  it("an exception passes over its own bundle only: a later block bundle still blocks", () => {
    const p = run({ block: ["b1", "b2"] }, { b1: exception, b2: block });
    expect(p.decision).toEqual({ kind: "block", bundle: "b2" });
    expect(results(p)).toEqual(["block_bundle:b1=exception", "block_bundle:b2=decides"]);
    expect(p.steps[0]!.note).toMatch(/cancelled its own feed's block/);
  });

  it("an exception with no later match is 'no rule that blocks', named with the bundle of the exception", () => {
    const p = run({ block: ["b1", "b2"] }, { b1: exception, b2: none });
    expect(p.decision).toEqual({ kind: "none", exception: "b1" });
    expect(headline(p, "ads.example", "Kids")).toBe("With today's list content, the lists of profile Kids have no rule that blocks ads.example: an exception in b1 cancelled its own feed's block, and nothing else blocks it.");
  });

  it("no match anywhere is 'no rule', with the caveats that keep it from reading as 'allowed'", () => {
    const p = run({ allow: ["a1"], block: ["b1"] }, { a1: none, b1: inScope });
    expect(p.decision).toEqual({ kind: "none", exception: null });
    expect(headline(p, "ads.example", "Kids")).toBe("With today's list content, the lists of profile Kids have no rule for ads.example.");
    expect(p.could_change.join("\n")).toMatch(/200,000 pattern rules/);
    expect(p.could_change.join("\n")).toMatch(/The answer is checked too/);
    expect(p.could_change.join("\n")).toMatch(/temporary allow/);
    expect(p.could_change.join("\n")).toMatch(/Edges match the bundle versions they have applied/);
  });

  it("a bundle that could not be read makes everything after it unknown, never a guess", () => {
    const p = run({ allow: ["a1"], block: ["b1", "b2"], trial_bundles: ["t1"] }, { a1: none, b1: undefined, b2: block, t1: block }, { lookups: [{ provider: "q9", skips: [], onlyIn: [] }] });
    expect(p.decision).toEqual({ kind: "unknown", bundle: "b1" });
    expect(results(p)).toEqual(["allow_bundle:a1=passes", "block_bundle:b1=unknown", "block_bundle:b2=skipped", "trial_bundle:t1=skipped", "lookup:q9=unknown"]);
    expect(headline(p, "ads.example", "Kids")).toMatch(/is not known: b1 could not be checked/);
    // A block found before the unreadable bundle still decides.
    expect(run({ block: ["b0", "b1"] }, { b0: block, b1: undefined }).decision).toEqual({ kind: "block", bundle: "b0" });
  });
});

describe("names no list is read for", () => {
  const zones = [
    { id: "lan", zone: "lan.example", group: "inside" },
    { id: "deep", zone: "printers.lan.example", group: "inside" },
    { id: "home", zone: "home.arpa", group: "inside" },
    { id: "other", zone: "example", group: "x" },
  ] as ForwardZoneDef[];

  it("the profile's longest forward zone takes the name before any list, lookup or answer check", () => {
    const p = run({ forward_zones: ["lan", "deep"], block: ["b1"], allow: ["a1"] }, { b1: block, a1: allow }, { name: "p1.printers.lan.example", zones, lookups: [{ provider: "q9", skips: [], onlyIn: [] }] });
    expect(p.decision).toEqual({ kind: "forward", zone: "deep", group: "inside" });
    expect(results(p)).toEqual(["forward_zone:deep=decides", "allow_bundle:a1=skipped", "block_bundle:b1=skipped", "lookup:q9=skipped"]);
    expect(p.could_change.join(" ")).toContain("The edge answers its own name");
    expect(headline(p, "p1.printers.lan.example", "Kids")).toContain("forward zone deep unless it is the edge's own name or core's");
    // A zone the profile does not use is not consulted, and a zone matches by whole labels.
    expect(run({ forward_zones: ["lan"], block: ["b1"] }, { b1: block }, { name: "x.example", zones }).decision.kind).toBe("block");
    expect(run({ forward_zones: ["lan"], block: ["b1"] }, { b1: block }, { name: "wlan.example", zones }).decision.kind).toBe("block");
  });

  it("keeps reserved names local and sends explicitly configured test names to their private group", () => {
    const profile = { forward_zones: ["lab", "reserved"] };
    const zones = [{ id: "lab", zone: "lab.test", group: "internal" }, { id: "reserved", zone: "invalid", group: "internal" }];
    for (const name of ["a.invalid", "OnIoN", "child.localhost"]) {
      const p = run(profile, {}, { name, zones });
      expect(p.decision.kind).toBe("local");
      expect(p.could_change).toEqual([]);
    }
    const local = run(profile, {}, { name: "other.test", zones });
    expect(local.decision.kind).toBe("local");
    expect(headline(local, "other.test", "Kids")).toContain("default answer");
    expect(local.could_change.join(" ")).toContain("The edge answers its own name and its direct children");
    expect(run(profile, {}, { name: "a.lab.test", zones }).decision).toEqual({ kind: "forward", zone: "lab", group: "internal" });
    const v6 = run(profile, {}, { name: "APP.LOCALHOST", qtype: "AAAA", zones });
    expect(headline(v6, "app.localhost", "Kids")).toContain("::1");
    expect(run(profile, {}, { name: "notlocalhost", zones }).decision.kind).toBe("none");
  });

  it("a .local or home.arpa name is answered by the edge itself, unless a forward zone of the profile covers it", () => {
    const p = run({ block: ["b1"] }, { b1: block }, { name: "printer.local", zones });
    expect(p.decision.kind).toBe("local");
    expect(results(p)).toEqual(["special_name:printer.local=decides", "block_bundle:b1=skipped"]);
    expect(headline(p, "printer.local", "Kids")).toMatch(/^The default answer for printer\.local is “no such name”/);
    expect(run({ forward_zones: ["home"], block: ["b1"] }, { b1: block }, { name: "nas.home.arpa", zones }).decision).toEqual({ kind: "forward", zone: "home", group: "inside" });
    expect(isLocalZone("local")).toBe(true);
    expect(isLocalZone("notlocal")).toBe(false);
    expect(underZone("A.Example.", "example")).toBe(true);
  });

  it("a reverse name carries the private-range caveat, while the profile answers those itself", () => {
    const name = "1.1.168.192.in-addr.arpa";
    expect(run({ block: ["b1"] }, { b1: none }, { name }).could_change.join("\n")).toMatch(/reverse name of a private-range address/);
    expect(run({ block: ["b1"], private_reverse: "upstream" }, { b1: none }, { name }).could_change.join("\n")).not.toMatch(/reverse name/);
  });
});

describe("bundles on trial, lookups and the checks of the answer", () => {
  it("a trial is counted after a rewrite that answers with records, and not after one that refuses", () => {
    // Core's `eligible` (logs/trial.rs): answered at step 3 or later; an rcode-only rewrite is a block.
    const trial = (outcome: unknown) => {
      const p = run({ block: ["b1"], trial_bundles: ["t1"] }, { b1: explained(outcome), t1: block });
      return { decision: p.decision, trial: p.steps.find((s) => s.step === "trial_bundle")! };
    };
    expect(trial({ rewrite: { cname: "safe.example" } })).toMatchObject({ decision: { kind: "replace", records: true }, trial: { result: "would_block" } });
    expect(trial({ host_mapping: ["203.0.113.7"] })).toMatchObject({ decision: { kind: "replace", records: true }, trial: { result: "would_block" } });
    expect(trial({ rewrite: { records: [[1, { ip: "203.0.113.7" }]] } }).trial.result).toBe("would_block");
    for (const refusal of [{ rewrite: { rcode: 3 } }, { rewrite: { records: [] } }]) {
      const r = trial(refusal);
      expect(r.decision).toMatchObject({ kind: "replace", records: false });
      expect(r.trial.result).toBe("skipped");
      expect(r.trial.note).toMatch(/counts as a block/);
    }
    expect(trial("block").trial).toMatchObject({ result: "skipped", note: "Not counted: the profile's own lists already block this name." });
    expect(answersWithRecords("block")).toBe(false);
  });

  it("a rewrite to an error is said as refusing the name, not as a replaced answer", () => {
    const p = run({ block: ["b1"] }, { b1: explained({ rewrite: { rcode: 3 } }) });
    expect(headline(p, "ads.example", "Kids")).toBe("With today's list content, the lists of profile Kids refuse ads.example: a rule of b1 matches first and answers with an error or an empty answer.");
  });

  it("a trial bundle's match is 'would block' only for a name the profile's own lists answer", () => {
    expect(results(run({ block: ["b1"], trial_bundles: ["t1", "t2"] }, { b1: none, t1: block, t2: none }))).toEqual(["block_bundle:b1=passes", "trial_bundle:t1=would_block", "trial_bundle:t2=passes"]);
    const blocked = run({ block: ["b1"], trial_bundles: ["t1"] }, { b1: block, t1: block });
    expect(results(blocked)).toEqual(["block_bundle:b1=decides", "trial_bundle:t1=skipped"]);
    expect(blocked.steps[1]!.note).toMatch(/already block this name/);
    // A trial's match never changes the decision.
    expect(run({ trial_bundles: ["t1"] }, { t1: block }).decision).toEqual({ kind: "none", exception: null });
  });

  it("a lookup is asked for a name no list decided, also after an exception, within its scope", () => {
    const scoped: LookupScope[] = [
      { provider: "any", skips: [], onlyIn: [] },
      { provider: "skips-b1", skips: ["b1"], onlyIn: [] },
      { provider: "only-s1", skips: [], onlyIn: [["s1"]] },
      { provider: "only-s2", skips: [], onlyIn: [["s2"]] },
      { provider: "unread", skips: [], onlyIn: [["gone"]] },
    ];
    const p = run({ block: ["b1"] }, { b1: exception, s1: inScope, s2: none }, { lookups: scoped });
    // An exception is not "in" a bundle (filter.rs `in_bundle`), so the lookup that skips b1 is still asked.
    expect(results(p).filter((r) => r.startsWith("lookup"))).toEqual(["lookup:any=asked", "lookup:skips-b1=asked", "lookup:only-s1=asked", "lookup:only-s2=skipped", "lookup:unread=unknown"]);
    expect(p.could_change.join("\n")).toMatch(/The lookup provider any is asked about this name and can block it\./);
    const inB1 = run({ block: ["b2"] }, { b2: none, b1: inScope }, { lookups: [scoped[1]!] });
    expect(results(inB1)).toEqual(["block_bundle:b2=passes", "lookup:skips-b1=skipped"]);
    // After a block the lists have decided.
    expect(results(run({ block: ["b1"] }, { b1: block }, { lookups: [scoped[0]!] }))).toEqual(["block_bundle:b1=decides", "lookup:any=skipped"]);
  });

  it("a lookup provider is called only for the query types of its scope; outside them only a verdict it already gave applies", () => {
    const a: LookupScope[] = [{ provider: "q9", skips: [], onlyIn: [], qtypes: ["A", "aaaa"] }];
    expect(results(run({}, {}, { lookups: a, qtype: "A" }))).toEqual(["lookup:q9=asked"]);
    expect(results(run({}, {}, { lookups: a, qtype: "aaaa" }))).toEqual(["lookup:q9=asked"]);
    const txt = run({}, {}, { lookups: a, qtype: "TXT" });
    expect(results(txt)).toEqual(["lookup:q9=skipped"]);
    expect(txt.steps[0]!.note).toBe("Not asked for TXT queries: its scope covers A, aaaa. A verdict it already gave for this name can still apply.");
    expect(txt.could_change.join("\n")).toMatch(/The lookup provider q9 is not asked for TXT queries, but a verdict it already gave for this name can still block it\./);
    expect(txt.could_change.join("\n")).not.toMatch(/is asked about this name/);
    // An empty list calls for no type; no provider is called for ANY; a scope that was not read says nothing.
    expect(run({}, {}, { lookups: [{ provider: "q9", skips: [], onlyIn: [], qtypes: [] }], qtype: "A" }).steps[0]!.note).toMatch(/its scope covers no query type/);
    expect(run({}, {}, { lookups: a, qtype: "ANY" }).steps[0]!.note).toMatch(/no provider is asked for ANY/);
    expect(results(run({}, {}, { lookups: [{ provider: "q9", skips: [], onlyIn: [] }], qtype: "TXT" }))).toEqual(["lookup:q9=asked"]);
    // The scope's bundles are checked first: a name in a bundle the lookup skips is skipped for that.
    expect(run({}, { s: inScope }, { lookups: [{ provider: "q9", skips: ["s"], onlyIn: [], qtypes: ["A"] }], qtype: "TXT" }).steps[0]!.note).toBe("The name is in a bundle this lookup skips.");
  });

  it("a lookup provider or a bundle that does not exist is skipped, as an edge skips it: never 'asked', never 'unknown'", () => {
    const gone = run({}, {}, { lookups: [{ provider: "removed", skips: [], onlyIn: [], missing: true }] });
    expect(results(gone)).toEqual(["lookup:removed=skipped"]);
    expect(gone.steps[0]!.note).toBe("This lookup provider does not exist: an edge skips it.");
    expect(gone.could_change.join("\n")).not.toMatch(/removed/);
    // A block bundle that does not exist does not stop the walk: the next one still decides.
    const p = run({ allow: ["a0"], block: ["b0", "b1"], trial_bundles: ["t0"] }, { b1: block }, { missing: ["a0", "b0", "t0"] });
    expect(results(p)).toEqual(["allow_bundle:a0=skipped", "block_bundle:b0=skipped", "block_bundle:b1=decides", "trial_bundle:t0=skipped"]);
    expect(p.steps[0]!.note).toBe("This bundle does not exist: an edge skips a bundle it does not hold.");
    expect(p.decision).toMatchObject({ kind: "block", bundle: "b1" });
    // With nothing else the lists have no rule, where an unread bundle would make it unknown.
    expect(run({ block: ["b0"] }, {}, { missing: ["b0"] }).decision).toEqual({ kind: "none", exception: null });
    expect(run({ block: ["b0"] }, {}).decision.kind).toBe("unknown");
    // A name is in no bundle that does not exist: a lookup that skips it is asked, one limited to it is not.
    const scope = run(
      {},
      {},
      {
        missing: ["s0"],
        lookups: [
          { provider: "skips", skips: ["s0"], onlyIn: [] },
          { provider: "only", skips: [], onlyIn: [["s0"]] },
        ],
      },
    );
    expect(results(scope)).toEqual(["lookup:skips=asked", "lookup:only=skipped"]);
  });

  it("says what the check cannot know: rules past what Explain reads, for every statement, and rules by source address without one", () => {
    const text = (p: Preview) => p.could_change.join("\n");
    expect(text(run({ block: ["b1"] }, { b1: none }))).toMatch(/Explain reads at most 200,000 pattern rules of a bundle: for a larger bundle “no rule” is not guaranteed\./);
    // A pattern exception Explain did not read would undo a block; a block it did not read would undo an allow's "no block".
    for (const p of [run({ block: ["b1"] }, { b1: block }), run({ allow: ["a1"] }, { a1: allow }), run({ block: ["b1"] }, { b1: rewrite })]) expect(text(p)).toMatch(/Explain reads at most 200,000 pattern rules of a bundle: in a larger bundle, a rule it did not read can change this\./);
    expect(text(run({ block: ["b1"] }, { b1: none }))).toMatch(/A rule limited to certain clients does not match in this check\./);
  });

  it("says when the answer is still checked: after an exception always, after an allow under response checks: all", () => {
    const text = (p: Preview) => p.could_change.join("\n");
    expect(text(run({ allow: ["a1"], response_checks: "all" }, { a1: allow }))).toMatch(/checks every answer.*even after an allow/);
    expect(text(run({ allow: ["a1"], response_checks: "skip_after_allow" }, { a1: allow }))).not.toMatch(/checks every answer/);
    for (const response_checks of ["skip_after_allow", "all"] as const) {
      expect(text(run({ block: ["b1"], response_checks }, { b1: exception }))).toMatch(/exception does not cover the answer.*still checked against the block lists/);
    }
  });

  it("surfaces Explain's built status: same, differs when feeds changed, or not_built", () => {
    const withBuilt = (built: Built) => run({ block: ["b1"] }, { b1: explained("block", [], { ads: 7, extra: 2 }, built) });
    expect(withBuilt("same").steps[0]!.built).toBe("same");
    expect(withBuilt("differs").steps[0]!.built).toBe("differs");
    expect(withBuilt("not_built").steps[0]!.built).toBe("not_built");
    expect(withBuilt("differs").could_change.join("\n")).toMatch(/The built version of b1 does not hold this list content yet/);
    expect(withBuilt("same").could_change.join("\n")).not.toMatch(/The built version of/);
  });

  it("is shaped like core's preview answer, and says its content is none of core's policies", () => {
    const p = run({ block: ["b1"] }, { b1: block });
    expect(Object.keys(p).sort()).toEqual(["could_change", "decision", "policy", "steps"]);
    expect(p.policy).toEqual({ kind: "current_feed_content" });
  });

  it("matches Core/Edge block_response and address family rules for hosts mappings and trial eligibility (#1309)", () => {
    const v4Only = explained({ host_mapping: ["192.0.2.10"] });
    const v6Only = explained({ host_mapping: ["2001:db8::10"] });
    const mixed = explained({ host_mapping: ["192.0.2.10", "2001:db8::10"] });

    // null_ip + matching family rewrites and stays eligible for trials.
    const aRewrite = run(
      { block: ["b1"], trial_bundles: ["t1"], block_response: { type: "null_ip", ttl: 60 } },
      { b1: v4Only, t1: block },
      { qtype: "A" },
    );
    expect(aRewrite.decision).toEqual({ kind: "replace", bundle: "b1", records: true });
    expect(results(aRewrite)).toEqual(["block_bundle:b1=decides", "trial_bundle:t1=would_block"]);

    const aaaaRewrite = run(
      { block: ["b1"], trial_bundles: ["t1"], block_response: { type: "null_ip", ttl: 60 } },
      { b1: v6Only, t1: block },
      { qtype: "AAAA" },
    );
    expect(aaaaRewrite.decision).toEqual({ kind: "replace", bundle: "b1", records: true });
    expect(results(aaaaRewrite)).toEqual(["block_bundle:b1=decides", "trial_bundle:t1=would_block"]);

    // Mixed addresses rewrite for both A and AAAA, but block for TXT.
    expect(
      run({ block: ["b1"], block_response: { type: "null_ip", ttl: 60 } }, { b1: mixed }, { qtype: "A" }).decision,
    ).toEqual({ kind: "replace", bundle: "b1", records: true });
    expect(
      run({ block: ["b1"], block_response: { type: "null_ip", ttl: 60 } }, { b1: mixed }, { qtype: "AAAA" }).decision,
    ).toEqual({ kind: "replace", bundle: "b1", records: true });
    const txtBlocked = run(
      { block: ["b1"], trial_bundles: ["t1"], block_response: { type: "null_ip", ttl: 60 } },
      { b1: mixed, t1: block },
      { qtype: "TXT" },
    );
    expect(txtBlocked.decision).toEqual({ kind: "block", bundle: "b1" });
    expect(results(txtBlocked)).toEqual(["block_bundle:b1=decides", "trial_bundle:t1=skipped"]);

    // IPv6-only mapping on A blocks and does not count trials; IPv4-only on AAAA blocks too.
    const v6OnA = run(
      { block: ["b1"], trial_bundles: ["t1"], block_response: { type: "null_ip", ttl: 60 } },
      { b1: v6Only, t1: block },
      { qtype: "A" },
    );
    expect(v6OnA.decision).toEqual({ kind: "block", bundle: "b1" });
    expect(results(v6OnA)).toEqual(["block_bundle:b1=decides", "trial_bundle:t1=skipped"]);

    const v4OnAAAA = run(
      { block: ["b1"], trial_bundles: ["t1"], block_response: { type: "null_ip", ttl: 60 } },
      { b1: v4Only, t1: block },
      { qtype: "AAAA" },
    );
    expect(v4OnAAAA.decision).toEqual({ kind: "block", bundle: "b1" });
    expect(results(v4OnAAAA)).toEqual(["block_bundle:b1=decides", "trial_bundle:t1=skipped"]);

    // Non-null_ip block responses (nxdomain, refused, custom_ip) always block and never count trials.
    for (const blockResponse of [
      { type: "nxdomain" as const, ttl: 60 },
      { type: "refused" as const, ttl: 60 },
      { type: "custom_ip" as const, ipv4: "192.0.2.5", ttl: 60 },
    ]) {
      const p = run(
        { block: ["b1"], trial_bundles: ["t1"], block_response: blockResponse },
        { b1: mixed, t1: block },
        { qtype: "A" },
      );
      expect(p.decision).toEqual({ kind: "block", bundle: "b1" });
      expect(results(p)).toEqual(["block_bundle:b1=decides", "trial_bundle:t1=skipped"]);
    }
  });
});

describe("what is asked", () => {
  it("asks about each bundle once: allow, block, trial and the bundles a lookup's scope names", () => {
    expect(bundlesToExplain(profile({ allow: ["a"], block: ["b", "a"], trial_bundles: ["t"] }), ["s", "b"])).toEqual(["a", "b", "t", "s"]);
    expect(bundlesToExplain(profile({}))).toEqual([]);
  });

  it("puts a name in the form it has in a request, and refuses what is not a name", () => {
    expect(wireName(" Ads.Example.COM. ")).toBe("ads.example.com");
    expect(wireName("bücher.example")).toBe("xn--bcher-kva.example");
    expect(wireName("https://ads.example/x")).toBeNull();
    expect(wireName("a b.example")).toBeNull();
    expect(wireName("")).toBeNull();
  });

  it("knows an address from a name: Explain would match an address as an answer's, not as a request", () => {
    for (const a of ["192.0.2.1", "2001:db8::1", "[2001:db8::1]", "::ffff:192.0.2.1"]) expect(isAddress(a)).toBe(true);
    for (const n of ["ads.example", "1.example", "192.0.2", "dead.beef"]) expect(isAddress(n)).toBe(false);
  });

  it("names an outcome that is an object by its key", () => {
    expect(outcomeName("block")).toBe("block");
    expect(outcomeName({ rewrite: { cname: "x" } })).toBe("rewrite");
    expect(outcomeName({ host_mapping: ["192.0.2.1"] })).toBe("host_mapping");
    expect(outcomeName(null)).toBe("other");
  });

  it("validates domain names strictly and allows strict IP literals only for bundle checks", () => {
    expect(validateDomainInput(" Ads.Example.NET. ")).toBe("ads.example.net");
    expect(validateDomainInput("_dmarc.example.net")).toBe("_dmarc.example.net");
    expect(validateDomainInput("bücher.example")).toBe("xn--bcher-kva.example");
    expect(validateDomainInput(`${"a".repeat(63)}.example.net`)).toBe(`${"a".repeat(63)}.example.net`);

    const badDomains = [
      "",
      "   ",
      "www..example.net",
      ".example.net",
      "example.net..",
      "-bad.example.net",
      "bad-.example.net",
      `${"a".repeat(64)}.example.net`,
      `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`,
      "http://ads.example.net",
      "ads.example.net/path",
      "bücher.example:8080",
      "192.0.2.1",
      "999.999.999.999",
      "2001:db8::1",
      "[2001:db8::1]",
    ];
    for (const bad of badDomains) {
      expect(validateDomainInput(bad), `domain should be rejected: ${bad}`).toBeNull();
    }

    // A record can hold a name spelled like an IPv4 address; the syntax and length checks stay.
    const numericNames = ["192.0.2.1", "999.999.999.999"];
    for (const name of numericNames) expect(validateRecordedName(name)).toBe(name);
    for (const bad of badDomains.filter((d) => !numericNames.includes(d))) {
      expect(validateRecordedName(bad), `recorded name should be rejected: ${bad}`).toBeNull();
    }
    expect(validateRecordedName(" Ads.Example.NET. ")).toBe("ads.example.net");

    expect(validateBundleCheckInput("ads.example.net")).toBe("ads.example.net");
    expect(validateBundleCheckInput("192.0.2.1")).toBe("192.0.2.1");
    expect(validateBundleCheckInput("2001:db8::1")).toBe("2001:db8::1");
    expect(validateBundleCheckInput("[2001:db8::1]")).toBe("2001:db8::1");
    for (const bad of ["www..example.net", "foo/bar", "999.999.999.999", "01.2.3.4", "2001:db8:::1", `${"a".repeat(64)}.example.net`]) {
      expect(validateBundleCheckInput(bad), `bundle check should reject: ${bad}`).toBeNull();
    }
  });
});
