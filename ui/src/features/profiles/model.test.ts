// A profile's model (features/profiles/model.ts): values and the paths set here, the checks core
// makes, the moves between the trial and the block list, and what a trial records.
import { describe, expect, it } from "vitest";
import type { BundleDef, LookupProviderDef, ProfileDef } from "@/api/types";
import { mergeIntents, overlapsOf } from "@/features/lists/inherit";
import {
  COLOURS,
  PROFILE_LAYERS,
  nextColour,
  bodyOf,
  copyOf,
  enforceTrial,
  fieldOf,
  hiddenWhy,
  isSet,
  moved,
  overridesOf,
  profileBlockedWarnings,
  profileWarnings,
  soundValues,
  stopTrial,
  trialChoices,
  trialCoverage,
  validateProfile,
  valueWords,
  valuesOf,
  withOverride,
  type ProfileValues,
} from "./model";

const ctx = { creating: false, existingIds: [] };
const base = (over: Partial<ProfileDef> = {}, overrides: string[] = []): ProfileValues => valuesOf({ id: "kids", name: "Kids", ...over }, overrides);

describe("a profile's values", () => {
  it("fills in core's defaults, and sends back the saved profile's own keys", () => {
    const v = valuesOf({ id: "kids", name: "Kids" });
    expect(v).toMatchObject({ upstream_group: "cloudflare-security", query_log: "all", before_answer_budget_ms: 150, block_response: { type: "null_ip", ttl: 10, ipv4: null, ipv6: null }, ttl: { min: 0, max: 300 }, traffic_alerts: { lookup_providers: null } });
    // A save sends the profile's intent (#71): its identity and relationships, nothing it inherits.
    expect(bodyOf({ ...v, name: " Kids " }, { id: "kids", system: true })).toEqual({ id: "kids", name: "Kids", dns_name: "kids", colour: "teal", allow: [], block: [], forward_zones: [], lookup_providers: [], trial_bundles: [] });
    // A list set to empty stays empty: it is a choice, not a missing value.
    expect(valuesOf({ traffic_alerts: { lookup_providers: [] } })).toMatchObject({ traffic_alerts: { lookup_providers: [] } });
  });

  it("copies a profile as a new one: everything but what identifies it or active trials, with an id from its new name", () => {
    expect(
      copyOf({
        id: "kids",
        dns_name: "children",
        name: "Kids",
        system: true,
        block: ["block-common"],
        trial_bundles: ["trial-extra"],
        query_log: "blocked_and_problems",
      }),
    ).toEqual({
      id: "kids-copy",
      dns_name: "kids-copy",
      name: "Kids copy",
      block: ["block-common"],
      query_log: "blocked_and_problems",
    });
  });

  it("finds the field a problem path belongs to", () => {
    expect(fieldOf("block.2")).toBe("block");
    expect(fieldOf("lookup_providers[0].provider")).toBe("lookup_providers");
    expect(fieldOf("block_response")).toBe("block_response.type");
    expect(fieldOf("block_response.ttl")).toBe("block_response.ttl");
    expect(fieldOf("temporary_allows.max_duration")).toBe("temporary_allows.max_duration");
    expect(fieldOf("nope")).toBeNull();
  });
});

describe("where a setting's value comes from", () => {
  it("says a profile's forward zones in words, an empty list in words no zone id can be (#149)", () => {
    expect(valueWords("forward_zones", base({ forward_zones: ["lan", "home"] }))).toBe("lan, home");
    expect(valueWords("forward_zones", base())).toBe("no forward zone");
  });

  it("names bundles, lookup providers and the upstream group", () => {
    const names: Record<string, string> = { b1: "Everyday", p1: "Reputation", g1: "Family DNS" };
    const nameOf = (_: string, id: string) => names[id] ?? id;
    expect(valueWords("block", base({ block: ["b1", "gone"] }), nameOf)).toBe("Everyday, gone");
    expect(valueWords("lookup_providers", base({ lookup_providers: [{ provider: "p1" }] }), nameOf)).toBe("Reputation");
    expect(valueWords("upstream_group", base({ upstream_group: "g1" }), nameOf)).toBe("Family DNS");
  });

  it("keeps the paths a stored intent sets, a blocked reply and the TTL range whole", () => {
    expect(overridesOf({ id: "kids", name: "Kids", block: ["b"], query_log: "blocked_and_problems", temporary_allows: { max_duration: "2h" }, block_response: { type: "nxdomain" }, ttl: { max: 60 } })).toEqual(["block_response", "query_log", "temporary_allows.max_duration", "ttl"]);
    const v = base({}, ["block_response"]);
    expect(isSet("block_response.ttl", v)).toBe(true);
    expect(isSet("block", v)).toBe(false);
    expect(withOverride(v, "block_response.type", false).$overrides).toEqual([]);
    expect(withOverride(v, "ttl.min", true).$overrides).toEqual(["block_response", "ttl"]);
    expect(withOverride(v, "block", true)).toBe(v);
    expect(withOverride(v, "upstream_group", true).$overrides).toEqual(["block_response", "upstream_group"]);
  });
});

describe("the form's own checks", () => {
  it("checks a new profile's id as core does", () => {
    const check = (id: string) => validateProfile({ ...base(), id }, { creating: true, existingIds: ["default"] }).id;
    expect(check("")).toMatch(/Give the profile an id/);
    expect(check("Kids")).toMatch(/DNS label/);
    expect(check("kids-all")).toMatch(/not ending in -all/);
    expect(check("none")).toMatch(/not none/);
    expect(check("default")).toBe("Another profile has this id.");
    expect(check("kids-tablet")).toBeUndefined();
    // An existing profile's id is never checked: it cannot change.
    expect(validateProfile({ ...base(), id: "Odd" }, ctx).id).toBeUndefined();
  });

  it("checks a profile's DNS name on create and edit", () => {
    const check = (dns_name: string, creating = false) =>
      validateProfile({ ...base(), dns_name }, { creating, existingIds: ["default"], existingDnsNames: ["default", "family"] }).dns_name;
    expect(check("")).toMatch(/Give the profile a DNS name/);
    expect(check("Kids")).toMatch(/DNS label/);
    expect(check("-kids")).toMatch(/DNS label/);
    expect(check("none")).toBe("none is reserved.");
    expect(check("family")).toBe("Another profile uses this DNS name.");
    // Unlike internal id, a DNS name may end in -all.
    expect(check("kids-all")).toBeUndefined();
    expect(check("children", true)).toBeUndefined();
  });

  it("refuses a bundle listed twice, or both blocked with and on trial", () => {
    expect(validateProfile(base({ block: ["a", "a"] }), ctx).block).toBe("a is listed twice.");
    expect(validateProfile(base({ block: ["a"], trial_bundles: ["a"] }), ctx).trial_bundles).toMatch(/also in the block list/);
    expect(validateProfile(base({ lookup_providers: [{ provider: "q9" }, { provider: "q9" }] }), ctx).lookup_providers).toBe("q9 is attached twice.");
  });

  it("checks only the settings that apply", () => {
    // A lookup budget matters only with a lookup asked before answering.
    expect(validateProfile({ ...base(), before_answer_budget_ms: null }, ctx).before_answer_budget_ms).toBeUndefined();
    expect(validateProfile({ ...base({ lookup_providers: [{ provider: "q9", timing: "before_answer" }] }), before_answer_budget_ms: 0 }, ctx).before_answer_budget_ms).toMatch(/1 to 10,000/);
    // A custom address needs an address; another blocked reply needs none.
    expect(validateProfile(base({ block_response: { type: "custom_ip" } }), ctx)["block_response.ipv4"]).toMatch(/needs an IPv4 address/);
    expect(validateProfile(base({ block_response: { type: "custom_ip", ipv4: "192.168.1.5" } }), ctx)).toEqual({});
    expect(validateProfile(base({ block_response: { type: "custom_ip", ipv4: "nope" } }), ctx)["block_response.ipv4"]).toMatch(/Not an IPv4 address/);
    // As strictly as core parses them (#146): no leading zero in IPv4, one well-formed IPv6 address.
    expect(validateProfile(base({ block_response: { type: "custom_ip", ipv4: "192.168.01.5" } }), ctx)["block_response.ipv4"]).toMatch(/Not an IPv4 address/);
    expect(validateProfile(base({ block_response: { type: "custom_ip", ipv6: "fd00:::2" } }), ctx)["block_response.ipv6"]).toMatch(/Not an IPv6 address/);
    expect(validateProfile(base({ block_response: { type: "custom_ip", ipv4: "192.168.1.5", ipv6: "fd00::2" } }), ctx)).toEqual({});
    // A malformed address behind another blocked reply is not sent: the saved one (or none) is.
    const hidden = { ...base(), block_response: { type: "null_ip", ttl: 10, ipv4: "010.0.0.1", ipv6: "fd00:::2" } };
    expect(soundValues(hidden, { id: "kids", block_response: { type: "custom_ip", ipv4: "10.0.0.1" } }).block_response).toEqual({ type: "null_ip", ttl: 10, ipv4: "10.0.0.1", ipv6: null });
    // Temporary-allow limits only when devices can allow.
    expect(validateProfile(base({ temporary_allows: { self_service: false, max_duration: "10s" } }), ctx)).toEqual({});
    expect(validateProfile(base({ temporary_allows: { self_service: true, max_duration: "0s" } }), ctx)).toEqual({});
    expect(validateProfile(base({ temporary_allows: { self_service: true, max_duration: "72h" } }), ctx)).toEqual({});
    // As core parses it: a plain number is seconds, and there are no fractions.
    expect(validateProfile(base({ temporary_allows: { self_service: true, max_duration: "5400" } }), ctx)).toEqual({});
    expect(validateProfile(base({ temporary_allows: { self_service: true, max_duration: "1.5h" } }), ctx)["temporary_allows.max_duration"]).toBe("0s to deny, or from 1 minute to 72 hours.");
    expect(validateProfile(base({ temporary_allows: { self_service: true, max_duration: "10s" } }), ctx)["temporary_allows.max_duration"]).toBe("0s to deny, or from 1 minute to 72 hours.");
    expect(validateProfile(base({ temporary_allows: { self_service: true, max_duration: "73h" } }), ctx)["temporary_allows.max_duration"]).toBe("0s to deny, or from 1 minute to 72 hours.");
    expect(validateProfile(base({ ttl: { min: 600, max: 300 } }), ctx)["ttl.max"]).toMatch(/cannot be shorter/);
  });

  it("checks every limit of a field the form shows, an empty one included", () => {
    const shown = base({ lookup_providers: [{ provider: "q9", timing: "before_answer" }], temporary_allows: { self_service: true } });
    const empty: ProfileValues = {
      ...shown,
      before_answer_budget_ms: null,
      block_response: { ...shown.block_response, ttl: null },
      temporary_allows: { ...shown.temporary_allows, max_duration: null },
      ttl: { min: null, max: null },
    };
    expect(Object.keys(validateProfile(empty, ctx)).sort()).toEqual(["before_answer_budget_ms", "block_response.ttl", "temporary_allows.max_duration", "ttl.max", "ttl.min"]);
    // The same values with the choices that hide two of them: only what is shown is reported.
    const hidden: ProfileValues = { ...empty, lookup_providers: [], temporary_allows: { ...empty.temporary_allows, self_service: false } };
    expect(Object.keys(validateProfile(hidden, ctx)).sort()).toEqual(["block_response.ttl", "ttl.max", "ttl.min"]);
  });

  it("accepts every limit's ends and nothing past them", () => {
    const shown = { ...base(), temporary_allows: { self_service: true, ips: false, max_duration: "1h" }, lookup_providers: [{ provider: "p", timing: "before_answer" }] } as unknown as ProfileValues;
    const problems = (over: object) => Object.keys(validateProfile({ ...shown, ...over }, ctx));
    const allows = (max_duration: string) => ({ temporary_allows: { ...shown.temporary_allows, max_duration } });
    const reply = (ttl: number) => ({ block_response: { ...shown.block_response, ttl } });
    for (const good of [
      { before_answer_budget_ms: 1 },
      { before_answer_budget_ms: 10_000 },
      reply(0),
      reply(86_400),
      allows("0s"),
      allows("60s"),
      allows("72h"),
      { ttl: { min: 0, max: 604_800 } },
      { ttl: { min: 604_800, max: 604_800 } },
      { name: "n".repeat(128) },
      { trial_bundles: Array.from({ length: 64 }, (_, i) => `b${i}`) },
    ]) {
      expect(problems(good), JSON.stringify(good)).toEqual([]);
    }
    for (const [over, field] of [
      [{ before_answer_budget_ms: 0 }, "before_answer_budget_ms"],
      [{ before_answer_budget_ms: 10_001 }, "before_answer_budget_ms"],
      [{ before_answer_budget_ms: 1.5 }, "before_answer_budget_ms"],
      [reply(-1), "block_response.ttl"],
      [reply(86_401), "block_response.ttl"],
      [allows("59s"), "temporary_allows.max_duration"],
      [allows("72h1s"), "temporary_allows.max_duration"],
      [{ ttl: { min: 0, max: 604_801 } }, "ttl.max"],
      [{ ttl: { min: 11, max: 10 } }, "ttl.max"],
      [{ name: "n".repeat(129) }, "name"],
      [{ name: "  " }, "name"],
      [{ upstream_group: "" }, "upstream_group"],
      [{ lookup_providers: [{ provider: "", timing: "before_answer" }] }, "lookup_providers"],
      [{ trial_bundles: Array.from({ length: 65 }, (_, i) => `b${i}`) }, "trial_bundles"],
    ] as const) {
      expect(problems(over), JSON.stringify(over)).toEqual([field]);
    }
  });

  it("says why the form shows no control for a field, by the choice that would show it", () => {
    const v = base();
    expect(hiddenWhy("before_answer_budget_ms", v)).toBe("not shown while no lookup provider is asked before answering");
    expect(hiddenWhy("before_answer_budget_ms", base({ lookup_providers: [{ provider: "q9", timing: "before_answer" }] }))).toBeNull();
    expect(hiddenWhy("block_response.ipv4", v)).toBe("not shown while Blocked reply is not Custom address");
    expect(hiddenWhy("temporary_allows.max_duration", v)).toBe("not shown while Temporary allows is not Self-service");
    expect(hiddenWhy("temporary_allows.max_duration", base({ temporary_allows: { self_service: true } }))).toBeNull();
    expect(hiddenWhy("ttl.min", v)).toBeNull();
  });
});

describe("what a save sends", () => {
  const saved: ProfileDef = { id: "kids", name: "Kids", before_answer_budget_ms: 400, temporary_allows: { self_service: false, max_duration: "2h" }, block_response: { type: "null_ip", ttl: 20 } };

  const all = ["before_answer_budget_ms", "block_response", "temporary_allows.max_duration", "temporary_allows.self_service"];

  it("sends the values set here as they are when core would accept every limit, and nothing it inherits", () => {
    const v = valuesOf(saved, all);
    const body = bodyOf(v, saved);
    expect(body).toMatchObject({ before_answer_budget_ms: 400, temporary_allows: { self_service: false, max_duration: "2h" }, block_response: { type: "null_ip", ttl: 20 } });
    expect(body).not.toHaveProperty("query_log");
    expect(body).not.toHaveProperty("ttl");
    const changed: ProfileValues = { ...v, temporary_allows: { ...v.temporary_allows, max_duration: "4h" } };
    expect(bodyOf(changed, saved)).toMatchObject({ temporary_allows: { max_duration: "4h" } });
  });

  it("sends the saved value in place of an empty or out-of-range limit, never null", () => {
    const v = valuesOf(saved, all);
    const body = bodyOf(
      {
        ...v,
        before_answer_budget_ms: null,
        block_response: { ...v.block_response, ttl: 100_000, ipv4: "nope" },
        temporary_allows: { ...v.temporary_allows, max_duration: "10s" },
      },
      saved,
    );
    expect(body).toMatchObject({ before_answer_budget_ms: 400, block_response: { ttl: 20 }, temporary_allows: { self_service: false, max_duration: "2h" } });
    expect(JSON.stringify(body)).not.toMatch(/"(before_answer_budget_ms|ttl|max_duration|min|max|ipv4)":null/);
  });

  it("sends core's default where there is no saved profile to take the value from", () => {
    const v = valuesOf({ id: "new", name: "New" }, ["before_answer_budget_ms", "temporary_allows.max_duration", "ttl"]);
    const body = bodyOf({ ...v, before_answer_budget_ms: null, temporary_allows: { ...v.temporary_allows, max_duration: null }, ttl: { min: null, max: null } });
    expect(body).toMatchObject({ before_answer_budget_ms: 150, temporary_allows: { max_duration: "1d" }, ttl: { min: 0, max: 300 } });
  });
});

describe("trial and block list", () => {
  it("enforces by moving the bundle from the trial list to the end of the block list", () => {
    const p = { block: ["a"], trial_bundles: ["t", "u"], name: "x" };
    expect(enforceTrial(p, "t")).toEqual({ block: ["a", "t"], trial_bundles: ["u"], name: "x" });
    expect(enforceTrial(p, "nope")).toBeNull();
    expect(stopTrial(p, "u")).toEqual({ block: ["a"], trial_bundles: ["t"], name: "x" });
    expect(stopTrial(p, "nope")).toBeNull();
  });

  it("moves a row one place, and leaves the list alone at its ends", () => {
    const l = ["a", "b", "c"];
    expect(moved(l, 2, -1)).toEqual(["a", "c", "b"]);
    expect(moved(l, 0, -1)).toBe(l);
    expect(moved(l, 2, 1)).toBe(l);
  });

  it("offers a trial only of regular block bundles the profile does not block with, outside its before-answering lookup scopes", () => {
    const bundles: BundleDef[] = [
      { id: "blocked", purpose: "block" },
      { id: "free", purpose: "block" },
      { id: "scoped", purpose: "block" },
      { id: "by-provider", purpose: "block" },
      { id: "allow", purpose: "allow" },
      { id: "on-trial", purpose: "block" },
      { id: "generated-trial", purpose: "block", trial_profile: "other" },
    ];
    const providers = [{ id: "q9", scope: { include_bundles: ["by-provider"], exclude_bundles: [] } }] as unknown as LookupProviderDef[];
    const v = base({ block: ["blocked"], trial_bundles: ["on-trial"], lookup_providers: [{ provider: "q9", timing: "before_answer", exclude_bundles: ["scoped"] }] });
    expect(trialChoices(v, bundles, providers).map((c) => [c.bundle.id, c.blocked])).toEqual([
      ["blocked", "already blocks for this profile"],
      ["free", null],
      ["scoped", "in the scope of the before-answering lookup q9"],
      ["by-provider", "in the scope of the before-answering lookup q9"],
    ]);
    // Enforces Core's 64-bundle trial cap in validateProfile.
    const tooMany = base({ trial_bundles: Array.from({ length: 65 }, (_, i) => `t-${i}`) });
    expect(validateProfile(tooMany, ctx).trial_bundles).toMatch(/at most 64/i);
    // Asked after answering, the lookup runs on core: its scope does not need the bundle on an edge.
    const later = base({ lookup_providers: [{ provider: "q9", timing: "after_answer", exclude_bundles: ["scoped"] }] });
    expect(trialChoices(later, bundles, providers).find((c) => c.bundle.id === "scoped")?.blocked).toBeNull();
  });
});

describe("what a change warns of", () => {
  it("names the alerts that a log of blocked and problem queries loses", () => {
    const lossy = base({ query_log: "blocked_and_problems", traffic_alerts: { feed_categories: ["security"], lookup_providers: null } });
    expect(profileWarnings(lossy).query_log).toMatch(/a feed lists later.*DNSSEC audit.*other resolvers.*Choose All queries/);
    const noFeeds = { ...lossy, traffic_alerts: { ...lossy.traffic_alerts, feed_categories: [] } };
    expect(profileWarnings(noFeeds).query_log).toMatch(/^The DNSSEC audit.*other resolvers.*Choose All queries/);
    expect(profileWarnings({ ...lossy, query_log: "all" }).query_log).toBeUndefined();
  });

  it("warns that a new DNS name cuts off clients set up with the old one, and of each problem of a blocked reply", () => {
    const saved = base({ block: ["a", "b"], trial_bundles: ["t"], allow: ["ok"] });
    const renamed = { ...saved, dns_name: "children" };
    expect(profileWarnings(renamed, saved).basics).toMatch(/old DoH URL or DoT name will be refused/);
    expect(profileWarnings(saved, saved).basics).toBeUndefined();
    expect(profileWarnings(renamed).basics).toBeUndefined();
    // Blocked-reply warnings are independent: custom_ip with TTL > 890 surfaces both (#1311).
    const bothBlocked = base({
      block_response: { type: "custom_ip", ipv4: "192.0.2.5", ipv6: null, ttl: 1200 },
    });
    expect(profileBlockedWarnings(bothBlocked)).toHaveLength(2);
    expect(profileBlockedWarnings(bothBlocked)[0]).toMatch(/open no firewall entry/i);
    expect(profileBlockedWarnings(bothBlocked)[1]).toMatch(/at most 890 seconds/i);
    expect(profileWarnings(bothBlocked).blocked).toMatch(/open no firewall entry.*at most 890 seconds/i);
  });

  it("saves the block list, trials and lookups as one, and says so where an enforcement elsewhere is undone", () => {
    // The form was opened with t on trial. Elsewhere t was enforced; here the block list was reordered.
    const opened = { id: "kids", name: "Kids", block: ["a", "b"], trial_bundles: ["t"] };
    const mine = { ...opened, block: ["b", "a"] };
    const theirs = { ...opened, ...enforceTrial(opened, "t"), name: "Children" };
    expect(theirs).toMatchObject({ block: ["a", "b", "t"], trial_bundles: [] });
    // t is not left out of both lists.
    expect(mergeIntents(opened, mine, theirs, PROFILE_LAYERS)).toEqual({ ...mine, name: "Children" });
    expect(overlapsOf(opened, mine, theirs, PROFILE_LAYERS)).toEqual(["block", "trial_bundles"]);
    // A lookup asked before answering has the bundles in its scope: it goes with the two lists.
    const asked = { ...opened, lookup_providers: [{ provider: "q9", timing: "before_answer" }] };
    expect(mergeIntents(opened, mine, asked, PROFILE_LAYERS)).toEqual(mine);
    expect(overlapsOf(opened, mine, asked, PROFILE_LAYERS)).toEqual(["block", "lookup_providers"]);
  });
});

describe("what a trial records", () => {

  it("says what a trial records by the profile's query log now", () => {
    expect(trialCoverage("all")).toMatchObject({ tone: "ok" });
    expect(trialCoverage("blocked_and_problems").text).toMatch(/still collect matching queries/i);
    expect(trialCoverage("all").text).toMatch(/now logs all queries/);
  });
});

describe("nextColour", () => {
  it("is the first no profile has, then the one the fewest have", () => {
    const having = (...colours: string[]) => colours.map((colour) => ({ colour }) as ProfileDef);
    expect(nextColour([])).toBe("teal");
    expect(nextColour(having("teal", "orange"))).toBe("indigo");
    expect(nextColour(having(...COLOURS, "teal"))).toBe("indigo");
  });
});
