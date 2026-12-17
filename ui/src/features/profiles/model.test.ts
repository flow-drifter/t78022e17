// A profile's model (features/profiles/model.ts): values and provenance, the checks core makes,
// the moves between the trial and the block list, staged changes in words, and how far a
// trial's figures can be trusted.
import { describe, expect, it } from "vitest";
import type { BundleDef, ConfigChange, LookupProviderDef, ProfileDef } from "@/api/types";
import { COUPLED_FIELDS, mergeKeepingMine } from "@/lib/merge";
import {
  COLOURS,
  nextColour,
  TRIAL_CAPS,
  TRIAL_DEVICE_ROWS,
  awaitingFirstBuild,
  bodyOf,
  changeLines,
  copyOf,
  effectiveScope,
  enforceTrial,
  fieldOf,
  hiddenWhy,
  intentOf,
  isSet,
  moved,
  overridesOf,
  profileWarnings,
  provenanceOf,
  soundValues,
  stopTrial,
  trialChoices,
  trialCoverage,
  trialDevices,
  trialNames,
  trialStart,
  trialTotal,
  unknownLimits,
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
    expect(v).toMatchObject({ upstream_group: "cloudflare", query_log: "all", before_answer_budget_ms: 150, block_response: { type: "null_ip", ttl: 10, ipv4: null, ipv6: null }, ttl: { min: 0, max: 300 }, traffic_alerts: { lookup_providers: null } });
    // A save sends the profile's intent (#71): its identity and relationships, nothing it inherits.
    expect(bodyOf({ ...v, name: " Kids " }, { id: "kids", system: true })).toEqual({ id: "kids", name: "Kids", dns_name: "kids", colour: "teal", allow: [], block: [], upstream_group: "cloudflare", forward_zones: [], lookup_providers: [], trial_bundles: [] });
    // A list set to empty stays empty: it is a choice, not a missing value.
    expect(valuesOf({ traffic_alerts: { lookup_providers: [] } })).toMatchObject({ traffic_alerts: { lookup_providers: [] } });
  });

  it("copies a profile as a new one: everything but what identifies it, with an id from its new name", () => {
    expect(copyOf({ id: "kids", dns_name: "children", name: "Kids", system: true, block: ["block-common"], query_log: "blocked_and_problems" })).toEqual({ id: "kids-copy", dns_name: "kids-copy", name: "Kids copy", block: ["block-common"], query_log: "blocked_and_problems" });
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

  it("is Set here when the profile's intent sets it (#71), with what it inherits in words", () => {
    expect(provenanceOf("query_log", base())).toEqual({ source: "default" });
    expect(provenanceOf("query_log", base({ query_log: "blocked_and_problems" }, ["query_log"]))).toEqual({ source: "override", inherited: "All queries" });
    expect(provenanceOf("firewall.grace_s", base({ firewall: { grace_s: 30 } }, ["firewall.grace_s"]))).toEqual({ source: "override", inherited: "120 seconds" });
    expect(provenanceOf("traffic_alerts.lookup_providers", base({ traffic_alerts: { lookup_providers: [] } }, ["traffic_alerts.lookup_providers"]))).toEqual({ source: "override", inherited: "every security lookup provider" });
    // A value set here that equals what it inherits is still set here; a value that differs but
    // is not set here is what the profile inherits (a release's other default).
    expect(provenanceOf("query_log", base({}, ["query_log"]))).toEqual({ source: "override", inherited: "All queries" });
    expect(provenanceOf("query_log", base({ query_log: "none" }))).toEqual({ source: "default" });
    // What Reset brings back is what core says the profile inherits.
    const inherited = valuesOf({ query_log: "none" });
    expect(provenanceOf("query_log", base({}, ["query_log"]), inherited)).toEqual({ source: "override", inherited: "No queries" });
  });

  it("keeps the paths a stored intent sets, a blocked reply and the TTL range whole", () => {
    expect(overridesOf({ id: "kids", name: "Kids", block: ["b"], query_log: "none", firewall: { grace_s: 30 }, block_response: { type: "nxdomain" }, ttl: { max: 60 } })).toEqual(["block_response", "firewall.grace_s", "query_log", "ttl"]);
    const v = base({}, ["block_response"]);
    expect(isSet("block_response.ttl", v)).toBe(true);
    expect(isSet("block", v)).toBe(false);
    expect(withOverride(v, "block_response.type", false).$overrides).toEqual([]);
    expect(withOverride(v, "ttl.min", true).$overrides).toEqual(["block_response", "ttl"]);
    expect(withOverride(v, "upstream_group", true)).toBe(v);
  });

  it("turns a whole profile into its intent: its relationships, and the behaviour it sets only", () => {
    const enforced = { id: "kids", name: "Kids", block: ["a", "t"], trial_bundles: [], query_log: "all", firewall: { grace_s: 120 } } as ProfileDef;
    expect(intentOf(enforced, { id: "kids", block: ["a"], query_log: "none" })).toEqual({ id: "kids", name: "Kids", block: ["a", "t"], trial_bundles: [], query_log: "none" });
  });

  it("gives no provenance to a name, a reference to another object, or a list of objects", () => {
    // The upstream group "cloudflare" is a reference to a system object, not a setting's default.
    for (const f of ["name", "id", "dns_name", "upstream_group", "block", "allow", "trial_bundles", "lookup_providers", "forward_zones"]) expect(provenanceOf(f, base())).toBeUndefined();
  });
});

describe("the form's own checks", () => {
  it("checks a new profile's id as core does", () => {
    const check = (id: string) => validateProfile({ ...base(), id }, { creating: true, existingIds: ["default"] }).id;
    expect(check("")).toMatch(/Give the profile an id/);
    expect(check("Kids")).toMatch(/DNS label/);
    expect(check("kids-all")).toMatch(/not ending in -all/);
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
    expect(validateProfile(base({ temporary_allows: { self_service: true, max_duration: "10s" } }), ctx)["temporary_allows.max_duration"]).toBe("From 1 minute to 24 days.");
    expect(validateProfile(base({ ttl: { min: 600, max: 300 } }), ctx)["ttl.max"]).toMatch(/cannot be shorter/);
  });

  it("checks every limit of a field the form shows, an empty one included", () => {
    const shown = base({ lookup_providers: [{ provider: "q9", timing: "before_answer" }], temporary_allows: { self_service: true }, firewall: { add_entries: true } });
    const empty: ProfileValues = {
      ...shown,
      before_answer_budget_ms: null,
      block_response: { ...shown.block_response, ttl: null },
      temporary_allows: { ...shown.temporary_allows, max_active: null, rate_per_hour: null, max_duration: null },
      firewall: { ...shown.firewall, grace_s: null },
      ttl: { min: null, max: null },
    };
    expect(Object.keys(validateProfile(empty, ctx)).sort()).toEqual(["before_answer_budget_ms", "block_response.ttl", "firewall.grace_s", "temporary_allows.max_active", "temporary_allows.max_duration", "temporary_allows.rate_per_hour", "ttl.max", "ttl.min"]);
    // The same values with the choices that hide five of them: only what is shown is reported.
    const hidden: ProfileValues = { ...empty, lookup_providers: [], temporary_allows: { ...empty.temporary_allows, self_service: false }, firewall: { ...empty.firewall, add_entries: false } };
    expect(Object.keys(validateProfile(hidden, ctx)).sort()).toEqual(["block_response.ttl", "ttl.max", "ttl.min"]);
  });

  it("says why the form shows no control for a field, by the choice that would show it", () => {
    const v = base();
    expect(hiddenWhy("before_answer_budget_ms", v)).toBe("not shown while no lookup provider is asked before answering");
    expect(hiddenWhy("before_answer_budget_ms", base({ lookup_providers: [{ provider: "q9", timing: "before_answer" }] }))).toBeNull();
    expect(hiddenWhy("block_response.ipv4", v)).toBe("not shown while Blocked reply is not Custom address");
    expect(hiddenWhy("temporary_allows.max_active", v)).toBe("not shown while Temporary allows is not Self-service");
    expect(hiddenWhy("temporary_allows.max_active", base({ temporary_allows: { self_service: true } }))).toBeNull();
    expect(hiddenWhy("firewall.grace_s", base({ firewall: { add_entries: false } }))).toBe("not shown while Open the firewall for answers is off");
    expect(hiddenWhy("firewall.grace_s", v)).toBeNull();
    expect(hiddenWhy("firewall.confirm_before_answer", base({ firewall: { add_entries: false } }))).toBe("not shown while Open the firewall for answers is off");
    expect(hiddenWhy("firewall.confirm_before_answer", v)).toBeNull();
    expect(hiddenWhy("ttl.min", v)).toBeNull();
  });
});

describe("what a save sends", () => {
  const saved: ProfileDef = { id: "kids", name: "Kids", before_answer_budget_ms: 400, temporary_allows: { self_service: false, max_active: 7, max_duration: "2h", rate_per_hour: 3 }, firewall: { add_entries: false, grace_s: 30 }, block_response: { type: "null_ip", ttl: 20 } };

  const all = ["before_answer_budget_ms", "block_response", "firewall.add_entries", "firewall.grace_s", "temporary_allows.max_active", "temporary_allows.max_duration", "temporary_allows.rate_per_hour", "temporary_allows.self_service"];

  it("sends the values set here as they are when core would accept every limit, and nothing it inherits", () => {
    const v = valuesOf(saved, all);
    const body = bodyOf(v, saved);
    expect(body).toMatchObject({ before_answer_budget_ms: 400, temporary_allows: { self_service: false, max_active: 7, max_duration: "2h", rate_per_hour: 3 }, firewall: { add_entries: false, grace_s: 30 }, block_response: { type: "null_ip", ttl: 20 } });
    expect(body).not.toHaveProperty("query_log");
    expect(body).not.toHaveProperty("ttl");
    expect(body.firewall).not.toHaveProperty("on_full");
    const changed: ProfileValues = { ...v, temporary_allows: { ...v.temporary_allows, max_active: 9 }, firewall: { ...v.firewall, grace_s: 0 } };
    expect(bodyOf(changed, saved)).toMatchObject({ temporary_allows: { max_active: 9 }, firewall: { grace_s: 0 } });
  });

  it("sends the saved value in place of an empty or out-of-range limit, never null", () => {
    const v = valuesOf(saved, all);
    const body = bodyOf(
      {
        ...v,
        before_answer_budget_ms: null,
        block_response: { ...v.block_response, ttl: 100_000, ipv4: "nope" },
        temporary_allows: { ...v.temporary_allows, max_active: null, max_duration: "10s", rate_per_hour: 20_000 },
        firewall: { ...v.firewall, grace_s: null },
      },
      saved,
    );
    expect(body).toMatchObject({ before_answer_budget_ms: 400, block_response: { ttl: 20 }, temporary_allows: { self_service: false, max_active: 7, max_duration: "2h", rate_per_hour: 3 }, firewall: { add_entries: false, grace_s: 30 } });
    expect(JSON.stringify(body)).not.toMatch(/"(before_answer_budget_ms|ttl|max_active|max_duration|rate_per_hour|grace_s|min|max|ipv4)":null/);
  });

  it("sends core's default where there is no saved profile to take the value from", () => {
    const v = valuesOf({ id: "new", name: "New" }, ["before_answer_budget_ms", "firewall.add_entries", "firewall.grace_s", "temporary_allows.max_active", "temporary_allows.max_duration", "temporary_allows.rate_per_hour", "ttl"]);
    const body = bodyOf({ ...v, before_answer_budget_ms: null, temporary_allows: { ...v.temporary_allows, max_active: null, max_duration: null, rate_per_hour: null }, firewall: { ...v.firewall, add_entries: false, grace_s: null }, ttl: { min: null, max: null } });
    expect(body).toMatchObject({ before_answer_budget_ms: 150, temporary_allows: { max_active: 50, max_duration: "1d", rate_per_hour: 20 }, firewall: { add_entries: false, grace_s: 120 }, ttl: { min: 0, max: 300 } });
  });
});

describe("confirming the firewall before answering", () => {
  it("is off unless the profile says so, and is sent as set while answers open the firewall", () => {
    expect(valuesOf({ id: "p", name: "P" }).firewall.confirm_before_answer).toBe(false);
    const on = valuesOf({ id: "p", name: "P", firewall: { confirm_before_answer: true } }, ["firewall.confirm_before_answer"]);
    expect(on.firewall).toMatchObject({ add_entries: true, confirm_before_answer: true });
    expect(bodyOf(on)).toMatchObject({ firewall: { confirm_before_answer: true } });
  });

  it("is sent off once answers no longer open the firewall: core refuses it there, and the form does not show it", () => {
    const on = valuesOf({ id: "p", name: "P", firewall: { confirm_before_answer: true } }, ["firewall.add_entries", "firewall.confirm_before_answer"]);
    const hidden: ProfileValues = { ...on, firewall: { ...on.firewall, add_entries: false } };
    expect(bodyOf(hidden)).toMatchObject({ firewall: { add_entries: false, confirm_before_answer: false } });
  });

  it("warns, as core does, when the grace is shorter than the longest answer lifetime", () => {
    const on = valuesOf({ id: "p", name: "P", ttl: { min: 0, max: 300 }, firewall: { confirm_before_answer: true, grace_s: 299 } });
    expect(profileWarnings(on).firewall).toMatch(/A grace of 300 seconds or more avoids the wait/);
    expect(profileWarnings({ ...on, firewall: { ...on.firewall, grace_s: 300 } }).firewall).toBeUndefined();
    // Not asked for, or nothing to confirm: no warning whatever the grace.
    expect(profileWarnings({ ...on, firewall: { ...on.firewall, confirm_before_answer: false } }).firewall).toBeUndefined();
    expect(profileWarnings({ ...on, firewall: { ...on.firewall, add_entries: false } }).firewall).toBeUndefined();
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

  it("offers a trial only of block bundles the profile does not block with, outside its before-answering lookup scopes", () => {
    const bundles: BundleDef[] = [{ id: "blocked", purpose: "block" }, { id: "free", purpose: "block" }, { id: "scoped", purpose: "block" }, { id: "by-provider", purpose: "block" }, { id: "allow", purpose: "allow" }, { id: "on-trial", purpose: "block" }];
    const providers = [{ id: "q9", scope: { include_bundles: ["by-provider"], exclude_bundles: [] } }] as unknown as LookupProviderDef[];
    const v = base({ block: ["blocked"], trial_bundles: ["on-trial"], lookup_providers: [{ provider: "q9", timing: "before_answer", exclude_bundles: ["scoped"] }] });
    expect(trialChoices(v, bundles, providers).map((c) => [c.bundle.id, c.blocked])).toEqual([
      ["blocked", "already blocks for this profile"],
      ["free", null],
      ["scoped", "in the scope of the before-answering lookup q9"],
      ["by-provider", "in the scope of the before-answering lookup q9"],
    ]);
    // Asked after answering, the lookup runs on core: its scope does not need the bundle on an edge.
    const later = base({ lookup_providers: [{ provider: "q9", timing: "after_answer", exclude_bundles: ["scoped"] }] });
    expect(trialChoices(later, bundles, providers).find((c) => c.bundle.id === "scoped")?.blocked).toBeNull();
  });

  it("joins a provider's scope with the attachment's as the edge applies them", () => {
    const provider = { id: "q9", scope: { include_bundles: ["a"], exclude_bundles: ["x"], qtypes: ["A", "AAAA"] } } as unknown as LookupProviderDef;
    expect(effectiveScope({ provider: "q9", timing: "before_answer", include_bundles: ["b"], exclude_bundles: ["y"] }, provider)).toEqual({ skips: ["x", "y"], onlyIn: [["a"], ["b"]], qtypes: ["A", "AAAA"] });
    expect(effectiveScope({ provider: "q9", timing: "before_answer", include_bundles: [], exclude_bundles: [] }, undefined)).toBeNull();
  });
});

describe("what a change does", () => {
  it("says each staged change in a sentence, and an enforcement as one", () => {
    const saved = base({ block: ["a", "b"], trial_bundles: ["t"], allow: ["ok"] });
    expect(changeLines(saved, saved)).toEqual([]);
    const enforced = { ...saved, ...enforceTrial(saved, "t") };
    expect(changeLines(saved, enforced)).toEqual(["t: from trial to enforcing. Names it matches are blocked for every device that gets this profile."]);
    expect(changeLines(saved, { ...saved, trial_bundles: [] })[0]).toMatch(/^Stops the trial of t\. No reply changes; its results stay/);
    expect(changeLines(saved, { ...saved, trial_bundles: ["t", "n"] })[0]).toMatch(/^Starts a trial of n: core counts what it would have blocked from then on/);
    expect(changeLines(saved, { ...saved, block: ["a"] })[0]).toMatch(/^Stops blocking with b/);
    expect(changeLines(saved, { ...saved, query_log: "none" })[0]).toMatch(/^Query log goes from All queries to No queries/);
    expect(changeLines(saved, { ...saved, ttl: { min: 0, max: 60 } })).toEqual(["Changes longest answer lifetime."]);
    // The same lookup providers in another order: said, with the order it takes (#71).
    const lp = (ids: string[]) => ids.map((provider) => ({ provider, timing: "after_answer" as const, include_bundles: [], exclude_bundles: [] }));
    const asked = base({ lookup_providers: lp(["a", "b", "c"]) });
    expect(changeLines(asked, { ...asked, lookup_providers: lp(["c", "a", "b"]) })).toEqual(["Lookup providers are asked in a new order: c, a, b."]);
    // Changing DNS name warns about clients using the old DoH/DoT address while keeping id and UniFi objects.
    const renamed = { ...saved, dns_name: "children" };
    expect(changeLines(saved, renamed)).toEqual([
      "DNS name changes from kids to children. Clients still set up with the old DoH URL or DoT name will be refused once edges apply this change. Its internal id and UniFi groups and tags stay.",
    ]);
    expect(profileWarnings(renamed, saved).basics).toMatch(/old DoH URL or DoT name will be refused/);
    expect(profileWarnings(saved, saved).basics).toBeUndefined();
    expect(profileWarnings(renamed).basics).toBeUndefined();
  });

  it("keeps the same words while a list is reordered further, and says what the order decides", () => {
    const saved = base({ block: ["a", "b", "c"] });
    const once = changeLines(saved, { ...saved, block: ["b", "a", "c"] });
    const twice = changeLines(saved, { ...saved, block: ["b", "c", "a"] });
    expect(once).toEqual(twice);
    expect(once[0]).toMatch(/The first that blocks or rewrites a name decides the reply/);
  });

  it("tells that saving mine over a change made elsewhere undoes an enforcement", () => {
    // The form was opened with t on trial. Elsewhere t was enforced; here the block list was reordered.
    const opened = base({ block: ["a", "b"], trial_bundles: ["t"] });
    const mine = { ...opened, block: ["b", "a"] };
    const theirs = { ...opened, ...enforceTrial(opened, "t") };
    const merged = mergeKeepingMine(opened, mine, theirs, COUPLED_FIELDS.profiles);
    expect(merged.replaced).toEqual([["block", "trial_bundles", "lookup_providers"]]);
    const lines = changeLines(theirs, merged.value);
    expect(lines.some((l) => l.startsWith("Stops blocking with t"))).toBe(true);
    expect(lines.some((l) => l.startsWith("Starts a trial of t"))).toBe(true);
  });
});

describe("how far a trial's figures can be trusted", () => {
  it("gives the total as exact below the per-hour read limit, else as a lower bound", () => {
    expect(trialTotal(199_999)).toEqual({ state: "ok", value: 199_999 });
    expect(trialTotal(TRIAL_CAPS.perHour)).toMatchObject({ state: "partial", value: 200_000 });
  });

  it("calls the names list whole when it is shorter than 100 rows and every match was read", () => {
    expect(trialNames(40, 12)).toMatchObject({ complete: true, note: "Every name it would have blocked in this time range: 12 names." });
    expect(trialNames(5_000, 100)).toMatchObject({ complete: false, note: "The 100 names with the most matches. There are 100 or more." });
    // Core's limit is on different names: only a full list can hide that it was reached.
    expect(trialNames(10_001, 100).note).toBe(
      "The 100 names with the most matches. There are 100 or more. Core collects at most 10,000 different names: with more matches than that, a name it met after those is missing however often it matched.",
    );
    // A short list holds every name core met, however many matches they had.
    expect(trialNames(150_000, 99)).toMatchObject({ complete: true, note: "Every name it would have blocked in this time range: 99 names." });
    // At the per-hour read limit matches may be unread: no list is whole.
    expect(trialNames(TRIAL_CAPS.perHour, 12)).toMatchObject({ complete: false });
    expect(trialNames(TRIAL_CAPS.perHour, 12).note).toMatch(/^With 200,000 matches or more, core may not have read them all: it reads at most 200,000 per hour of the log\. Names can be missing/);
  });

  it("says a devices row is a device or a source address, and states their number only when the list is whole", () => {
    // Core keys a match by the record's device, else by its source address: every match has a row.
    expect(trialDevices(40, 3, 12)).toEqual({ complete: true, note: `3 devices would have been affected in this time range. ${TRIAL_DEVICE_ROWS}` });
    expect(TRIAL_DEVICE_ROWS).toMatch(/Queries they could not tie to a device are listed under the source address they came from/);
    expect(trialDevices(40, 3, 12).note).not.toMatch(/in no row/);
    expect(trialDevices(0, 0, 0).note).toBe("No device would have been affected in this time range.");
    expect(trialDevices(4, 0, 2).note).toBe("The matching records carry no device and no source address, so no device is listed.");
    expect(trialDevices(4_000, 100, 12)).toMatchObject({ complete: false });
    expect(trialDevices(4_000, 100, 12).note).toMatch(/^The 100 devices with the most matches\. There are 100 or more\. A row is a device/);
    // Core's limit is on different devices: a short list is whole whatever the number of matches.
    expect(trialDevices(60_000, 40, 12)).toMatchObject({ complete: true });
    expect(trialDevices(60_000, 40, 12).note).toMatch(/^40 devices would have been affected/);
    expect(trialDevices(5_001, 100, 12).note).toMatch(/Core collects at most 5,000 different devices/);
    // A match core left out for its name is under no device either: with a full names list and
    // more matches than the name limit, the devices' counts cannot be trusted.
    const cut = trialDevices(10_001, 40, 100);
    expect(cut.complete).toBe(false);
    expect(cut.note).toMatch(/a match of a further name is counted under no device.*How many devices are affected is not known\./);
    expect(cut.note).not.toMatch(/40 devices/);
    expect(trialDevices(10_000, 40, 100).complete).toBe(true);
    const unread = trialDevices(TRIAL_CAPS.perHour, 40, 12);
    expect(unread.complete).toBe(false);
    expect(unread.note).toMatch(/^With 200,000 matches or more.*How many devices are affected is not known\./);
  });

  it("says what a trial sees by the profile's query log now", () => {
    expect(trialCoverage("all")).toMatchObject({ tone: "ok" });
    expect(trialCoverage("blocked_and_problems").text).toMatch(/sees almost nothing/);
    expect(trialCoverage("none").text).toMatch(/gets no new records/);
    expect(trialCoverage("all").text).toMatch(/now logs all queries/);
  });

  it("keeps core's limit sentences it does not already say", () => {
    expect(unknownLimits(["Query log is All queries: every query is logged, so every query a trial takes is checked.", "Results arrive after ingest.", "Something new."])).toEqual(["Something new."]);
    // Core's coverage sentence for every query log choice is said in the UI's words; "no such profile" is not.
    for (const l of ["Query log is Blocked and problem queries: core logs blocks.", "Query log is No queries: core logs none."]) expect(unknownLimits([l])).toEqual([]);
    expect(unknownLimits(["No such profile: only records already stored are checked."])).toEqual(["No such profile: only records already stored are checked."]);
  });

  it("finds when a trial started in the journal's newest rows, or says it is not known", () => {
    const row = (id: number, diff: unknown, entity_id = "kids", entity = "profile"): ConfigChange => ({ id, at: `2026-11-2${id}T10:00:00Z`, entity, entity_id, diff, source_ip: null });
    const start = row(2, { op: "update", changes: { trial_bundles: { before: [], after: ["t"] } } });
    const other = row(3, { op: "update", changes: { query_log: { before: "all", after: "none" } } });
    expect(trialStart([other, start], "kids", "t", false)).toEqual({ known: true, at: start.at });
    expect(trialStart([row(4, { op: "create", after: { trial_bundles: ["t"] } })], "kids", "t", true)).toMatchObject({ known: true });
    // Another profile's, another object's, or no row at all.
    expect(trialStart([row(2, start.diff, "other")], "kids", "t", false)).toEqual({ known: false, read: 1, complete: false });
    expect(trialStart([row(2, start.diff, "kids", "listener")], "kids", "t", true)).toEqual({ known: false, read: 1, complete: true });
    // A row where it left the list contradicts a trial running now: nothing older is trusted.
    const left = row(5, { op: "update", changes: { trial_bundles: { before: ["t"], after: [] } } });
    expect(trialStart([left, start], "kids", "t", false).known).toBe(false);
  });

  it("knows a trial is waiting while its bundle has no built version", () => {
    const st = (bundle: string, head: string | null) => ({ bundle, head }) as never;
    expect(awaitingFirstBuild("t", [st("t", null)])).toBe(true);
    expect(awaitingFirstBuild("t", [st("t", "abc")])).toBe(false);
    expect(awaitingFirstBuild("t", undefined)).toBeNull();
    expect(awaitingFirstBuild("t", [st("other", "abc")])).toBeNull();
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
