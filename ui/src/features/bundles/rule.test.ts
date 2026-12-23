import { describe, expect, it } from "vitest";
import type { BundleDef, ProfileDef } from "@/api/types";
import { ruleFor, ruleReach, ruleSafe } from "./rule";

describe("bundle rule helpers", () => {
  it("validates safe names and formats allow/block rules", () => {
    expect(ruleSafe("ads.example.com")).toBe(true);
    expect(ruleSafe("192.0.2.10")).toBe(true);
    expect(ruleSafe("2001:db8::1")).toBe(false);
    expect(ruleSafe("bad$name")).toBe(false);
    expect(ruleFor("block", "Ads.Example.COM.")).toBe("||ads.example.com^");
    expect(ruleFor("allow", "Safe.Example.COM.")).toBe("@@||safe.example.com^");
  });

  it("describes reach across matching and non-matching bundle purposes", () => {
    const bundles: BundleDef[] = [
      { id: "b-block", name: "Block", purpose: "block", feeds: [{ feed: "manual" }] },
      { id: "b-allow", name: "Allow", purpose: "allow", feeds: [{ feed: "manual" }] },
      { id: "b-scope", name: "Scope", purpose: "lookup_scope", feeds: [{ feed: "manual" }] },
    ];
    const profiles: ProfileDef[] = [
      { id: "p-home", name: "Home", block: ["b-block"], allow: ["b-allow"] },
    ];

    const allowReach = ruleReach("allow", "manual", bundles, profiles);
    expect(allowReach.bundles.map((b) => b.id)).toEqual(["b-allow"]);
    expect(allowReach.profiles).toEqual([{ profile: profiles[0], bundle: "b-allow" }]);
    expect(allowReach.elsewhere).toEqual([
      {
        bundle: bundles[0],
        what: "the line is an exception there: it lifts only this feed's own blocks of the name, not another feed's",
        profiles: [profiles[0]],
      },
      {
        bundle: bundles[2],
        what: "the line changes what this bundle covers (a lookup's scope, or its findings), not what is blocked",
        profiles: [],
      },
    ]);

    const blockReach = ruleReach("block", "manual", bundles, profiles);
    expect(blockReach.bundles.map((b) => b.id)).toEqual(["b-block"]);
    expect(blockReach.profiles).toEqual([]);
    expect(blockReach.elsewhere[0]?.what).toBe("every line allows there: a block line lets the name through");
    expect(blockReach.elsewhere[0]?.profiles).toEqual([profiles[0]]);
  });
});
