import { describe, expect, it } from "vitest";
import { profileRole } from "./details";
import { sampleOverlaps } from "./safety";
import { settingIndex } from "./setting-search";
import { session } from "./model";

describe("console refactored helpers", () => {
  it("reports profile bundle roles cleanly across trial, allow and block", () => {
    const profile = {
      id: "home",
      name: "Home",
      allow: ["allow-1"],
      block: ["block-1"],
      trial_bundles: ["trial-1"],
    };
    expect(profileRole(profile, "trial-1")).toBe("Trial");
    expect(profileRole(profile, "allow-1")).toBe("Allow");
    expect(profileRole(profile, "block-1")).toBe("Block");
  });

  it("detects exact overlaps between block feeds and reference or allow bundles", () => {
    const feeds = [
      { id: "f-block", name: "Block feed", enabled: true, category: "security" as const },
      { id: "f-ref", name: "Reference feed", enabled: true },
    ];
    const bundles = [
      { id: "block-b", name: "Block", purpose: "block" as const, feeds: [{ feed: "f-block" }] },
      { id: "ref-b", name: "Reference", purpose: "reference" as const, feeds: [{ feed: "f-ref" }] },
    ];
    const rules = [
      { feed: "f-block", name: "example.com", does: "block" },
      { feed: "f-block", name: "unrelated.org", does: "block" },
      { feed: "f-ref", name: "example.com", does: "block" },
    ];
    const result = sampleOverlaps(feeds, bundles, [], rules, {
      security: ["ref-b"],
      privacy: [],
      mixed: [],
    });
    expect(result.get("safety_finding:ref-b:f-block")).toEqual([
      {
        feed: "f-block",
        by_feed: "f-ref",
        by_bundle: "ref-b",
        bundle: "block-b",
        value: "example.com",
      },
    ]);
  });

  it("builds searchable setting index entries for global and catalog fields", () => {
    const data = session().read();
    const hits = settingIndex(data);
    expect(hits.some((hit) => hit.page === "settings" && hit.id === "retention")).toBe(true);
    expect(hits.some((hit) => hit.page === "profiles" && hit.field === "Upstream group" && (hit.targets?.length ?? 0) > 0)).toBe(true);
    expect(hits.some((hit) => hit.page === "admin" && hit.field === "Idle timeout (minutes)")).toBe(true);
    expect(hits.some((hit) => hit.page === "ca" && hit.field === "Permitted zones")).toBe(true);
  });
});
