// What a network's protection is called, and which networks ask for attention.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { BindingView, PolicyRow } from "@/api/types";
import { assignmentStatusBadge, networkProtectionSummary, networkRowNeedsAttention, type UnifiedNetworkRow } from "./network-model";

const SUSPENDED = "confirmed under another controller: suspended until it is confirmed again";
/** What the helper says of every guest network with a sign-in portal. */
const AFTER_SIGN_IN_REASON = /"(UniFi's own resolver answers guests[^"]+)"/.exec(readFileSync("../apps/picket-edge-helper/src/engine.rs", "utf8"))![1]!;
const read = { loading: false, error: false, hasData: true, edgeOffline: false };
const natRule = { family: "ipv4", state: "verified" };
const proven = [
  { family: "ipv4", dns: "redirect", destination: "active" },
  { family: "ipv6", dns: "reject", destination: "active" },
];
const row = (over: object = {}) =>
  ({ redirect: true, policy: { destination: "off" }, nat: [natRule], status: { families: proven }, ...over }) as unknown as PolicyRow;
const families = (v4: object, v6: object = {}) => ({ status: { families: [{ ...proven[0], ...v4 }, { ...proven[1], ...v6 }] } });

describe("the protection of a network", () => {
  it("is called verified only when the rule and the gateway both prove it", () => {
    const summary = (over: object = {}, opts: object = {}) => {
      const s = networkProtectionSummary(row(over), { ...read, ...opts });
      return [s.label, s.verified, s.needsAttention];
    };
    expect(summary()).toEqual(["Verified", true, false]);
    const guests = (dns_reason?: string) => summary(families({ dns: "redirect_after_sign_in", dns_reason }));
    expect(guests()).toEqual(["Verified after sign-in", true, false]);
    expect(guests(AFTER_SIGN_IN_REASON)).toEqual(["Verified after sign-in", true, false]);
    // Anything beside that, or in its place, is something to look at.
    expect(guests(AFTER_SIGN_IN_REASON + "; some clients may not reach Picket")).toEqual(["Partly verified", false, true]);
    expect(guests("another reason")).toEqual(["Partly verified", false, true]);
    for (const [over, label] of [
      [{ nat: [] }, "Pending"],
      [{ nat: [{ ...natRule, state: "accepted" }] }, "Accepted (unverified)"],
      [{ nat: [{ ...natRule, family: "ipv6" }] }, "Pending"],
      [{ nat: [{ ...natRule, repaired: { fully_verified: false } }] }, "Pending"],
      [{ nat: [{ ...natRule, state: "conflict" }] }, "Conflict"],
      [{ nat: [natRule, { family: "ipv4", state: "cleanup_pending" }] }, "Cleanup pending"],
      [{ status: null }, "Awaiting helper"],
      [{ status: { ingress_reason: "no such interface" } }, "Helper failed"],
      [families({ dns: "missing" }), "Helper failed"],
      [families({}, { dns: "unavailable" }), "Helper failed"],
      [families({ dns: "off" }), "Unverified"],
      [families({}, { dns: "off" }), "IPv6 unverified"],
      [{ status: { families: proven.slice(0, 1) } }, "IPv6 unverified"],
      [{ policy: { destination: "enforce" }, ...families({ destination: "partial" }) }, "Firewall unverified"],
      [families({ dns: "redirect", dns_reason: "some clients may not reach Picket" }), "Partly verified"],
    ] as const) {
      expect(summary(over), JSON.stringify(over)).toEqual([label, false, true]);
    }
    // Without a firewall mode its state doesn't matter.
    expect(summary(families({ destination: "partial" }))[0]).toBe("Verified");
    // What was last reported isn't what is known now.
    expect(summary({}, { edgeOffline: true })).toEqual(["Verified (gateway offline)", false, true]);
    expect(summary({}, { error: true })).toEqual(["Verified (stale)", false, true]);
  });

  it("says when it is off or unknown", () => {
    const off = { redirect: false, nat: [] };
    const label = (over: object, opts: object = {}) => networkProtectionSummary(row(over), { ...read, ...opts }).label;
    expect(label(off)).toBe("Off");
    expect(label(off, { edgeOffline: true })).toBe("Off");
    expect(label(off, { error: true })).toBe("Off (stale)");
    expect(label({ ...off, policy: { destination: "enforce" }, status: null })).toBe("Firewall unverified");
    // An offline gateway's firewall isn't checked any more.
    expect(label({ ...off, policy: { destination: "enforce" } }, { edgeOffline: true })).toBe("Firewall unverified (gateway offline)");
    // A suspended policy isn't in force, so no report of it is owed.
    expect(label({ ...off, policy: { destination: "enforce" }, suspended: SUSPENDED, status: null })).toBe("Off");
    expect(networkProtectionSummary(undefined, read).label).toBe("—");
    expect(networkProtectionSummary(row(), { ...read, hasData: false, loading: true }).label).toBe("Loading…");
    expect(networkProtectionSummary(row(), { ...read, hasData: false, error: true }).label).toBe("Unavailable");
  });
});

describe("a network", () => {
  it("asks for attention for each thing that is wrong with it", () => {
    const active = { state: "active" } as BindingView;
    const missing = { state: "profile_missing" } as BindingView;
    const fine = {
      networkAbsent: false,
      gatewayRemoved: false,
      primary: active,
      additional: [active],
      policyRow: row(),
      edgeUnifi: { ready: true, waiting: null, state: "active" },
    } as unknown as UnifiedNetworkRow;
    const protection = networkProtectionSummary(row(), read);
    const needs = (over: object) => networkRowNeedsAttention({ ...fine, ...over }, protection);
    const status = (over: object) => ({ edgeUnifi: { ...fine.edgeUnifi, ...over } });
    const unassigned = { primary: undefined, additional: [] };
    for (const over of [{}, { edgeUnifi: undefined }, unassigned, { ...unassigned, ...status({ state: "expired" }) }]) {
      expect(needs(over), JSON.stringify(over)).toBe(false);
    }
    for (const over of [
      { networkAbsent: true },
      { gatewayRemoved: true },
      { primary: missing },
      { additional: [active, missing] },
      { policyRow: row({ suspended: SUSPENDED }) },
      status({ ready: false }),
      status({ waiting: { reason: "a list is missing", profiles: [] } }),
      status({ state: "expired" }),
      status({ state: "missing" }),
    ]) {
      expect(needs(over), JSON.stringify(over)).toBe(true);
    }
    expect(networkRowNeedsAttention(fine, networkProtectionSummary(row({ nat: [] }), read))).toBe(true);
  });

  it("names why its assignment isn't active", () => {
    const active = { state: "active" } as BindingView;
    const badge = (primary: BindingView | undefined, additional: BindingView[], over: object) =>
      assignmentStatusBadge(primary, additional, { state: "active", ...over } as never)?.label ?? null;
    expect(badge(active, [], {})).toBeNull();
    expect(badge(undefined, [], { state: "expired" })).toBeNull();
    for (const [over, label] of [
      [{ waiting: {}, state: "expired" }, "Waiting"],
      [{ state: "expired" }, "Assignment expired"],
      [{ state: "pending" }, "Pending activation"],
      [{ state: "missing" }, "Not pushed"],
    ] as const) {
      expect(badge(active, [], over)).toBe(label);
    }
  });
});
