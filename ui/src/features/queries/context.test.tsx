// A query record against today's configuration (features/queries/context.tsx; DESIGN §6.11):
// which profile the client list gives the source now, and what is known to have changed since.
// Core serves neither (API-NEEDS A-17), so the panels say what they compare with and never that
// the decision would differ.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { recordDetail, recordId } from "@/test/core-w5";
import fixtures from "@/test/fixtures/core.json";
import type { ClientDef, ConfigChange, LookupProviderDef, NetworkDef, ProfileDef, SourceRef } from "@/api/types";
import { entryKind } from "@/features/networks/model";
import { chooseProfile } from "./chooser";
import { CompiledAdmissions, compileClients, evaluateAt } from "@/features/devices/selection";
import { parseIp } from "@/lib/net";
import { bundlesOfProfile, profileChangesSince, versionAgainstHead } from "./context";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const page = (items: unknown[]) => ({ items, next_cursor: null });
const record = recordDetail(2) as { ts: string; source_addr: string; device: string; profile: string; versions: { bundles: Record<string, string> } };
// The record's profile exists and admits everyone: the edge passes over a profile that does not exist.
const stock = (fixtures as unknown as Record<string, { items: Rec[] }>)["/profiles"]!.items[0]!;
const withProfile = { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Kids" }]) };
const panel = async (title: string) => (await screen.findByRole("heading", { name: title }, T)).closest("section") as HTMLElement;

describe("a recorded bundle version against core's built head (unit)", () => {
  const head = "53ebb2eb25f7504f" + "0".repeat(48);

  it("the record holds the first 16 digits of the head the edge had", () => {
    expect(versionAgainstHead("53ebb2eb25f7504f", { head })).toBe("same");
    expect(versionAgainstHead("53EBB2EB25F7504F", { head })).toBe("same");
  });

  it("a different head is 'built again since' only when core built it after the request; built before, the edge was behind", () => {
    const asked = "2026-11-25T02:00:00Z";
    expect(versionAgainstHead("0000000000000000", { head, built_at: "2026-11-25T03:00:00Z" }, asked)).toBe("built_again");
    // A staged rollout or an offline edge: core had this head before the request, the edge did not yet.
    expect(versionAgainstHead("0000000000000000", { head, built_at: "2026-11-25T01:00:00Z" }, asked)).toBe("edge_behind");
    // Without a build time it is only known that they differ.
    expect(versionAgainstHead("0000000000000000", { head }, asked)).toBe("differs");
    expect(versionAgainstHead("0000000000000000", { head, built_at: "2026-11-25T03:00:00Z" })).toBe("differs");
  });

  it("a profile's bundles are its allow, block and trial bundles and those its lookups' scopes name", () => {
    const profile = { id: "kids", allow: ["allow-common"], block: ["block-common", "block-kids"], trial_bundles: ["trial"], lookup_providers: [{ provider: "q9", timing: "before_answer", exclude_bundles: ["never-ask"] }] } as unknown as ProfileDef;
    const providers = [{ id: "q9", scope: { include_bundles: ["ask-about"], exclude_bundles: ["bank"] } }] as unknown as LookupProviderDef[];
    expect([...bundlesOfProfile(profile, providers)].sort()).toEqual(["allow-common", "ask-about", "bank", "block-common", "block-kids", "never-ask", "trial"]);
    expect([...bundlesOfProfile({ id: "bare" }, [])]).toEqual([]);
  });

  it("is not known without a built head or a recorded version, and says a switch of versions as that", () => {
    expect(versionAgainstHead("53ebb2eb25f7504f", { head: null })).toBe("unknown");
    expect(versionAgainstHead("53ebb2eb25f7504f", undefined)).toBe("unknown");
    expect(versionAgainstHead("", { head })).toBe("unknown");
    expect(versionAgainstHead(null, { head })).toBe("unknown");
    expect(versionAgainstHead({ base: "a", delta: "b" }, { head })).toBe("mid_activation");
  });
});

describe("a profile's changes since a record (unit)", () => {
  const change = (id: number, at: string, entity = "profile", entity_id = "kids") => ({ id, at, entity, entity_id }) as unknown as ConfigChange;
  // Newest first, as core lists them.
  const rows = [change(4, "2026-11-25T04:00:00Z"), change(3, "2026-11-25T03:00:00Z", "feed", "ads"), change(2, "2026-11-25T02:00:00Z", "profile", "other"), change(1, "2026-11-25T01:00:00Z")];

  it("takes the profile's own rows newer than the record", () => {
    expect(profileChangesSince(rows, "kids", "2026-11-25T01:30:00Z").rows.map((c) => c.id)).toEqual([4]);
    expect(profileChangesSince(rows, "kids", "2026-11-25T00:30:00Z").rows.map((c) => c.id)).toEqual([4, 1]);
    expect(profileChangesSince(rows, "kids", "2026-11-25T05:00:00Z").rows).toEqual([]);
  });

  it("says 'not changed since' only when the rows read go back past the record", () => {
    expect(profileChangesSince(rows, "nobody", "2026-11-25T01:30:00Z")).toMatchObject({ rows: [], covers: true, reachesBack: "2026-11-25T01:00:00Z" });
    expect(profileChangesSince(rows, "nobody", "2026-11-25T00:30:00Z")).toMatchObject({ rows: [], covers: false, reachesBack: "2026-11-25T01:00:00Z" });
    expect(profileChangesSince([], "kids", "2026-11-25T00:30:00Z")).toEqual({ rows: [], covers: false, reachesBack: null });
  });
});

describe("the profile the client list gives a source, in the edge's order (unit)", () => {
  const client = (name: string, macs: string[], source_ips: string[], profile: string | null): ClientDef => ({ name, macs, source_ips, profile, tags: [] });
  // A profile's admitted sources as references: its ranges and MACs as a network of its own, its client names as client entries.
  const NETS: NetworkDef[] = [{ id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true }];
  const profile = (id: string, sources?: string[]): ProfileDef => {
    if (!sources) return { id };
    NETS.push({ id: `n-${id}-${NETS.length}`, name: id, entries: sources.filter((s) => entryKind(s) !== null), system: false });
    const refs: SourceRef[] = [{ network: NETS[NETS.length - 1]!.id }, ...sources.filter((s) => entryKind(s) === null).map((client) => ({ client }))];
    return { id, admitted_sources: refs };
  };
  const profiles = [profile("kids"), profile("adults"), profile("tv"), profile("lan-profile"), profile("fallback")];

  it("qualifies a range denial when a configured MAC could bypass the range", () => {
    const profiles = [profile("denied", []), profile("mac-only", ["02:00:00:00:00:01"]), profile("everyone")];
    const source = { device: "narrow", address: "10.0.0.1" };
    const narrow = client("narrow", [], ["10.0.0.1/32"], "denied");
    const owner = client("owner", ["02:00:00:00:00:02"], [], "everyone");
    const broad = client("broad", [], ["10.0.0.0/24"], "mac-only");
    for (const ranges of [[narrow, broad], [narrow]]) {
      const withOwner = chooseProfile(source, [...ranges, owner], profiles, "mac-only", NETS);
      expect(withOwner.dependsOnMac?.reason).toBe("unconfigured_mac");
      expect(withOwner.passedOver).toContainEqual({
        entry: "narrow", profile: "denied", why: "not_admitted", conditionalOnMac: true, conditionalReason: "bypassed_by_mac",
      });
      const withoutOwner = chooseProfile(source, ranges, profiles, "mac-only", NETS);
      expect(withoutOwner.passedOver).toContainEqual({ entry: "narrow", profile: "denied", why: "not_admitted" });
    }
  });

  it("a device the edge named by an entry that lists MACs gets that entry's profile, not a range entry's", () => {
    // The record holds the entry's name, not the MAC: the entry is found by its name.
    const clients = [client("lan", [], ["192.168.1.0/24"], "lan-profile"), client("kids-tablet", ["aa:bb:cc:dd:ee:02"], [], "kids")];
    expect(chooseProfile({ device: "kids-tablet", address: "192.168.1.50" }, clients, profiles, "fallback", NETS)).toMatchObject({ profileId: "kids", through: { kind: "mac_entry", entry: "kids-tablet" }, passedOver: [] });
    // Another device at the same address, named by the range entry: range matches `lan-profile`,
    // while `possibleMacOverride` accounts for a hidden MAC now configured on `kids-tablet`.
    expect(chooseProfile({ device: "lan", address: "192.168.1.50" }, clients, profiles, "fallback", NETS)).toMatchObject({
      profileId: "lan-profile",
      through: { kind: "range_entry", entry: "lan", range: "192.168.1.0/24" },
      possibleMacOverride: { profile: "kids", entry: "kids-tablet", macClient: "kids-tablet" },
    });
    // Address-only (`device: null`) has no hidden MAC, so `possibleMacOverride` stays undefined.
    expect(chooseProfile({ device: null, address: "192.168.1.50" }, clients, profiles, "fallback", NETS).possibleMacOverride).toBeUndefined();
    // If every configured MAC client yields the same profile (`lan-profile`), no override caveat is needed.
    const sameProfileMac = [client("lan", [], ["192.168.1.0/24"], "lan-profile"), client("kids-tablet", ["aa:bb:cc:dd:ee:02"], [], "lan-profile")];
    expect(chooseProfile({ device: "lan", address: "192.168.1.50" }, sameProfileMac, profiles, "fallback", NETS).possibleMacOverride).toBeUndefined();
    // A MAC the edge logged, which an entry lists now.
    expect(chooseProfile({ device: "AA-BB-CC-DD-EE-02", address: "10.9.9.9" }, clients, profiles, null, NETS)).toMatchObject({ profileId: "kids", through: { kind: "mac_entry", entry: "kids-tablet" } });
    // IPv6 addresses and client names with 12 hex characters keep their identity rather than normalizing to a MAC.
    const collisionClients = [
      client("bogus-mac", ["20:01:db:8a:bc:de", "ff:ce:be:ef:12:34", "aa:bb:cc:dd:ee:ff"], [], "adults"),
      client("office-beef-1234", [], ["192.168.1.0/24"], "lan-profile"),
      client("aabb.ccdd.eeff", [], ["192.168.2.0/24"], "tv"),
    ];
    expect(chooseProfile({ device: "2001:db8::ab:cd:e", address: "2001:db8::ab:cd:e" }, collisionClients, profiles, "fallback", NETS)).toMatchObject({ profileId: "fallback", through: { kind: "default" } });
    expect(chooseProfile({ device: "office-beef-1234", address: "192.168.1.10" }, collisionClients, profiles, "fallback", NETS)).toMatchObject({ profileId: "lan-profile", through: { kind: "range_entry", entry: "office-beef-1234" } });
    expect(chooseProfile({ device: "aabb.ccdd.eeff", address: "192.168.2.10" }, collisionClients, profiles, "fallback", NETS)).toMatchObject({ profileId: "tv", through: { kind: "range_entry", entry: "aabb.ccdd.eeff" } });
  });

  it("a MAC entry without a profile falls through to the range entries, the most specific range first, then to the default", () => {
    const clients = [client("named-only", ["aa:bb:cc:dd:ee:09"], [], null), client("kids-network", [], ["192.168.1.128/25"], "kids"), client("tv-room", [], ["192.168.1.192/26"], "tv")];
    expect(chooseProfile({ device: "named-only", address: "192.168.1.200" }, clients, profiles, "fallback", NETS)).toMatchObject({
      profileId: "tv",
      through: { kind: "range_entry", entry: "tv-room", range: "192.168.1.192/26" },
      passedOver: [{ entry: "named-only", why: "no_profile" }],
    });
    // List order decides between ranges of the same length only.
    expect(chooseProfile({ device: null, address: "192.168.1.130" }, clients, profiles, "fallback", NETS)).toMatchObject({ profileId: "kids", through: { kind: "range_entry", entry: "kids-network" } });
    // First owner keeps each canonical prefix even when names-only, including mapped IPv6 duplicates.
    const dupCanonical = [
      client("first-names-only", [], ["192.168.1.99/24"], null),
      client("dup-mapped", [], ["::ffff:192.168.1.0/120"], "kids"),
      client("broad", [], ["192.168.0.0/16"], "lan-profile"),
    ];
    expect(chooseProfile({ device: null, address: "192.168.1.50" }, dupCanonical, profiles, "fallback", NETS)).toMatchObject({
      profileId: "lan-profile",
      through: { kind: "range_entry", entry: "broad", range: "192.168.0.0/16" },
      passedOver: [{ entry: "first-names-only", why: "no_profile" }],
    });
    // Explicitly empty admitted_sources denies all and falls through.
    const emptyAdmitted: ProfileDef[] = [{ id: "empty", admitted_sources: [] }, ...profiles];
    expect(chooseProfile({ device: null, address: "192.168.1.50" }, [client("narrow", [], ["192.168.1.0/24"], "empty"), client("broad", [], ["192.168.0.0/16"], "lan-profile")], emptyAdmitted, "fallback", NETS)).toMatchObject({
      profileId: "lan-profile",
      through: { kind: "range_entry", entry: "broad" },
      passedOver: [{ entry: "narrow", why: "not_admitted", profile: "empty" }],
    });
    expect(chooseProfile({ device: "named-only", address: "10.0.0.1" }, clients, profiles, "fallback", NETS)).toMatchObject({ profileId: "fallback", through: { kind: "default" }, passedOver: [{ entry: "named-only", why: "no_profile" }] });
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, clients, profiles, null, NETS)).toMatchObject({ profileId: null, through: { kind: "none" }, passedOver: [] });
  });

  it("passes over a profile that does not admit the source, or does not exist, at each step", () => {
    const admitted = [profile("kids", ["192.168.1.128/25"]), profile("tv", ["tv-room"]), profile("adults", ["aa:bb:cc:dd:ee:01"]), profile("fallback", ["10.0.0.0/8"])];
    const clients = [client("office-pc", ["aa:bb:cc:dd:ee:01"], [], "adults"), client("tv-room", [], ["192.168.1.192/26"], "tv"), client("kids-network", [], ["192.168.1.128/25"], "kids"), client("stale", [], ["192.168.1.0/24"], "gone")];
    // Admitted by a MAC the entry lists, by an entry's name, by a range.
    expect(chooseProfile({ device: "office-pc", address: "192.168.1.7" }, clients, admitted, "fallback", NETS).profileId).toBe("adults");
    expect(chooseProfile({ device: "tv-room", address: "192.168.1.200" }, clients, admitted, "fallback", NETS).profileId).toBe("tv");
    expect(chooseProfile({ device: "kids-network", address: "192.168.1.130" }, clients, admitted, "fallback", NETS).profileId).toBe("kids");
    // A profile that does not exist is passed over; the default does not admit this address: refused.
    expect(chooseProfile({ device: "stale", address: "192.168.1.7" }, clients, admitted, "fallback", NETS)).toMatchObject({
      profileId: null,
      passedOver: [{ entry: "stale", why: "profile_missing", profile: "gone" }],
      defaultPassedOver: "not_admitted",
    });
    // A range entry whose profile admits another range only.
    const moved = [client("kids-network", [], ["192.168.1.0/24"], "kids")];
    expect(chooseProfile({ device: "kids-network", address: "192.168.1.7" }, moved, admitted, null, NETS)).toMatchObject({ profileId: null, passedOver: [{ entry: "kids-network", why: "not_admitted", profile: "kids" }] });
  });

  it("says when the answer depends on a MAC the record does not hold", () => {
    const clients = [client("two-macs", ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"], [], "adults")];
    const some = [profile("adults", ["aa:bb:cc:dd:ee:01"])];
    expect(chooseProfile({ device: "two-macs", address: "192.168.1.7" }, clients, some, null, NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "adults", entry: "two-macs", reason: "partial_macs" },
    });
  });

  it("preserves MAC-vs-range ambiguity when a MAC+range entry covers the address, including behind a newly preferred narrower range", () => {
    // laptop owns a MAC and 10.0.0.0/8; desk owns the more specific 10.1.2.0/24.
    // At 10.1.2.3, laptop could have named the historical record by its /8 range before desk existed,
    // so MAC (kids) vs range (adults through desk) is uncertain.
    const clients = [
      client("laptop", ["aa:bb:cc:dd:ee:01"], ["10.0.0.0/8"], "kids"),
      client("desk", [], ["10.1.2.0/24"], "adults"),
    ];
    expect(chooseProfile({ device: "laptop", address: "10.1.2.3" }, clients, profiles, "fallback", NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "kids", entry: "laptop", reason: "mac_or_shadowed_range", altProfile: "adults", altEntry: "desk" },
    });

    // Former /24 owner with a configured MAC behind a newly preferred /25: uncertain between old /24 MAC profile and new /25 profile.
    const split24Clients = [
      client("former24", ["aa:bb:cc:dd:ee:01"], ["10.1.2.0/24"], "kids"),
      client("newer25", [], ["10.1.2.0/25"], "adults"),
    ];
    expect(chooseProfile({ device: "former24", address: "10.1.2.5" }, split24Clients, profiles, "fallback", NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "kids", entry: "former24", reason: "mac_or_shadowed_range", altProfile: "adults", altEntry: "newer25" },
    });
    // When both paths agree on the same profile (`kids`) via different entries, confirm `kids` while preserving both attributions.
    const agreed25Clients = [
      client("former24", ["aa:bb:cc:dd:ee:01"], ["10.1.2.0/24"], "kids"),
      client("newer25", [], ["10.1.2.0/25"], "kids"),
    ];
    expect(chooseProfile({ device: "former24", address: "10.1.2.5" }, agreed25Clients, profiles, "fallback", NETS)).toMatchObject({
      profileId: "kids",
      through: {
        kind: "mac_or_shadowed_range_entry",
        macThrough: { kind: "mac_entry", entry: "former24" },
        rangeThrough: { kind: "range_entry", entry: "newer25", range: "10.1.2.0/25" },
      },
    });
    // Distinct per-path denials: MAC path admits `kids` on `former24`, range path passes over `newer25` (no_profile) and denies `former24` (`not_admitted`).
    const macOnlyKidsProfs = [profile("kids", ["aa:bb:cc:dd:ee:01"]), profile("fallback")];
    const diffDenialClients = [
      client("former24", ["aa:bb:cc:dd:ee:01"], ["10.1.2.0/24"], "kids"),
      client("newer25", [], ["10.1.2.0/25"], null),
    ];
    expect(chooseProfile({ device: "former24", address: "10.1.2.5" }, diffDenialClients, macOnlyKidsProfs, "fallback", NETS)).toMatchObject({
      profileId: null,
      passedOver: [],
      pathPassedOver: {
        mac: [],
        range: [
          { entry: "newer25", why: "no_profile" },
          { entry: "former24", why: "not_admitted", profile: "kids" },
        ],
      },
      dependsOnMac: { profile: "kids", entry: "former24", reason: "mac_or_shadowed_range", altProfile: "fallback", altEntry: "" },
    });
    // Partial MACs on fallthrough attribute MAC ownership to the actual MAC owner (`former24`), never the range-only entry (`newer25`).
    const partialFallthroughClients = [
      client("former24", ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"], ["10.1.2.0/24"], null),
      client("newer25", [], ["10.1.2.0/25"], "kids"),
    ];
    expect(chooseProfile({ device: "former24", address: "10.1.2.5" }, partialFallthroughClients, macOnlyKidsProfs, "fallback", NETS)).toMatchObject({
      profileId: null,
      passedOver: [{ entry: "former24", why: "no_profile" }],
      dependsOnMac: { profile: "kids", entry: "former24", reason: "partial_macs" },
    });
    // When the MAC client's range does NOT cover the address (e.g. disjoint range), it resolves definitely by MAC.
    const disjointMacClients = [
      client("laptop", ["aa:bb:cc:dd:ee:01"], ["192.168.9.0/24"], "kids"),
      client("desk", [], ["10.1.2.0/24"], "adults"),
    ];
    expect(chooseProfile({ device: "laptop", address: "10.1.2.3" }, disjointMacClients, profiles, "fallback", NETS)).toMatchObject({
      profileId: "kids",
      through: { kind: "mac_entry", entry: "laptop" },
      passedOver: [],
    });

    // At 10.9.9.9, laptop owns BOTH the MAC and the winning prefix (10.0.0.0/8):
    // - when kids admits by IP (everyone), preserve mac_or_range_entry rather than falsely asserting range-only or MAC-only;
    expect(chooseProfile({ device: "laptop", address: "10.9.9.9" }, clients, profiles, "fallback", NETS)).toMatchObject({
      profileId: "kids",
      through: { kind: "mac_or_range_entry", entry: "laptop", range: "10.0.0.0/8" },
      passedOver: [],
    });
    // - when kids admits ONLY by MAC, preserve uncertainty because the record does not say whether MAC was present.
    const macOnlyProfiles = [profile("kids", ["aa:bb:cc:dd:ee:01"]), profile("adults"), profile("fallback")];
    expect(chooseProfile({ device: "laptop", address: "10.9.9.9" }, clients, macOnlyProfiles, "fallback", NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "kids", entry: "laptop", reason: "mac_or_range" },
    });
    // At 10.1.2.3 with mac-only kids, laptop's /8 still covers 10.1.2.3 while desk's /24 is preferred -> uncertain between kids (MAC) and adults (desk).
    expect(chooseProfile({ device: "laptop", address: "10.1.2.3" }, clients, macOnlyProfiles, "fallback", NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "kids", entry: "laptop", reason: "mac_or_shadowed_range", altProfile: "adults", altEntry: "desk" },
    });
    // With a disjoint range on laptop, mac-only kids at 10.1.2.3 must have matched by MAC -> kids applies!
    expect(chooseProfile({ device: "laptop", address: "10.1.2.3" }, disjointMacClients, macOnlyProfiles, "fallback", NETS)).toMatchObject({
      profileId: "kids",
      through: { kind: "mac_entry", entry: "laptop" },
    });

    // If an earlier client already owns the MAC, a later client listing the same MAC does not steal MAC ownership:
    // - at 10.9.9.9 (where laptop owns the winning range), laptop matches by range only, not by MAC;
    // - at 10.1.2.3 (where laptop matches neither MAC nor winning range), laptop does not get `kids` and instead
    //   preserves historical hidden-MAC uncertainty against `first-mac`.
    const dupMacClients = [
      client("first-mac", ["aa:bb:cc:dd:ee:01"], [], "tv"),
      client("laptop", ["aa:bb:cc:dd:ee:01"], ["10.0.0.0/8"], "kids"),
      client("desk", [], ["10.1.2.0/24"], "adults"),
    ];
    expect(chooseProfile({ device: "laptop", address: "10.9.9.9" }, dupMacClients, macOnlyProfiles, "fallback", NETS)).toMatchObject({
      profileId: "fallback",
      through: { kind: "default" },
      passedOver: [{ entry: "laptop", why: "not_admitted", profile: "kids" }],
    });
    expect(chooseProfile({ device: "laptop", address: "10.1.2.3" }, dupMacClients, profiles, "fallback", NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "tv", entry: "first-mac", reason: "hidden_mac" },
    });

    // Range-only client naming a query is compatible with an unconfigured MAC admitted through a network:
    // preserve uncertainty rather than claiming definite fallback, while a MAC owned by another client stays denied.
    const unconfiguredMac = "02:aa:bb:cc:dd:01";
    const rangeOnly = [client("lan", [], ["10.0.0.0/8"], "vip")];
    const vipNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "onlymac", name: "OnlyMAC", entries: [unconfiguredMac], system: false },
    ];
    const vipProfiles: ProfileDef[] = [
      { id: "vip", admitted_sources: [{ network: "onlymac" }] },
      { id: "default", admitted_sources: [{ network: "everyone" }] },
    ];
    expect(chooseProfile({ device: "lan", address: "10.0.0.1" }, rangeOnly, vipProfiles, "default", vipNets)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "vip", entry: "lan", reason: "unconfigured_mac" },
    });
    // Once another client owns that MAC, a query logged as "lan" cannot carry that MAC -> definite fallback to default.
    const ownedElsewhere = [...rangeOnly, client("other", [unconfiguredMac], [], "default")];
    expect(chooseProfile({ device: "lan", address: "10.0.0.1" }, ownedElsewhere, vipProfiles, "default", vipNets)).toMatchObject({
      profileId: "default",
      through: { kind: "default" },
      passedOver: [{ entry: "lan", why: "not_admitted", profile: "vip" }],
    });
    // When `device` is null, edge `Clients::log_name` would have logged its MAC or client name if it had one,
    // so there is no unconfigured-MAC ambiguity: `vip` does not admit it and it falls through to default.
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, rangeOnly, vipProfiles, "default", vipNets)).toMatchObject({
      profileId: "default",
      through: { kind: "default" },
      passedOver: [{ entry: "lan", why: "not_admitted", profile: "vip" }],
    });
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, rangeOnly, vipProfiles, "default", vipNets).dependsOnMac).toBeUndefined();

    // After a previously range-named entry disappears (or moves away), a record logged with its client name
    // still hid any unconfigured MAC, so default profile `vip` preserves `unconfigured_mac` uncertainty;
    // a null-device row under the same config still rules out a hidden MAC.
    expect(chooseProfile({ device: "old-lan", address: "10.0.0.1" }, [], vipProfiles, "vip", vipNets)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "vip", entry: "old-lan", reason: "unconfigured_mac" },
    });
    const movedAway = [client("old-lan", [], ["192.168.9.0/24"], "default")];
    expect(chooseProfile({ device: "old-lan", address: "10.0.0.1" }, movedAway, vipProfiles, "vip", vipNets)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "vip", entry: "old-lan", reason: "unconfigured_mac" },
    });
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, [], vipProfiles, "vip", vipNets)).toMatchObject({
      profileId: null,
      through: { kind: "none" },
      defaultPassedOver: "not_admitted",
    });
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, [], vipProfiles, "vip", vipNets).dependsOnMac).toBeUndefined();

    // When a historically range-named client was removed or moved away and another client owns a MAC assigning a
    // profile, a hidden MAC may now match that MAC client instead of refusal (with no default); an address-only
    // (`device: null`) record under the same config still resolves to definite refusal.
    const macClientOnly = [client("tablet", ["aa:bb:cc:dd:ee:01"], [], "kids")];
    expect(chooseProfile({ device: "old-lan", address: "10.0.0.1" }, macClientOnly, profiles, null, NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "kids", entry: "tablet", reason: "hidden_mac" },
    });
    const movedWithMacClient = [client("old-lan", [], ["192.168.9.0/24"], null), ...macClientOnly];
    expect(chooseProfile({ device: "old-lan", address: "10.0.0.1" }, movedWithMacClient, profiles, null, NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "kids", entry: "tablet", reason: "hidden_mac" },
    });
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, macClientOnly, profiles, null, NETS)).toMatchObject({
      profileId: null,
      through: { kind: "none" },
    });
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, macClientOnly, profiles, null, NETS).dependsOnMac).toBeUndefined();
    // Same historical hidden-MAC uncertainty when a default profile admits a configured MAC client.
    const namesOnlyMac = [client("tablet", ["aa:bb:cc:dd:ee:01"], [], null)];
    const clientAdmittedDefault: ProfileDef[] = [{ id: "vip", admitted_sources: [{ client: "tablet" }] }];
    expect(chooseProfile({ device: "old-lan", address: "10.0.0.1" }, namesOnlyMac, clientAdmittedDefault, "vip", NETS)).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "vip", entry: "", reason: "hidden_mac" },
    });
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, namesOnlyMac, clientAdmittedDefault, "vip", NETS)).toMatchObject({
      profileId: null,
      through: { kind: "none" },
      defaultPassedOver: "not_admitted",
    });
    expect(chooseProfile({ device: null, address: "10.0.0.1" }, namesOnlyMac, clientAdmittedDefault, "vip", NETS).dependsOnMac).toBeUndefined();

    // Even when the former range still wins by IP, a hidden MAC now listed on a names-only client admitted by
    // the range's MAC-restricted profile (or a MAC client assigning another profile) attaches `possibleMacOverride`
    // and qualifies the range entry's denial as conditional on the missing MAC.
    const rangePlusNamesOnlyMac = [
      client("lan", [], ["10.0.0.0/8"], "vip"),
      client("other", [unconfiguredMac], [], null),
    ];
    expect(chooseProfile({ device: "lan", address: "10.0.0.1" }, rangePlusNamesOnlyMac, vipProfiles, "default", vipNets)).toMatchObject({
      profileId: "default",
      through: { kind: "default" },
      passedOver: [{ entry: "lan", why: "not_admitted", profile: "vip", conditionalOnMac: true }],
      possibleMacOverride: { profile: "vip", entry: "lan", macClient: "other" },
    });
    // When the historical name was removed, preserve BOTH identities (`macClient: "other"` and `entry: "lan"`)
    // on `dependsOnMac` and suppress the conditional denial from unconditional `passedOver`.
    expect(chooseProfile({ device: "old-lan", address: "10.0.0.1" }, rangePlusNamesOnlyMac, vipProfiles, "default", vipNets)).toMatchObject({
      profileId: null,
      passedOver: [],
      dependsOnMac: { profile: "vip", entry: "lan", macClient: "other", reason: "hidden_mac" },
    });
    // Same-profile case (`other` assigns `default`, matching fallback while `lan` sets `vip` admitting `other`'s MAC):
    // both paths confirm `default`, `alternateMacAttribution` names `other`, and `lan`'s denial remains conditional on MAC.
    expect(chooseProfile({ device: "old-lan", address: "10.0.0.1" }, ownedElsewhere, vipProfiles, "default", vipNets)).toMatchObject({
      profileId: "default",
      through: { kind: "default" },
      alternateMacAttribution: { entry: "other", macClient: "other" },
      passedOver: [{ entry: "lan", why: "not_admitted", profile: "vip", conditionalOnMac: true }],
    });
  });

  it("handles historical range-to-MAC edits, same-profile MAC attribution, and bypassed passed-over entries accurately", () => {
    const macA = "02:00:01:00:00:00";
    const nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "bank", name: "Bank", entries: [macA], system: false },
    ];
    const profs: ProfileDef[] = [
      { id: "P" },
      { id: "Q" },
      { id: "guest" },
      { id: "office" },
      { id: "allow-a", admitted_sources: [{ network: "bank" }] },
      { id: "reject", admitted_sources: [] },
    ];

    // 1) Historical range `room` (10.1.2.0/24 -> P) later edited to MAC `[macA] -> Q` while `local` owns 10.1.2.0/24 -> P:
    //    preserve MAC-entry attribution AND surface `possibleRangeFallback` from replaying the MAC-less source.
    const movedToMac = [
      client("room", [macA], [], "Q"),
      client("local", [], ["10.1.2.0/24"], "P"),
    ];
    expect(chooseProfile({ device: "room", address: "10.1.2.3" }, movedToMac, profs, null, nets)).toMatchObject({
      profileId: "Q",
      through: { kind: "mac_entry", entry: "room" },
      passedOver: [],
      possibleRangeFallback: {
        profile: "P",
        through: { kind: "range_entry", entry: "local", range: "10.1.2.0/24" },
        passedOver: [],
      },
    });
    // When the record explicitly logged the MAC itself, no range-only fallback caveat is needed.
    expect(chooseProfile({ device: macA, address: "10.1.2.3" }, movedToMac, profs, null, nets).possibleRangeFallback).toBeUndefined();

    // 2) Same profile through two suppliers (`default` vs configured MAC `owner`): keep `possibleMacOverride` undefined
    //    while exposing `alternateMacAttribution` for both current (`lan`) and removed (`old-lan`) historical names.
    const sameProfileTwoSuppliers = [
      client("lan", [], ["10.1.2.0/24"], "allow-a"),
      client("owner", [macA], [], "guest"),
    ];
    for (const who of ["lan", "old-lan"]) {
      const res = chooseProfile({ device: who, address: "10.1.2.3" }, sameProfileTwoSuppliers, profs, "guest", nets);
      expect(res).toMatchObject({
        profileId: "guest",
        through: { kind: "default" },
        alternateMacAttribution: { entry: "owner", macClient: "owner" },
        passedOver: [{ entry: "lan", why: "not_admitted", profile: "allow-a", conditionalOnMac: true, conditionalReason: "mac_admits" }],
      });
      expect(res.possibleMacOverride).toBeUndefined();
    }

    // 3) Bypassed broader range (`broad` /8 -> reject sits strictly after `lan` /24 -> allow-a [macA]):
    //    on `old-lan` (`hidden_mac`), `broad` is never reached on the MAC path so it must NOT stay in `passedOver`;
    //    on `lan` (still current), `broad` is marked conditional (`bypassed_by_mac`).
    const bypassedList = [
      client("lan", [], ["10.1.2.0/24"], "allow-a"),
      client("broad", [], ["10.0.0.0/8"], "reject"),
      client("mac-owner", [macA], [], null),
    ];
    expect(chooseProfile({ device: "old-lan", address: "10.1.2.3" }, bypassedList, profs, "office", nets)).toMatchObject({
      profileId: null,
      through: { kind: "none" },
      passedOver: [],
      pathPassedOver: {
        mac: [{ entry: "mac-owner", why: "no_profile" }],
        range: [
          { entry: "lan", why: "not_admitted", profile: "allow-a", conditionalOnMac: true, conditionalReason: "mac_admits" },
          { entry: "broad", why: "not_admitted", profile: "reject", conditionalOnMac: true, conditionalReason: "bypassed_by_mac" },
        ],
      },
      dependsOnMac: { profile: "allow-a", entry: "lan", macClient: "mac-owner", reason: "hidden_mac" },
    });
    expect(chooseProfile({ device: "lan", address: "10.1.2.3" }, bypassedList, profs, "office", nets)).toMatchObject({
      profileId: "office",
      through: { kind: "default" },
      possibleMacOverride: { profile: "allow-a", entry: "lan", macClient: "mac-owner" },
      passedOver: [
        { entry: "lan", why: "not_admitted", profile: "allow-a", conditionalOnMac: true, conditionalReason: "mac_admits" },
        { entry: "broad", why: "not_admitted", profile: "reject", conditionalOnMac: true, conditionalReason: "bypassed_by_mac" },
      ],
    });
    // An even narrower range strictly BEFORE `lan` IS traversed on both paths and remains unconditional in `passedOver`.
    const withNarrowest = [client("narrowest", [], ["10.1.2.3/32"], "reject"), ...bypassedList];
    expect(chooseProfile({ device: "old-lan", address: "10.1.2.3" }, withNarrowest, profs, "office", nets)).toMatchObject({
      profileId: null,
      passedOver: [{ entry: "narrowest", why: "not_admitted", profile: "reject" }],
      pathPassedOver: {
        mac: [
          { entry: "mac-owner", why: "no_profile" },
          { entry: "narrowest", why: "not_admitted", profile: "reject" },
        ],
      },
      dependsOnMac: { profile: "allow-a", entry: "lan", macClient: "mac-owner", reason: "hidden_mac" },
    });

    // 4) Historical name `room` now belongs to a MAC entry `[macA] -> Q`, while another client owns hidden MAC `macB`:
    //    evaluate feasible configured MAC paths alongside MAC-less range fallback, preserve owner vs supplier,
    //    keep same-profile alternate suppliers, qualify conditional denials, and retain explicit-MAC fast path.
    const macB = "02:00:01:00:00:01";
    const macC = "02:00:01:00:00:02";
    const nets2: NetworkDef[] = [
      ...nets,
      { id: "bank-b", name: "BankB", entries: [macB], system: false },
    ];
    const profs2: ProfileDef[] = [
      ...profs,
      { id: "R" },
      { id: "allow-b", admitted_sources: [{ network: "bank-b" }] },
    ];
    const macAWithOtherB = [
      client("room", [macA], [], "Q"),
      client("other-r", [macC], [], "R"),
      client("other-p", [macB], [], "P"),
      client("local", [], ["10.1.2.0/24"], "guest"),
    ];
    const resMacOther = chooseProfile({ device: "room", address: "10.1.2.3" }, macAWithOtherB, profs2, null, nets2);
    expect(resMacOther).toMatchObject({
      profileId: "Q",
      through: { kind: "mac_entry", entry: "room" },
      possibleRangeFallback: { profile: "guest", through: { kind: "range_entry", entry: "local", range: "10.1.2.0/24" } },
      possibleMacOverride: { profile: "R", entry: "other-r", macClient: "other-r" },
      possibleMacOverrides: [
        { profile: "R", entry: "other-r", macClient: "other-r" },
        { profile: "P", entry: "other-p", macClient: "other-p" },
      ],
    });
    // Edge-selector equivalence across concrete (macA, ip), (null, ip), (macB, ip), (macC, ip):
    const compOther = compileClients(macAWithOtherB);
    const admOther = new CompiledAdmissions(compOther, { profiles: profs2, networks: nets2 });
    const ip3 = parseIp("10.1.2.3");
    expect(evaluateAt(compOther, admOther, macA, ip3, null).profileId).toBe("Q");
    expect(evaluateAt(compOther, admOther, null, ip3, null).profileId).toBe("guest");
    expect(evaluateAt(compOther, admOther, macB, ip3, null).profileId).toBe("P");
    expect(evaluateAt(compOther, admOther, macC, ip3, null).profileId).toBe("R");

    // Concrete explicit-MAC fast path: explicit `macA` never gains range fallback or hidden-MAC overrides.
    const resExplicit = chooseProfile({ device: macA, address: "10.1.2.3" }, macAWithOtherB, profs2, null, nets2);
    expect(resExplicit).toMatchObject({ profileId: "Q", through: { kind: "mac_entry", entry: "room" }, passedOver: [] });
    expect(resExplicit.possibleRangeFallback).toBeUndefined();
    expect(resExplicit.possibleMacOverride).toBeUndefined();
    expect(resExplicit.possibleMacOverrides).toBeUndefined();
    expect(resExplicit.alternateMacAttribution).toBeUndefined();

    // Owner vs supplier + conditional denial on fallback path when `other` (`[macB] -> null`) falls through to `lan` (`allow-b`):
    const ownerVsSupplier = [
      client("room", [macA], [], "Q"),
      client("other", [macB], [], null),
      client("lan", [], ["10.1.2.0/24"], "allow-b"),
      client("broad", [], ["10.0.0.0/8"], "reject"),
    ];
    const resOwnerSupplier = chooseProfile({ device: "room", address: "10.1.2.3" }, ownerVsSupplier, profs2, "office", nets2);
    expect(resOwnerSupplier).toMatchObject({
      profileId: "Q",
      through: { kind: "mac_entry", entry: "room" },
      possibleMacOverride: { profile: "allow-b", entry: "lan", macClient: "other" },
      possibleMacOverrides: [{ profile: "allow-b", entry: "lan", macClient: "other" }],
      possibleRangeFallback: {
        profile: "office",
        through: { kind: "default" },
        passedOver: [
          { entry: "lan", why: "not_admitted", profile: "allow-b", conditionalOnMac: true, conditionalReason: "mac_admits" },
          { entry: "broad", why: "not_admitted", profile: "reject", conditionalOnMac: true, conditionalReason: "bypassed_by_mac" },
        ],
      },
    });

    // Same-profile alternate supplier when `other` (`[macB] -> Q`) gives the same profile as `room` (`[macA] -> Q`):
    const sameProfMac = [
      client("room", [macA], [], "Q"),
      client("other", [macB], [], "Q"),
    ];
    const resSameMac = chooseProfile({ device: "room", address: "10.1.2.3" }, sameProfMac, profs2, "Q", nets2);
    expect(resSameMac).toMatchObject({
      profileId: "Q",
      through: { kind: "mac_entry", entry: "room" },
      alternateMacAttribution: { entry: "other", macClient: "other" },
    });
    expect(resSameMac.possibleMacOverride).toBeUndefined();

    // 5) Shadowed-range MAC+range entry (`room` /24 + [macA] -> Q, `newer` /32 -> R) plus another MAC owner (`other` [macB] -> P):
    //    carry all feasible paths (Q, R, P) through `mac_or_shadowed_range`, preserving owner vs supplier and explicit-MAC fast path.
    const shadowedWithOther = [
      client("room", [macA], ["10.1.2.0/24"], "Q"),
      client("newer", [], ["10.1.2.3/32"], "R"),
      client("other", [macB], [], "P"),
    ];
    const resShadowed = chooseProfile({ device: "room", address: "10.1.2.3" }, shadowedWithOther, profs2, null, nets2);
    expect(resShadowed).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "Q", entry: "room", reason: "mac_or_shadowed_range", altProfile: "R", altEntry: "newer" },
      possibleMacOverride: { profile: "P", entry: "other", macClient: "other" },
      possibleMacOverrides: [{ profile: "P", entry: "other", macClient: "other" }],
    });
    expect(new Set(resShadowed.feasibleProfiles)).toEqual(new Set(["Q", "R", "P"]));
    // Explicit logged MAC `macA` keeps fast path: only `Q`, no `possibleMacOverrides`.
    const resShadowedExplicit = chooseProfile({ device: macA, address: "10.1.2.3" }, shadowedWithOther, profs2, null, nets2);
    expect(resShadowedExplicit).toMatchObject({ profileId: "Q", through: { kind: "mac_entry", entry: "room" }, feasibleProfiles: ["Q"] });
    expect(resShadowedExplicit.possibleMacOverrides).toBeUndefined();

    // Partial MAC admission (`room` [macA, macC] -> allow-a) with another MAC owner (`other` [macB] -> P) and range `local` -> R:
    const partialWithOther = [
      client("room", [macA, macC], [], "allow-a"),
      client("other", [macB], [], "P"),
      client("local", [], ["10.1.2.0/24"], "R"),
    ];
    const resPartialOther = chooseProfile({ device: "room", address: "10.1.2.3" }, partialWithOther, profs2, null, nets2);
    expect(resPartialOther).toMatchObject({
      profileId: null,
      dependsOnMac: { profile: "allow-a", entry: "room", reason: "partial_macs" },
      possibleRangeFallback: { profile: "R", through: { kind: "range_entry", entry: "local", range: "10.1.2.0/24" } },
      possibleMacOverride: { profile: "P", entry: "other", macClient: "other" },
      possibleMacOverrides: [{ profile: "P", entry: "other", macClient: "other" }],
    });
    expect(new Set(resPartialOther.feasibleProfiles)).toEqual(new Set(["allow-a", "R", "P"]));

    // 6) Current MAC-only named client with no profile is qualified per path (`mac_entry_only`) and excluded from range `pathPassedOver`:
    const macNoProf = [
      client("room", [macA], [], null),
      client("local", [], ["10.1.2.0/24"], "P"),
    ];
    expect(chooseProfile({ device: "room", address: "10.1.2.3" }, macNoProf, profs2, "guest", nets2)).toMatchObject({
      profileId: "P",
      through: { kind: "range_entry", entry: "local", range: "10.1.2.0/24" },
      passedOver: [{ entry: "room", why: "no_profile", conditionalOnMac: true, conditionalReason: "mac_entry_only" }],
      pathPassedOver: {
        mac: [{ entry: "room", why: "no_profile", conditionalOnMac: true, conditionalReason: "mac_entry_only" }],
        range: [],
      },
    });
    // Explicit logged MAC `macA` unconditionally visits `room` (no `conditionalOnMac`).
    expect(chooseProfile({ device: macA, address: "10.1.2.3" }, macNoProf, profs2, "guest", nets2).passedOver).toEqual([
      { entry: "room", why: "no_profile" },
    ]);

    // 7) Nonconcrete fallback `dependsOnMac` (`unconfigured_mac`): computes exact reachable `feasibleProfiles` (`Q`, `unconf-p`, `guest`)
    //    so a record applying `P` is recognized as a definite difference while `unconf-p` or `guest` stays uncertain.
    const unconfMac = "02:00:01:00:00:99";
    const netsUnconf: NetworkDef[] = [...nets2, { id: "bank-u", name: "BankU", entries: [unconfMac], system: false }];
    const profsUnconf: ProfileDef[] = [...profs2, { id: "unconf-p", admitted_sources: [{ network: "bank-u" }] }];
    const nonconcreteFallback = [
      client("room", [macA], [], "Q"),
      client("local", [], ["10.1.2.0/24"], "unconf-p"),
    ];
    const resNonconcrete = chooseProfile({ device: "room", address: "10.1.2.3" }, nonconcreteFallback, profsUnconf, "guest", netsUnconf);
    expect(resNonconcrete).toMatchObject({
      profileId: "Q",
      possibleRangeFallback: {
        profile: null,
        dependsOnMac: { profile: "unconf-p", entry: "room", reason: "unconfigured_mac" },
        reachableProfiles: ["unconf-p", "guest"],
      },
    });
    expect(new Set(resNonconcrete.feasibleProfiles)).toEqual(new Set(["Q", "unconf-p", "guest"]));
    expect(resNonconcrete.feasibleProfiles).not.toContain("P");
  });

  it("handles 4096-entry chooser lookups in bounded time without repeated range scans", () => {
    const N = 4096;
    const makeMac = (i: number) =>
      `02:00:00:00:${((i >> 8) & 0xff).toString(16).padStart(2, "0")}:${(i & 0xff).toString(16).padStart(2, "0")}`;
    const makeCidr24 = (i: number) => `10.${(i >> 8) & 0xff}.${i & 0xff}.0/24`;
    const bigNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      ...Array.from({ length: 16 }, (_, k) => ({
        id: `cn-${k}`,
        name: `CN${k}`,
        entries: Array.from({ length: 256 }, (_, j) => `172.16.${k}.${j}/32`),
        system: false,
      })),
    ];
    const bigProfs: ProfileDef[] = [
      { id: "default", admitted_sources: [{ network: "everyone" }] },
      { id: "big-net", admitted_sources: Array.from({ length: 16 }, (_, k) => ({ network: `cn-${k}` })) },
    ];
    const manyClients = Array.from({ length: N }, (_, i) =>
      client(`c-${i}`, [makeMac(i)], [makeCidr24(i)], "big-net"),
    );

    const resRemoved = chooseProfile({ device: "removed-lan", address: "192.168.1.5" }, manyClients, bigProfs, null, bigNets);
    expect(resRemoved).toMatchObject({ profileId: null, through: { kind: "none" } });
    expect(resRemoved.dependsOnMac).toBeUndefined();

    // Same 4096-entry config when a remaining range still wins by IP and one client assigns a different profile.
    const withOverride = [
      ...manyClients.slice(0, N - 1),
      client("lan-still-here", [], ["192.168.1.0/24"], "default"),
      client("mac-override", [makeMac(N)], [], "default"),
    ];
    const resKeep = chooseProfile({ device: "lan-still-here", address: "192.168.1.5" }, withOverride, bigProfs, null, bigNets);
    expect(resKeep).toMatchObject({ profileId: "default", through: { kind: "range_entry", entry: "lan-still-here" } });
    expect(resKeep.possibleMacOverride).toBeUndefined();
  });

  it("reuses compiled rule/piece outcomes across 4,096 MACs, 110 nested IPv6 ranges, and 640 client groups (shared, copy, copy-plus-delta, deep, and small controls)", () => {
    const mkMac = (i: number) =>
      `02:aa:${((i >> 16) & 0xff).toString(16).padStart(2, "0")}:${((i >> 8) & 0xff).toString(16).padStart(2, "0")}:${(i & 0xff).toString(16).padStart(2, "0")}:01`;
    const all4096 = Array.from({ length: 4096 }, (_, i) => mkMac(i));
    const groupRefs: { client: string }[] = [];
    const baseClients: ClientDef[] = [client("room", all4096, ["2001:db8::/17"], "only-first")];
    const baseProfiles: ProfileDef[] = [{ ...stock, id: "only-first", admitted_sources: [{ network: "m0" }] }];
    const baseNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "m0", name: "M0", entries: [mkMac(0)], system: false },
    ];
    for (let g = 0; g < 640; g++) {
      const name = `grp-${g}`;
      groupRefs.push({ client: name });
      baseClients.push(client(name, [mkMac(10000 + g)], [`2001:db9:${g.toString(16)}::/48`], null));
      baseProfiles.push({ ...stock, id: `grp-prof-${g}`, admitted_sources: [{ client: name }] });
    }

    // 1) Shared rule across 110 nested IPv6 ranges:
    const sharedClients = [
      ...baseClients,
      ...Array.from({ length: 110 }, (_, d) => client(`v6-${d}`, [], [`2001:db8::/${18 + d}`], "shared-rule")),
    ];
    const sharedProfiles = [...baseProfiles, { ...stock, id: "shared-rule", admitted_sources: groupRefs }];
    const resShared = chooseProfile({ device: "room", address: "2001:db8::1" }, sharedClients, sharedProfiles, null, baseNets);
    expect(resShared.dependsOnMac).toMatchObject({ profile: "only-first", entry: "room", reason: "partial_macs" });
    expect(new Set(resShared.feasibleProfiles)).toEqual(new Set(["only-first", "shared-rule"]));

    // 2) Copy control: 110 distinct profile IDs copying the same 640 client-group refs:
    const copyProfiles = [
      ...baseProfiles,
      ...Array.from({ length: 110 }, (_, d) => ({ ...stock, id: `copy-p-${d}`, admitted_sources: groupRefs.map((x) => ({ ...x })) })),
    ];
    const copyClients = [
      ...baseClients,
      ...Array.from({ length: 110 }, (_, d) => client(`v6-${d}`, [], [`2001:db8::/${18 + d}`], `copy-p-${d}`)),
    ];
    const resCopy = chooseProfile({ device: "room", address: "2001:db8::1" }, copyClients, copyProfiles, null, baseNets);
    expect(new Set(resCopy.feasibleProfiles)).toEqual(new Set(["only-first", "copy-p-109"]));

    // 3) Copy-plus-delta control: 110 distinct profiles each sharing 640 groups + 1 unique unconfigured MAC:
    const deltaNets = [
      ...baseNets,
      ...Array.from({ length: 110 }, (_, d) => ({ id: `dnet-${d}`, name: `D${d}`, entries: [mkMac(30000 + d)], system: false })),
    ];
    const deltaProfiles = [
      ...baseProfiles,
      ...Array.from({ length: 110 }, (_, d) => ({ ...stock, id: `dp-${d}`, admitted_sources: [...groupRefs, { network: `dnet-${d}` }] })),
    ];
    const deltaClients = [
      ...baseClients,
      ...Array.from({ length: 110 }, (_, d) => client(`v6-${d}`, [], [`2001:db8::/${18 + d}`], `dp-${d}`)),
    ];
    const resDelta = chooseProfile({ device: "room", address: "2001:db8::1" }, deltaClients, deltaProfiles, null, deltaNets);
    expect(resDelta.feasibleProfiles).toHaveLength(111);

    // 4) Deep distinct control: 110 nested IPv6 ranges each admitting a distinct MAC of `room`:
    const deepNets = [
      ...baseNets,
      ...Array.from({ length: 110 }, (_, d) => ({ id: `deep-net-${d}`, name: `Deep${d}`, entries: [mkMac(1 + d)], system: false })),
    ];
    const deepProfiles = [
      { ...stock, id: "only-first", admitted_sources: [{ network: "m0" }] },
      ...Array.from({ length: 110 }, (_, d) => ({ ...stock, id: `deep-p-${d}`, admitted_sources: [{ network: `deep-net-${d}` }] })),
    ];
    const deepClients = [
      client("room", all4096, ["2001:db8::/17"], "only-first"),
      ...Array.from({ length: 110 }, (_, d) => client(`v6-${d}`, [], [`2001:db8::/${18 + d}`], `deep-p-${d}`)),
    ];
    const resDeep = chooseProfile({ device: "room", address: "2001:db8::1" }, deepClients, deepProfiles, null, deepNets);
    expect(resDeep.feasibleProfiles).toHaveLength(111);

    // 5) Small control: 2-MAC partial room + /32 fallback:
    const smallClients = [
      client("room", [mkMac(0), mkMac(1)], ["10.0.0.0/24"], "only-first"),
      client("newer", [], ["10.0.0.5/32"], "default"),
    ];
    const resSmall = chooseProfile({ device: "room", address: "10.0.0.5" }, smallClients, [stock, baseProfiles[0]!], "default", baseNets);
    expect(new Set(resSmall.feasibleProfiles)).toEqual(new Set(["only-first", "default"]));
  });
});

describe("the record's page", () => {
  it("says which profile the client list gives the source now, beside the one the edge applied", async () => {
    mockApi([withProfile, { method: "GET", path: "/clients", body: page([{ name: "tablet", position: 0, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: record.profile }]) }]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    expect(now).toHaveTextContent(`${record.profile}, through the client entry tablet (its source range ${record.source_addr}/32 holds the address)`);
    expect(within(why).getByText(/a client entry of that name exists now/)).toBeInTheDocument();
    // The same profile: nothing to explain.
    expect(within(why).queryByText(/This differs from the profile applied then/)).toBeNull();
    // It says what it compares with: the edge does not report which entry it used.
    expect(within(why).getByText(/It does not report which entry it used; this compares with the client list as it is now, in the order the edge uses/)).toBeInTheDocument();
  });

  it("a device named by an entry that lists its MAC is given that entry's profile, whatever range entry holds its address", async () => {
    // The edge logs the entry's name as the device; another entry covers the whole network.
    mockApi([
      withProfile,
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: "lan", position: 0, macs: [], source_ips: ["0.0.0.0/0"], tags: [], profile: "elsewhere" },
          { name: record.device, position: 1, macs: ["aa:bb:cc:dd:ee:02"], source_ips: [], tags: [], profile: record.profile },
        ]),
      },
    ]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    expect(now).toHaveTextContent(`${record.profile}, through the client entry ${record.device} (it lists the device's MAC)`);
    expect(within(why).queryByText(/This differs from the profile applied then/)).toBeNull();
  });

  it("explains ambiguity on the record page when an entry matches both by MAC and by winning source range and admission depends on MAC", async () => {
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([stock, { ...stock, id: record.profile, name: "Kids", admitted_sources: [{ network: "mac-only" }] }]),
      },
      {
        method: "GET",
        path: "/networks",
        body: page([
          { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
          { id: "mac-only", name: "MacOnly", entries: ["aa:bb:cc:dd:ee:02"], system: false },
        ]),
      },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: record.device, position: 0, macs: ["aa:bb:cc:dd:ee:02"], source_ips: [`${record.source_addr}/32`], tags: [], profile: record.profile }]),
      },
    ]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(now).toHaveTextContent(
          `Depends on the device's MAC, which the record does not hold: ${record.device} matches both by MAC and by source range, and the profile ${record.profile} admits by MAC.`,
        ),
      T,
    );
  });

  it("explains unconfigured-MAC ambiguity on the record page when a range-named entry uses a MAC-admitting network", async () => {
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([stock, { ...stock, id: record.profile, name: "Kids", admitted_sources: [{ network: "onlymac" }] }]),
      },
      {
        method: "GET",
        path: "/networks",
        body: page([
          { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
          { id: "onlymac", name: "OnlyMAC", entries: ["02:aa:bb:cc:dd:99"], system: false },
        ]),
      },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: record.device, position: 0, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: record.profile }]),
      },
    ]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(now).toHaveTextContent(
          `Depends on the device's MAC, which the record does not hold: the profile ${record.profile} admits a MAC address that is not listed on another client entry.`,
        ),
      T,
    );
  });

  it("preserves hidden-MAC ambiguity on the record page after the previously range-named client disappears", async () => {
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([stock, { ...stock, id: "vip", name: "VIP", admitted_sources: [{ network: "onlymac" }] }]),
      },
      {
        method: "GET",
        path: "/networks",
        body: page([
          { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
          { id: "onlymac", name: "OnlyMAC", entries: ["02:aa:bb:cc:dd:99"], system: false },
        ]),
      },
      {
        method: "GET",
        path: "/settings",
        body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: "vip" } },
      },
      // Client list no longer contains `record.device`: its name still hid any unconfigured MAC at query time.
      { method: "GET", path: "/clients", body: page([]) },
    ]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(now).toHaveTextContent(
          "Depends on the device's MAC, which the record does not hold: the profile vip admits a MAC address that is not listed on another client entry.",
        ),
      T,
    );
  });

  it("preserves hidden-MAC uncertainty on the record page when a removed client name could match another configured MAC client with no default", async () => {
    mockApi([
      withProfile,
      {
        method: "GET",
        path: "/settings",
        body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } },
      },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: "other-tablet", position: 0, macs: ["aa:bb:cc:dd:ee:02"], source_ips: [], tags: [], profile: record.profile }]),
      },
    ]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(now).toHaveTextContent(
          `The record does not include the device's MAC. Its MAC could match another client entry such as other-tablet (profile ${record.profile}).`,
        ),
      T,
    );
    expect(now).not.toHaveTextContent("No profile: the edge refuses queries from this source.");
  });

  it("qualifies the current range result on the record page when the same range still wins by IP but a hidden MAC may match another configured client", async () => {
    // 1) Range still assigns `record.profile`, while another configured MAC client assigns `default`.
    mockApi([
      withProfile,
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: record.profile },
          { name: "other-tablet", position: 1, macs: ["aa:bb:cc:dd:ee:02"], source_ips: [], tags: [], profile: "default" },
        ]),
      },
    ]);
    const v1 = renderApp(`/queries/${recordId(2)}`);
    const why1 = await panel("Why this profile");
    const now1 = (await within(why1).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(now1).toHaveTextContent(
        `${record.profile}, through the client entry ${record.device} (its source range ${record.source_addr}/32 holds the address) — unless the device's MAC (not held by the record) is now listed on another client entry such as other-tablet (profile default)`,
      );
    }, T);
    v1.unmount();

    // 2) Range still wins by IP as names-only with no default, while another configured MAC client assigns `record.profile`:
    //    must not claim definite refusal.
    mockApi([
      withProfile,
      {
        method: "GET",
        path: "/settings",
        body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } },
      },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: null },
          { name: "other-tablet", position: 1, macs: ["aa:bb:cc:dd:ee:02"], source_ips: [], tags: [], profile: record.profile },
        ]),
      },
    ]);
    renderApp(`/queries/${recordId(2)}`);
    const why2 = await panel("Why this profile");
    const now2 = (await within(why2).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(now2).toHaveTextContent(
        `No profile by source range (no matching client entry supplies a profile on this path, and no default profile is set), unless the device's MAC (not held by the record) is now listed on another client entry such as other-tablet (profile ${record.profile}).`,
      );
    }, T);
    expect(now2).not.toHaveTextContent("No profile: the edge refuses queries from this source.");
    expect(why2).not.toHaveTextContent("This differs from the profile applied then.");
  });

  it("preserves uncertainty on the record page when a former /24 MAC+range owner is now shadowed by a preferred /25", async () => {
    const net24 = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;
    const net25 = `${record.source_addr}/32`;
    mockApi([
      withProfile,
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: ["aa:bb:cc:dd:ee:02"], source_ips: [net24], tags: [], profile: record.profile },
          { name: "newer-sub", position: 1, macs: [], source_ips: [net25], tags: [], profile: "default" },
        ]),
      },
    ]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(now).toHaveTextContent(
        `Depends on the device's MAC, which the record does not hold: ${record.device} lists both MACs and a source range covering this address, so a MAC match would give profile ${record.profile} while a range match would now give profile default (through newer-sub).`,
      );
    }, T);
    expect(why).not.toHaveTextContent("This differs from the profile applied then.");
  });

  it("keeps dual entry attribution, distinct per-path denials, and actual MAC owners on shadowed-range record routes", async () => {
    const a = "02:00:00:00:00:01";
    const b = "02:00:00:00:00:02";
    const cidr = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;

    for (const mode of ["same", "different", "partial"] as const) {
      const restricted = mode !== "same";
      mockApi([
        {
          method: "GET",
          path: "/profiles",
          body: page([stock, { ...stock, id: record.profile, name: "Profile", admitted_sources: [{ network: restricted ? "mac-only" : "everyone" }] }]),
        },
        {
          method: "GET",
          path: "/networks",
          body: page([
            { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
            { id: "mac-only", name: "MAC", entries: [a], system: false },
          ]),
        },
        {
          method: "GET",
          path: "/clients",
          body: page([
            { name: record.device, position: 0, macs: mode === "partial" ? [a, b] : [a], source_ips: [cidr], tags: [], profile: mode === "partial" ? null : record.profile },
            { name: "newer", position: 1, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: mode === "different" ? null : record.profile },
          ]),
        },
      ]);
      const view = renderApp(`/queries/${recordId(2)}`);
      const why = await panel("Why this profile");
      const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
      await within(why).findByText(/a client entry of that name exists now/, undefined, T);
      if (mode === "same") {
        await waitFor(() => {
          expect(now).toHaveTextContent(record.profile);
          expect(now).toHaveTextContent(`through either client entry ${record.device} (by MAC) or client entry newer`);
        }, T);
        expect(now.textContent).not.toContain(", through the client entry newer (");
        expect(why).not.toHaveTextContent("This differs from the profile applied then.");
      } else if (mode === "different") {
        await waitFor(
          () => expect(now).toHaveTextContent(`a MAC match would give profile ${record.profile} while a range match would now give the default profile (default).`),
          T,
        );
        const passedText = within(why).queryByRole("list", { name: "Client entries passed over" })?.textContent ?? "";
        expect(passedText).not.toContain("which does not admit it");
      } else {
        await waitFor(
          () => expect(now).toHaveTextContent(`admits some of the MACs of the client entry ${record.device}, not all.`),
          T,
        );
        const passedText = within(why).queryByRole("list", { name: "Client entries passed over" })?.textContent ?? "";
        expect(now.textContent).not.toContain("some of the MACs of the client entry newer");
        expect(passedText).not.toContain("which does not admit it");
      }
      view.unmount();
    }
  });

  it("preserves both mac-owner and range-supplier identities and qualifies/suppresses conditional denials on removed, current, and same-profile query routes", async () => {
    const ownerMac = "02:aa:bb:cc:dd:11";
    const cidr = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;
    const vipProf = { ...stock, id: "vip", name: "VIP", admitted_sources: [{ network: "owner-mac" }] };
    const nets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "owner-mac", name: "OwnerMAC", entries: [ownerMac], system: false },
    ];

    // 1) Removed historical name (`record.device` no longer exists): preserve `mac-owner` (MAC identity)
    //    and `range-supplier` (`vip` supplier) without crediting `range-supplier` with the MAC or printing denial.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, vipProf]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: "mac-owner", position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: null },
          { name: "range-supplier", position: 1, macs: [], source_ips: [cidr], tags: [], profile: "vip" },
        ]),
      },
    ]);
    const vRemoved = renderApp(`/queries/${recordId(2)}`);
    const whyRemoved = await panel("Why this profile");
    const nowRemoved = (await within(whyRemoved).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowRemoved).toHaveTextContent(
        `The record does not include the device's MAC. Its MAC could match another client entry such as mac-owner, giving profile vip through range-supplier.`,
      );
    }, T);
    expect(nowRemoved.textContent).not.toContain("match another client entry such as range-supplier");
    expect(within(whyRemoved).queryByRole("list", { name: "Client entries passed over" })).toBeNull();
    expect(whyRemoved.textContent).not.toContain("does not admit");
    vRemoved.unmount();

    // 2) Still-current name (`record.device` IS the range supplier): keep `mac-owner` + `record.device`
    //    attribution and qualify the conditional denial instead of printing it as certain.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, vipProf]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: "mac-owner", position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: null },
          { name: record.device, position: 1, macs: [], source_ips: [cidr], tags: [], profile: "vip" },
        ]),
      },
    ]);
    const vCurrent = renderApp(`/queries/${recordId(2)}`);
    const whyCurrent = await panel("Why this profile");
    const nowCurrent = (await within(whyCurrent).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowCurrent).toHaveTextContent(`listed on another client entry such as mac-owner, giving profile vip through ${record.device}`), T);
    const passedCurrent = within(whyCurrent).getByRole("list", { name: "Client entries passed over" });
    expect(passedCurrent).toHaveTextContent(`${record.device} sets the profile vip, which does not admit this address without a matching MAC.`);
    expect(passedCurrent.textContent).not.toContain("which does not admit it.");
    vCurrent.unmount();

    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, vipProf]) },
      { method: "GET", path: "/networks", body: page(nets) },
      { method: "GET", path: "/clients", body: page([
        { name: "mac-owner", position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: null },
        { name: "host", position: 1, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: "vip" },
        { name: record.device, position: 2, macs: [], source_ips: [cidr], tags: [], profile: stock.id },
      ]) },
    ]);
    const vShadowed = renderApp(`/queries/${recordId(2)}`);
    const whyShadowed = await panel("Why this profile");
    const nowShadowed = (await within(whyShadowed).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowShadowed).toHaveTextContent(`through client entry ${record.device}`), T);
    expect(nowShadowed).not.toHaveTextContent("no longer matches this address");
    vShadowed.unmount();

    // 3) Same-profile case (`mac-owner` assigns `default`, matching the fallback profile while `range-supplier`
    //    sets `vip` admitting `mac-owner`'s MAC): confirm `default` and still qualify the conditional denial.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, vipProf]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: "mac-owner", position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: "default" },
          { name: record.device, position: 1, macs: [], source_ips: [cidr], tags: [], profile: "vip" },
        ]),
      },
    ]);
    const vSame = renderApp(`/queries/${recordId(2)}`);
    const whySame = await panel("Why this profile");
    const nowSame = (await within(whySame).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowSame).toHaveTextContent("default, the default profile"), T);
    const passedSame = within(whySame).getByRole("list", { name: "Client entries passed over" });
    expect(passedSame).toHaveTextContent(`${record.device} sets the profile vip, which does not admit this address without a matching MAC.`);
    expect(passedSame.textContent).not.toContain("which does not admit it.");
    expect(nowSame).toHaveTextContent("or through client entry mac-owner if the device's MAC, not held by the record, is listed there");
    vSame.unmount();
  });

  it("explains historical range-to-MAC fallback and suppresses or qualifies bypassed passed-over entries on record routes", async () => {
    const ownerMac = "02:aa:bb:cc:dd:22";
    const cidr24 = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;
    const cidr8 = `${record.source_addr.split(".")[0]}.0.0.0/8`;
    const allowA = { ...stock, id: "allow-a", name: "AllowA", admitted_sources: [{ network: "bank" }] };
    const rejectProf = { ...stock, id: "reject", name: "Reject", admitted_sources: [] };
    const otherProf = { ...stock, id: "other-prof", name: "Other", admitted_sources: [{ network: "everyone" }] };
    const nets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "bank", name: "Bank", entries: [ownerMac], system: false },
    ];

    // 1) Client name edited from range to MAC (`other-prof`) while `local` covers the address with `record.profile`:
    //    show range fallback and do not falsely claim the profile differs from what was applied then.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Applied" }, otherProf]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: "other-prof" },
          { name: "local", position: 1, macs: [], source_ips: [cidr24], tags: [], profile: record.profile },
        ]),
      },
    ]);
    const vMoved = renderApp(`/queries/${recordId(2)}`);
    const whyMoved = await panel("Why this profile");
    const nowMoved = (await within(whyMoved).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowMoved).toHaveTextContent(`other-prof, through the client entry ${record.device} (it lists the device's MAC)`);
      expect(nowMoved).toHaveTextContent(
        `or, if the record was historically named by a source range without that MAC, profile ${record.profile} through client entry local (its source range ${cidr24} holds the address)`,
      );
    }, T);
    expect(whyMoved).not.toHaveTextContent("This differs from the profile applied then.");
    vMoved.unmount();

    // 2) Removed name with bypassed `broad` (/8 -> reject) after `lan` (/24 -> allow-a) and names-only `mac-owner`:
    //    `broad` is bypassed on the MAC path so it must not appear as unconditionally passed over.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, allowA, rejectProf]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: "lan", position: 0, macs: [], source_ips: [cidr24], tags: [], profile: "allow-a" },
          { name: "broad", position: 1, macs: [], source_ips: [cidr8], tags: [], profile: "reject" },
          { name: "mac-owner", position: 2, macs: [ownerMac], source_ips: [], tags: [], profile: null },
        ]),
      },
    ]);
    const vBypassRemoved = renderApp(`/queries/${recordId(2)}`);
    const whyBypassRemoved = await panel("Why this profile");
    const nowBypassRemoved = (await within(whyBypassRemoved).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowBypassRemoved).toHaveTextContent("match another client entry such as mac-owner, giving profile allow-a through lan."), T);
    expect(within(whyBypassRemoved).queryByRole("list", { name: "Client entries passed over" })).toBeNull();
    vBypassRemoved.unmount();

    // 3) Still-current range name with bypassed `broad` (/8 -> reject) after it: qualify `broad` as only reached without a MAC match.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, allowA, rejectProf]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [], source_ips: [cidr24], tags: [], profile: "allow-a" },
          { name: "broad", position: 1, macs: [], source_ips: [cidr8], tags: [], profile: "reject" },
          { name: "mac-owner", position: 2, macs: [ownerMac], source_ips: [], tags: [], profile: null },
        ]),
      },
    ]);
    const vBypassCurrent = renderApp(`/queries/${recordId(2)}`);
    const whyBypassCurrent = await panel("Why this profile");
    const passedBypass = await within(whyBypassCurrent).findByRole("list", { name: "Client entries passed over" }, T);
    expect(passedBypass).toHaveTextContent("broad sets the profile reject, which does not admit this address (reached unless an earlier MAC match supplies the profile).");
    expect(passedBypass.textContent).not.toContain("which does not admit it.");
    vBypassCurrent.unmount();

    // 4) Normal query-page rendering for early uncertain unconfigured-MAC return (bafc6c22):
    //    skipped narrower denial is qualified when a configured MAC owner could take precedence, plain otherwise.
    const unconfMacOnly = { ...stock, id: "mac-only", name: "MacOnly", admitted_sources: [{ network: "unconf-bank" }] };
    const netsBafc = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "unconf-bank", name: "UnconfBank", entries: ["02:00:00:00:00:91"], system: false },
    ];
    for (const withOwner of [true, false]) {
      mockApi([
        { method: "GET", path: "/profiles", body: page([stock, rejectProf, unconfMacOnly]) },
        { method: "GET", path: "/networks", body: page(netsBafc) },
        {
          method: "GET",
          path: "/clients",
          body: page([
            { name: record.device, position: 0, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: "reject" },
            { name: "broad", position: 1, macs: [], source_ips: [cidr24], tags: [], profile: "mac-only" },
            ...(withOwner ? [{ name: "mac-owner", position: 2, macs: ["02:00:00:00:00:92"], source_ips: [], tags: [], profile: "default" }] : []),
          ]),
        },
      ]);
      const vBafc = renderApp(`/queries/${recordId(2)}`);
      const whyBafc = await panel("Why this profile");
      const passedBafc = await within(whyBafc).findByRole("list", { name: "Client entries passed over" }, T);
      if (withOwner) {
        expect(passedBafc).toHaveTextContent(
          `${record.device} sets the profile reject, which does not admit this address (reached unless an earlier MAC match supplies the profile).`,
        );
        expect(passedBafc.textContent).not.toContain("which does not admit it.");
      } else {
        expect(passedBafc).toHaveTextContent(`${record.device} sets the profile reject, which does not admit it.`);
      }
      vBafc.unmount();
    }

    // 5) Historical client name now belonging to MAC A (`other-prof`) with hidden configured MAC B on another client:
    //    5a) Direct owner supplying `record.profile`: surfaces both range fallback and `other-match` and suppresses changed-profile notice.
    const altMacB = "02:aa:bb:cc:dd:33";
    const altMacC = "02:aa:bb:cc:dd:44";
    const thirdProf = { ...stock, id: "third-prof", name: "Third", admitted_sources: [{ network: "everyone" }] };
    const appliedByMacB = { ...stock, id: record.profile, name: "Applied", admitted_sources: [{ network: "bank-b" }] };
    const netsMacB = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "bank-b", name: "BankB", entries: [altMacB], system: false },
    ];
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Applied" }, otherProf, thirdProf]) },
      { method: "GET", path: "/networks", body: page(netsMacB) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: "other-prof" },
          { name: "other-diff", position: 1, macs: [altMacC], source_ips: [], tags: [], profile: "third-prof" },
          { name: "other-match", position: 2, macs: [altMacB], source_ips: [], tags: [], profile: record.profile },
          { name: "local", position: 3, macs: [], source_ips: [cidr24], tags: [], profile: "default" },
        ]),
      },
    ]);
    const vMacBDirect = renderApp(`/queries/${recordId(2)}`);
    const whyMacBDirect = await panel("Why this profile");
    const nowMacBDirect = (await within(whyMacBDirect).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () => {
        expect(nowMacBDirect).toHaveTextContent(`other-prof, through the client entry ${record.device} (it lists the device's MAC)`);
        expect(nowMacBDirect).toHaveTextContent(`profile default through client entry local (its source range ${cidr24} holds the address)`);
        expect(nowMacBDirect).toHaveTextContent(`listed on another client entry such as other-match (profile ${record.profile})`);
      },
      T,
    );
    expect(whyMacBDirect).not.toHaveTextContent("This differs from the profile applied then.");
    vMacBDirect.unmount();

    //    5b) Owner (`mac-owner`, names-only) vs supplier (`range-supplier`, admitting MAC B with `record.profile`):
    //        preserves both owner and supplier identities and suppresses changed-profile notice.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, appliedByMacB, otherProf]) },
      { method: "GET", path: "/networks", body: page(netsMacB) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: "other-prof" },
          { name: "mac-owner", position: 1, macs: [altMacB], source_ips: [], tags: [], profile: null },
          { name: "range-supplier", position: 2, macs: [], source_ips: [cidr24], tags: [], profile: record.profile },
        ]),
      },
    ]);
    const vMacBOwnerSup = renderApp(`/queries/${recordId(2)}`);
    const whyMacBOwnerSup = await panel("Why this profile");
    const nowMacBOwnerSup = (await within(whyMacBOwnerSup).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(nowMacBOwnerSup).toHaveTextContent(
          `listed on another client entry such as mac-owner, giving profile ${record.profile} through range-supplier`,
        ),
      T,
    );
    expect(whyMacBOwnerSup).not.toHaveTextContent("This differs from the profile applied then.");
    vMacBOwnerSup.unmount();

    //    5c) When NO feasible path (MAC A, MAC-less range fallback, nor hidden MAC B) matches `record.profile`:
    //        still surfaces the difference explanation.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Applied" }, otherProf, thirdProf]) },
      { method: "GET", path: "/networks", body: page(netsMacB) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: "other-prof" },
          { name: "other-diff", position: 1, macs: [altMacB], source_ips: [], tags: [], profile: "third-prof" },
          { name: "local", position: 2, macs: [], source_ips: [cidr24], tags: [], profile: "default" },
        ]),
      },
    ]);
    const vMacBNoneMatch = renderApp(`/queries/${recordId(2)}`);
    const whyMacBNoneMatch = await panel("Why this profile");
    await waitFor(() => expect(whyMacBNoneMatch).toHaveTextContent("This differs from the profile applied then."), T);
    vMacBNoneMatch.unmount();

    // 6) Historical /24 owner now has MAC A (`other-prof`), /32 supplies `third-prof`, and MAC B owned elsewhere
    //    selects `record.profile` (direct owner, owner-vs-supplier, and partial MAC admission): render ALL feasible paths.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Applied" }, otherProf, thirdProf]) },
      { method: "GET", path: "/networks", body: page(netsMacB) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac], source_ips: [cidr24], tags: [], profile: "other-prof" },
          { name: "newer32", position: 1, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: "third-prof" },
          { name: "other-b", position: 2, macs: [altMacB], source_ips: [], tags: [], profile: record.profile },
        ]),
      },
    ]);
    const vShadowMacB = renderApp(`/queries/${recordId(2)}`);
    const whyShadowMacB = await panel("Why this profile");
    const nowShadowMacB = (await within(whyShadowMacB).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowShadowMacB).toHaveTextContent("a MAC match would give profile other-prof while a range match would now give profile third-prof (through newer32).");
      expect(nowShadowMacB).toHaveTextContent(`If the device's MAC is instead listed on another client entry such as other-b (profile ${record.profile}).`);
    }, T);
    expect(whyShadowMacB).not.toHaveTextContent("This differs from the profile applied then.");
    vShadowMacB.unmount();

    //    6b) Owner-vs-supplier on shadowed range: `mac-owner` (names-only, MAC B) falls through to `newer32` admitting MAC B with `record.profile`.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, appliedByMacB, otherProf, thirdProf]) },
      { method: "GET", path: "/networks", body: page(netsMacB) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac], source_ips: [cidr8], tags: [], profile: "other-prof" },
          { name: "newer32", position: 1, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: record.profile },
          { name: "mid24", position: 2, macs: [], source_ips: [cidr24], tags: [], profile: "third-prof" },
          { name: "mac-owner", position: 3, macs: [altMacB], source_ips: [], tags: [], profile: null },
        ]),
      },
    ]);
    const vShadowOwnerSup = renderApp(`/queries/${recordId(2)}`);
    const whyShadowOwnerSup = await panel("Why this profile");
    const nowShadowOwnerSup = (await within(whyShadowOwnerSup).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowShadowOwnerSup).toHaveTextContent("a MAC match would give profile other-prof while a range match would now give profile third-prof (through mid24).");
      expect(nowShadowOwnerSup).toHaveTextContent(`listed on another client entry such as mac-owner, giving profile ${record.profile} through newer32.`);
    }, T);
    expect(whyShadowOwnerSup).not.toHaveTextContent("This differs from the profile applied then.");
    vShadowOwnerSup.unmount();

    //    6c) Partial MAC admission (`record.device` [ownerMac, altMacC] -> allow-a) with `other-b` ([altMacB] -> record.profile):
    //        renders `other-b` alongside partial admission and suppresses changed-profile notice.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Applied" }, allowA, thirdProf]) },
      { method: "GET", path: "/networks", body: page([...nets, { id: "bank-b", name: "BankB", entries: [altMacB], system: false }]) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac, altMacC], source_ips: [], tags: [], profile: "allow-a" },
          { name: "other-b", position: 1, macs: [altMacB], source_ips: [], tags: [], profile: record.profile },
          { name: "local", position: 2, macs: [], source_ips: [cidr24], tags: [], profile: "third-prof" },
        ]),
      },
    ]);
    const vPartialB = renderApp(`/queries/${recordId(2)}`);
    const whyPartialB = await panel("Why this profile");
    const nowPartialB = (await within(whyPartialB).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowPartialB).toHaveTextContent(`admits some of the MACs of the client entry ${record.device}, not all.`);
      expect(nowPartialB).toHaveTextContent("it now gets profile third-prof through client entry local");
      expect(nowPartialB).toHaveTextContent(`If the device's MAC is instead listed on another client entry such as other-b (profile ${record.profile}).`);
    }, T);
    expect(whyPartialB).not.toHaveTextContent("This differs from the profile applied then.");
    vPartialB.unmount();

    // 7) Nonconcrete fallback `dependsOnMac` (`unconfigured_mac`):
    //    7a) Only `other-prof`, `mac-only` (unconfigured MAC), and `default` are feasible while record applied `record.profile`:
    //        definite difference notice IS shown.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Applied" }, otherProf, unconfMacOnly]) },
      { method: "GET", path: "/networks", body: page(netsBafc) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: "other-prof" },
          { name: "local", position: 1, macs: [], source_ips: [cidr24], tags: [], profile: "mac-only" },
        ]),
      },
    ]);
    const vDefiniteDiff = renderApp(`/queries/${recordId(2)}`);
    const whyDefiniteDiff = await panel("Why this profile");
    await within(whyDefiniteDiff).findByText("By the client list now", { selector: "dt" }, T);
    await waitFor(() => expect(whyDefiniteDiff).toHaveTextContent("This differs from the profile applied then."), T);
    vDefiniteDiff.unmount();

    //    7b) Genuine uncertainty control: the MAC-restricted fallback profile IS `record.profile`, so difference notice is suppressed.
    const unconfApplied = { ...stock, id: record.profile, name: "Applied", admitted_sources: [{ network: "unconf-bank" }] };
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, unconfApplied, otherProf]) },
      { method: "GET", path: "/networks", body: page(netsBafc) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [ownerMac], source_ips: [], tags: [], profile: "other-prof" },
          { name: "local", position: 1, macs: [], source_ips: [cidr24], tags: [], profile: record.profile },
        ]),
      },
    ]);
    const vUncertainMatch = renderApp(`/queries/${recordId(2)}`);
    const whyUncertainMatch = await panel("Why this profile");
    const nowUncertainMatch = (await within(whyUncertainMatch).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowUncertainMatch).toHaveTextContent(`admits an unconfigured MAC`), T);
    expect(whyUncertainMatch).not.toHaveTextContent("This differs from the profile applied then.");
    vUncertainMatch.unmount();
  });

  it("qualifies a current MAC-only named entry with no profile as MAC-path-only, while a matching range entry stays unconditional", async () => {
    // 1) Current MAC-only named client with no profile: only visited on that MAC's path.
    mockApi([{ method: "GET", path: "/clients", body: page([
      { name: record.device, position: 0, macs: ["aa:bb:cc:dd:ee:02"], source_ips: [], tags: [], profile: null },
      { name: "another-client", position: 1, macs: ["aa:bb:cc:dd:ee:03"], source_ips: [], tags: [], profile: null },
    ]) }]);
    const vMacOnly = renderApp(`/queries/${recordId(2)}`);
    const whyMac = await panel("Why this profile");
    const nowMac = (await within(whyMac).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowMac).toHaveTextContent(/no matching client entry supplies a profile on this path/), T);
    expect(nowMac).not.toHaveTextContent(/otherwise no client entry names it/);
    const passedMac = within(whyMac).getByRole("list", { name: "Client entries passed over" });
    expect(passedMac).toHaveTextContent(`${record.device} matches only if the device carries its MAC, and sets no profile.`);
    expect(passedMac.textContent).not.toContain(`${record.device} sets no profile.`);
    vMacOnly.unmount();

    // 2) Range-matching client with no profile (and no other MAC owner): unconditionally names the source.
    mockApi([{ method: "GET", path: "/clients", body: page([{ name: record.device, position: 0, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: null }]) }]);
    renderApp(`/queries/${recordId(2)}`);
    const whyRange = await panel("Why this profile");
    const nowRange = (await within(whyRange).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowRange).toHaveTextContent(/no matching client entry supplies a profile on this path/);
      expect(within(whyRange).getByRole("list", { name: "Client entries passed over" })).toHaveTextContent(`${record.device} sets no profile.`);
    }, T);
  });

  it("a different profile now is said as a difference with its possible causes, not as a change", async () => {
    // The captured core's client list has no entry for this source: the default profile applies now.
    mockApi();
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(now).toHaveTextContent(/the default profile, because no matching client entry supplies a profile on this path/);
      expect(within(why).getByText(/This differs from the profile applied then\. That does not have to be a change/)).toBeInTheDocument();
      expect(within(why).getByText(/no client entry has that name now/)).toBeInTheDocument();
    }, T);
  });

  it.each([true, false])("allows a current MAC owner to name a source whose former client was removed (default set: %s)", async (hasDefault) => {
    const settings = fixtures["/settings"];
    mockApi([{ method: "GET", path: "/settings", body: hasDefault ? settings : { ...settings, settings: { ...settings.settings, default_profile: null } } },
      { method: "GET", path: "/clients", body: page([
      { name: "first-owner", position: 0, macs: ["aa:bb:cc:dd:ee:02"], source_ips: [], tags: [], profile: null },
      { name: "second-owner", position: 1, macs: ["aa:bb:cc:dd:ee:03"], source_ips: [], tags: [], profile: null },
    ]) }]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    const now = (await within(why).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(now).toHaveTextContent(hasDefault ? "the default profile" : "the edge refuses queries"), T);
    expect(now).not.toHaveTextContent(/no client entry names (it|this source)/i);
  });

  it("explains a profile difference using the MAC recorded for the query", async () => {
    const detail = { ...recordDetail(2), device: "aa:bb:cc:dd:ee:02" };
    mockApi([{ method: "GET", path: `/logs/${recordId(2)}`, body: detail }]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("Why this profile");
    await within(why).findByText(/This differs from the profile applied then/, {}, T);
    expect(why).not.toHaveTextContent(/record does not hold the device.s MAC/);
  });

  it("renders all distinct feasible paths for multi-path historical MAC+range records and bounds large-fleet alternatives", async () => {
    const macA = "02:00:00:00:01:01";
    const macB = "02:00:00:00:01:02";
    const macC = "02:00:00:00:01:03";
    const macD = "02:00:00:00:01:04";
    const macU = "02:00:00:00:01:99";
    const cidr24 = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;
    const cidr32 = `${record.source_addr}/32`;

    const allowA = { ...stock, id: "allow-a", name: "AllowA", admitted_sources: [{ network: "net-a" }] };
    const allowU = { ...stock, id: "allow-u", name: "AllowU", admitted_sources: [{ network: "net-u" }] };
    const profQ = { ...stock, id: "prof-q", name: "ProfQ", admitted_sources: [{ network: "net-a" }] };
    const profR = { ...stock, id: "prof-r", name: "ProfR", admitted_sources: [{ network: "everyone" }] };
    const profS = { ...stock, id: "prof-s", name: "ProfS", admitted_sources: [{ network: "everyone" }] };
    const appliedProf = { ...stock, id: record.profile, name: "Applied", admitted_sources: [{ network: "everyone" }] };
    const nets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-a", name: "NetA", entries: [macA], system: false },
      { id: "net-u", name: "NetU", entries: [macU], system: false },
    ];

    // Scenario A: former /24 owner (`record.device`) now has [A, B] -> allow-a (admitting A only),
    // /32 (`newer`) supplies `record.profile` for B and MAC-less path, plus `other1 -> prof-r` and `other2 -> prof-s`.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, appliedProf, allowA, profR, profS]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA, macB], source_ips: [cidr24], tags: [], profile: "allow-a" },
          { name: "newer", position: 1, macs: [], source_ips: [cidr32], tags: [], profile: record.profile },
          { name: "other1", position: 2, macs: [macC], source_ips: [], tags: [], profile: "prof-r" },
          { name: "other2", position: 3, macs: [macD], source_ips: [], tags: [], profile: "prof-s" },
        ]),
      },
    ]);
    const vA = renderApp(`/queries/${recordId(2)}`);
    const whyA = await panel("Why this profile");
    const nowA = (await within(whyA).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowA).toHaveTextContent(`the profile allow-a admits some of the MACs of the client entry ${record.device}, not all.`);
      expect(nowA).toHaveTextContent(
        `Another MAC of ${record.device}, or a source-range match without ${record.device}'s MAC, gets profile ${record.profile} through client entry newer (its source range ${cidr32} holds the address).`,
      );
      expect(nowA).toHaveTextContent("listed on another client entry such as other1 (profile prof-r) or other2 (profile prof-s).");
    }, T);
    expect(whyA).not.toHaveTextContent("This differs from the profile applied then.");
    vA.unmount();

    // Scenario B1 (reverse): /32 (`newer`) admits unconfigured MAC (`allow-u`), default = `default`,
    // `record.device` has [A] -> `prof-q` (full MAC admission), plus `other1 -> prof-r` and `other2 -> prof-s`.
    // When `record.profile` is applied by `other2` (or reachable as `allow-u`), all distinct paths render truthfully with no spurious diff.
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, appliedProf, allowU, profQ, profR]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA], source_ips: [cidr24], tags: [], profile: "prof-q" },
          { name: "newer", position: 1, macs: [], source_ips: [cidr32], tags: [], profile: "allow-u" },
          { name: "other1", position: 2, macs: [macC], source_ips: [], tags: [], profile: "prof-r" },
          { name: "other2", position: 3, macs: [macD], source_ips: [], tags: [], profile: record.profile },
        ]),
      },
    ]);
    const vB1 = renderApp(`/queries/${recordId(2)}`);
    const whyB1 = await panel("Why this profile");
    const nowB1 = (await within(whyB1).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowB1).toHaveTextContent("the profile allow-u admits a MAC address that is not listed on another client entry.");
      expect(nowB1).toHaveTextContent(
        `On the source-range path, an admitted unconfigured MAC gets profile allow-u through client entry newer (its source range ${cidr32} holds the address); otherwise it gets the default profile (default).`,
      );
      expect(nowB1).toHaveTextContent(
        `If the device carries ${record.device}'s MAC, it gets profile prof-q through client entry ${record.device} (by MAC).`,
      );
      expect(nowB1).toHaveTextContent(`other2 (profile ${record.profile}) or other1 (profile prof-r).`);
    }, T);
    expect(whyB1).not.toHaveTextContent("This differs from the profile applied then.");
    vB1.unmount();

    // Scenario B2 (combined partial MAC + unconfigured MAC): `record.device` has [A, B] -> `allow-a`,
    // `newer` /32 -> `allow-u`, default = `default`, plus `other1 -> prof-r` and `other2 -> prof-s` (none matching `record.profile` -> diff notice shown).
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, appliedProf, allowA, allowU, profR, profS]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA, macB], source_ips: [cidr24], tags: [], profile: "allow-a" },
          { name: "newer", position: 1, macs: [], source_ips: [cidr32], tags: [], profile: "allow-u" },
          { name: "other1", position: 2, macs: [macC], source_ips: [], tags: [], profile: "prof-r" },
          { name: "other2", position: 3, macs: [macD], source_ips: [], tags: [], profile: "prof-s" },
        ]),
      },
    ]);
    const vB2 = renderApp(`/queries/${recordId(2)}`);
    const whyB2 = await panel("Why this profile");
    const nowB2 = (await within(whyB2).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowB2).toHaveTextContent(`the profile allow-a admits some of the MACs of the client entry ${record.device}, not all.`);
      expect(nowB2).toHaveTextContent(`Another MAC of ${record.device} gets the default profile (default).`);
      expect(nowB2).toHaveTextContent(
        `If the record matched by source range without ${record.device}'s MAC, an admitted unconfigured MAC gets profile allow-u through client entry newer (its source range ${cidr32} holds the address); otherwise it gets the default profile (default).`,
      );
      expect(nowB2).toHaveTextContent("other1 (profile prof-r) or other2 (profile prof-s).");
      expect(whyB2).toHaveTextContent("This differs from the profile applied then.");
    }, T);
    vB2.unmount();

    // Large fleet bounded rendering: 10 distinct configured MAC alternatives where the last matches `record.profile`:
    // prioritizes `record.profile` into the shown slice, bounds rendered list to 4, and summarizes remaining count.
    const fleetProfiles = [
      stock,
      appliedProf,
      ...Array.from({ length: 9 }, (_, i) => ({ ...stock, id: `fleet-p-${i}`, name: `Fleet${i}`, admitted_sources: [{ network: "everyone" }] })),
    ];
    const fleetClients = [
      { name: record.device, position: 0, macs: [], source_ips: [cidr32], tags: [], profile: "default" },
      ...Array.from({ length: 9 }, (_, i) => ({
        name: `fleet-c-${i}`,
        position: i + 1,
        macs: [`02:00:00:00:02:${i.toString(16).padStart(2, "0")}`],
        source_ips: [],
        tags: [],
        profile: `fleet-p-${i}`,
      })),
      { name: "fleet-match", position: 10, macs: ["02:00:00:00:02:ff"], source_ips: [], tags: [], profile: record.profile },
    ];
    mockApi([
      { method: "GET", path: "/profiles", body: page(fleetProfiles) },
      { method: "GET", path: "/networks", body: page(nets) },
      { method: "GET", path: "/clients", body: page(fleetClients) },
    ]);
    const vFleet = renderApp(`/queries/${recordId(2)}`);
    const whyFleet = await panel("Why this profile");
    const nowFleet = (await within(whyFleet).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowFleet).toHaveTextContent(`fleet-match (profile ${record.profile})`);
      expect(nowFleet).toHaveTextContent("or 6 more configured MAC alternatives");
    }, T);
    expect(nowFleet.textContent).not.toContain("fleet-c-8");
    expect(whyFleet).not.toHaveTextContent("This differs from the profile applied then.");
    vFleet.unmount();
  });

  it("renders all collected unconfigured-MAC historical fallback paths (full, partial, refused, and bounded overflow) for formerly range-named MAC-only clients", async () => {
    const macA = "02:00:00:00:03:01";
    const macB = "02:00:00:00:03:02";
    const macC = "02:00:00:00:03:03";
    const macX = "02:00:00:00:03:91";
    const macY = "02:00:00:00:03:92";
    const cidr32 = `${record.source_addr}/32`;
    const cidr24 = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;

    const otherProf = { ...stock, id: "other-prof", name: "Other", admitted_sources: [{ network: "everyone" }] };
    const allowA = { ...stock, id: "allow-a", name: "AllowA", admitted_sources: [{ network: "net-a" }] };
    const profX = { ...stock, id: "prof-x", name: "ProfX", admitted_sources: [{ network: "net-x" }] };
    const profYApplied = { ...stock, id: record.profile, name: "AppliedY", admitted_sources: [{ network: "net-y" }] };
    const profR = { ...stock, id: "prof-r", name: "ProfR", admitted_sources: [{ network: "everyone" }] };
    const nets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-a", name: "NetA", entries: [macA], system: false },
      { id: "net-x", name: "NetX", entries: [macX], system: false },
      { id: "net-y", name: "NetY", entries: [macY], system: false },
    ];

    // 1) Full named-MAC admission (`record.device` [macA] -> other-prof) with /32 admitting unconfigured X
    //    and /24 admitting unconfigured Y (`record.profile`) + default fallback:
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, otherProf, profX, profYApplied]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA], source_ips: [], tags: [], profile: "other-prof" },
          { name: "narrow", position: 1, macs: [], source_ips: [cidr32], tags: [], profile: "prof-x" },
          { name: "broad", position: 2, macs: [], source_ips: [cidr24], tags: [], profile: record.profile },
        ]),
      },
    ]);
    const vFull = renderApp(`/queries/${recordId(2)}`);
    const whyFull = await panel("Why this profile");
    const nowFull = (await within(whyFull).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowFull).toHaveTextContent(`other-prof, through the client entry ${record.device} (it lists the device's MAC)`);
      expect(nowFull).toHaveTextContent(
        `an admitted unconfigured MAC gets profile prof-x through client entry narrow (its source range ${cidr32} holds the address) or profile ${record.profile} through client entry broad (its source range ${cidr24} holds the address); otherwise the default profile (default)`,
      );
    }, T);
    expect(whyFull).not.toHaveTextContent("This differs from the profile applied then.");
    vFull.unmount();

    // 2) Partial named-MAC admission (`record.device` [macA, macB] -> allow-a) with the same /32 + /24 unconfigured fallback:
    mockApi([
      { method: "GET", path: "/profiles", body: page([stock, allowA, profX, profYApplied]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA, macB], source_ips: [], tags: [], profile: "allow-a" },
          { name: "narrow", position: 1, macs: [], source_ips: [cidr32], tags: [], profile: "prof-x" },
          { name: "broad", position: 2, macs: [], source_ips: [cidr24], tags: [], profile: record.profile },
        ]),
      },
    ]);
    const vPartial = renderApp(`/queries/${recordId(2)}`);
    const whyPartial = await panel("Why this profile");
    const nowPartial = (await within(whyPartial).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowPartial).toHaveTextContent(`the profile allow-a admits some of the MACs of the client entry ${record.device}, not all.`);
      expect(nowPartial).toHaveTextContent(`Another MAC of ${record.device} gets the default profile (default).`);
      expect(nowPartial).toHaveTextContent(
        `an admitted unconfigured MAC gets profile prof-x through client entry narrow (its source range ${cidr32} holds the address) or profile ${record.profile} through client entry broad (its source range ${cidr24} holds the address); otherwise the default profile (default)`,
      );
    }, T);
    expect(whyPartial).not.toHaveTextContent("This differs from the profile applied then.");
    vPartial.unmount();

    // 3) No-profile MAC-only client with no default (both with and without another configured MAC override):
    //    renders both /32 and /24 unconfigured-MAC fallback paths and qualifies their pass-overs on the MAC path.
    for (const withOther of [false, true]) {
      mockApi([
        { method: "GET", path: "/profiles", body: page([stock, profX, profYApplied, profR]) },
        { method: "GET", path: "/networks", body: page(nets) },
        {
          method: "GET",
          path: "/settings",
          body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } },
        },
        {
          method: "GET",
          path: "/clients",
          body: page([
            { name: record.device, position: 0, macs: [macA], source_ips: [], tags: [], profile: null },
            { name: "narrow", position: 1, macs: [], source_ips: [cidr32], tags: [], profile: "prof-x" },
            { name: "broad", position: 2, macs: [], source_ips: [cidr24], tags: [], profile: record.profile },
            ...(withOther ? [{ name: "other1", position: 3, macs: [macC], source_ips: [], tags: [], profile: "prof-r" }] : []),
          ]),
        },
      ]);
      const vRef = renderApp(`/queries/${recordId(2)}`);
      const whyRef = await panel("Why this profile");
      const nowRef = (await within(whyRef).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
      await waitFor(() => {
        expect(nowRef).toHaveTextContent(
          `an admitted unconfigured MAC gets profile prof-x through client entry narrow (its source range ${cidr32} holds the address) or profile ${record.profile} through client entry broad (its source range ${cidr24} holds the address); otherwise no profile (refused)`,
        );
      }, T);
      if (withOther) {
        expect(nowRef).toHaveTextContent("listed on another client entry such as other1 (profile prof-r).");
      }
      const passed = within(whyRef).getByRole("list", { name: "Client entries passed over" });
      expect(passed).toHaveTextContent("narrow sets the profile prof-x, which does not admit this address without a matching MAC.");
      expect(passed).toHaveTextContent(`broad sets the profile ${record.profile}, which does not admit this address without a matching MAC.`);
      expect(whyRef).not.toHaveTextContent("This differs from the profile applied then.");
      vRef.unmount();
    }

    // 4) Bounded overflow and recorded-profile visibility across 6 nested unconfigured-MAC fallback ranges
    //    where the 6th (`/27` -> `record.profile`) matches the recorded profile:
    const octets = record.source_addr.split(".").map(Number);
    const ipInt = (((octets[0] ?? 0) << 24) | ((octets[1] ?? 0) << 16) | ((octets[2] ?? 0) << 8) | (octets[3] ?? 0)) >>> 0;
    const nestedCidr = (prefix: number) => {
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const net = (ipInt & mask) >>> 0;
      return `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${prefix}`;
    };
    const manyNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      ...Array.from({ length: 6 }, (_, i) => ({
        id: `unconf-n-${i}`,
        name: `UN${i}`,
        entries: [`02:00:00:00:04:${(i + 1).toString(16).padStart(2, "0")}`],
        system: false,
      })),
    ];
    const manyProfs = [
      stock,
      otherProf,
      ...Array.from({ length: 5 }, (_, i) => ({ ...stock, id: `up-${i}`, name: `UP${i}`, admitted_sources: [{ network: `unconf-n-${i}` }] })),
      { ...stock, id: record.profile, name: "AppliedLast", admitted_sources: [{ network: "unconf-n-5" }] },
    ];
    const manyClients = [
      { name: record.device, position: 0, macs: [macA], source_ips: [], tags: [], profile: "other-prof" },
      ...Array.from({ length: 5 }, (_, i) => ({
        name: `rng-${i}`,
        position: i + 1,
        macs: [],
        source_ips: [nestedCidr(32 - i)],
        tags: [],
        profile: `up-${i}`,
      })),
      { name: "rng-applied", position: 6, macs: [], source_ips: [nestedCidr(27)], tags: [], profile: record.profile },
    ];
    mockApi([
      { method: "GET", path: "/profiles", body: page(manyProfs) },
      { method: "GET", path: "/networks", body: page(manyNets) },
      { method: "GET", path: "/clients", body: page(manyClients) },
    ]);
    const vMany = renderApp(`/queries/${recordId(2)}`);
    const whyMany = await panel("Why this profile");
    const nowMany = (await within(whyMany).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowMany).toHaveTextContent(`profile ${record.profile} through client entry rng-applied (its source range ${nestedCidr(27)} holds the address)`);
      expect(nowMany).toHaveTextContent("or 2 more; otherwise the default profile (default)");
    }, T);
    expect(nowMany.textContent).not.toContain("rng-4");
    expect(whyMany).not.toHaveTextContent("This differs from the profile applied then.");
    vMany.unmount();
  });

  it("keeps and renders historical range-path refusal when all owned partial-MAC outcomes succeed, avoids redundant overlap, bounds alternatives, and keeps explicit-MAC fast path", async () => {
    const mac1 = "02:00:00:00:06:01";
    const mac2 = "02:00:00:00:06:02";
    const cidr24 = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;

    const profA = { ...stock, id: record.profile, name: "ProfA", admitted_sources: [{ network: "net-m1" }] };
    const profB = { ...stock, id: "prof-b", name: "ProfB", admitted_sources: [{ network: "net-m2" }] };
    const nets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-m1", name: "NetM1", entries: [mac1], system: false },
      { id: "net-m2", name: "NetM2", entries: [mac2], system: false },
    ];
    const noDefault = { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } };

    // 1) All owned MACs succeed (`mac1` -> `record.profile` directly, `mac2` -> `prof-b` through `range-b`),
    //    while a historical range-only query without those MACs falls through to refusal (`default: null`).
    mockApi([
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page([stock, profA, profB]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [mac1, mac2], source_ips: [], tags: [], profile: record.profile },
          { name: "range-b", position: 1, macs: [], source_ips: [cidr24], tags: [], profile: "prof-b" },
        ]),
      },
    ]);
    const vRefusal = renderApp(`/queries/${recordId(2)}`);
    const whyRefusal = await panel("Why this profile");
    const nowRefusal = (await within(whyRefusal).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowRefusal).toHaveTextContent(`the profile ${record.profile} admits some of the MACs of the client entry ${record.device}, not all.`);
      expect(nowRefusal).toHaveTextContent(`Another MAC of ${record.device} gets profile prof-b through client entry range-b (its source range ${cidr24} holds the address).`);
      expect(nowRefusal).toHaveTextContent("If the record was historically named by a source range without that MAC, it now gets no profile (refused).");
    }, T);
    expect(whyRefusal).not.toHaveTextContent("This differs from the profile applied then.");
    vRefusal.unmount();

    // 2) Genuine refusal overlap control (no `range-b`, so `mac2` already gets refused):
    //    does NOT repeat a redundant historical range refusal sentence.
    mockApi([
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page([stock, profA]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: record.device, position: 0, macs: [mac1, mac2], source_ips: [], tags: [], profile: record.profile }]),
      },
    ]);
    const vOverlap = renderApp(`/queries/${recordId(2)}`);
    const whyOverlap = await panel("Why this profile");
    const nowOverlap = (await within(whyOverlap).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowOverlap).toHaveTextContent(`Another MAC of ${record.device} gets no profile (refused).`), T);
    expect(nowOverlap.textContent).not.toContain("historically named by a source range without that MAC");
    vOverlap.unmount();

    // 3) Bounded alternatives with refusal fallback: 7 owned MACs (`mac1` direct `other-p`, 6 range-supplied
    //    profiles where the 6th gives `record.profile`, range-only -> refused): bounds owned outcomes to 4
    //    with `record.profile` promoted and `or 2 more`, while still rendering refusal fallback.
    const octets = record.source_addr.split(".").map(Number);
    const ipInt = (((octets[0] ?? 0) << 24) | ((octets[1] ?? 0) << 16) | ((octets[2] ?? 0) << 8) | (octets[3] ?? 0)) >>> 0;
    const nestedCidr = (prefix: number) => {
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const net = (ipInt & mask) >>> 0;
      return `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${prefix}`;
    };
    const sevenMacs = Array.from({ length: 7 }, (_, i) => `02:00:00:00:07:${(i + 1).toString(16).padStart(2, "0")}`);
    const boundedNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      ...sevenMacs.map((m, i) => ({ id: `bm-${i}`, name: `BM${i}`, entries: [m], system: false })),
    ];
    const boundedProfs = [
      stock,
      { ...stock, id: "first-p", name: "FirstP", admitted_sources: [{ network: "bm-0" }] },
      ...Array.from({ length: 5 }, (_, i) => ({ ...stock, id: `bp-${i}`, name: `BP${i}`, admitted_sources: [{ network: `bm-${i + 1}` }] })),
      { ...stock, id: record.profile, name: "AppliedLast", admitted_sources: [{ network: "bm-6" }] },
    ];
    const boundedClients = [
      { name: record.device, position: 0, macs: sevenMacs, source_ips: [], tags: [], profile: "first-p" },
      ...Array.from({ length: 5 }, (_, i) => ({
        name: `br-${i}`,
        position: i + 1,
        macs: [],
        source_ips: [nestedCidr(32 - i)],
        tags: [],
        profile: `bp-${i}`,
      })),
      { name: "br-applied", position: 6, macs: [], source_ips: [nestedCidr(27)], tags: [], profile: record.profile },
    ];
    mockApi([
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page(boundedProfs) },
      { method: "GET", path: "/networks", body: page(boundedNets) },
      { method: "GET", path: "/clients", body: page(boundedClients) },
    ]);
    const vBounded = renderApp(`/queries/${recordId(2)}`);
    const whyBounded = await panel("Why this profile");
    const nowBounded = (await within(whyBounded).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowBounded).toHaveTextContent(`profile ${record.profile} through client entry br-applied`);
      expect(nowBounded).toHaveTextContent("or 2 more.");
      expect(nowBounded).toHaveTextContent("If the record was historically named by a source range without that MAC, it now gets no profile (refused).");
    }, T);
    expect(nowBounded.textContent).not.toContain("br-4");
    expect(whyBounded).not.toHaveTextContent("This differs from the profile applied then.");
    vBounded.unmount();

    // 4) Explicit-MAC control: record carrying `mac2` directly resolves concretely to `prof-b` through `range-b`
    //    without historical fallback or missing-MAC claims.
    const explicitDetail = { ...recordDetail(2), device: mac2 };
    mockApi([
      { method: "GET", path: `/logs/${recordId(2)}`, body: explicitDetail },
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page([stock, profA, profB]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [mac1, mac2], source_ips: [], tags: [], profile: record.profile },
          { name: "range-b", position: 1, macs: [], source_ips: [cidr24], tags: [], profile: "prof-b" },
        ]),
      },
    ]);
    const vExplicit = renderApp(`/queries/${recordId(2)}`);
    const whyExplicit = await panel("Why this profile");
    const nowExplicit = (await within(whyExplicit).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowExplicit).toHaveTextContent(`prof-b, through the client entry range-b (its source range ${cidr24} holds the address)`), T);
    expect(nowExplicit.textContent).not.toContain("historically named");
    expect(whyExplicit).toHaveTextContent("This differs from the profile applied then.");
    expect(whyExplicit).not.toHaveTextContent(/record does not hold the device.s MAC/);
    vExplicit.unmount();

    // 5) Routed explicit-MAC names-only match that still reaches a range (with an ineligible narrower range
    //    passed over in between): passes over the MAC client cleanly and reaches `house` without bypass wording.
    const explicitNamesOnlyMac = "02:aa:bb:cc:dd:99";
    const rejectOnlyProf = { ...stock, id: "reject-only", name: "RejectOnly", admitted_sources: [] };
    const houseProf = { ...stock, id: "house-prof", name: "HouseProf", admitted_sources: [{ network: "everyone" }] };
    mockApi([
      { method: "GET", path: `/logs/${recordId(2)}`, body: { ...recordDetail(2), device: explicitNamesOnlyMac } },
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page([stock, rejectOnlyProf, houseProf]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: "nursery", position: 0, macs: [explicitNamesOnlyMac], source_ips: [], tags: [], profile: null },
          { name: "narrow-reject", position: 1, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: "reject-only" },
          { name: "house", position: 2, macs: [], source_ips: [cidr24], tags: [], profile: "house-prof" },
        ]),
      },
    ]);
    const vExplicitNamesOnly = renderApp(`/queries/${recordId(2)}`);
    const whyExplicitNamesOnly = await panel("Why this profile");
    const nowExplicitNamesOnly = (await within(whyExplicitNamesOnly).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowExplicitNamesOnly).toHaveTextContent(`house-prof, through the client entry house (its source range ${cidr24} holds the address)`), T);
    expect(nowExplicitNamesOnly.textContent).not.toContain("historically named");
    const passedExplicitNamesOnly = await within(whyExplicitNamesOnly).findByRole("list", { name: "Client entries passed over" }, T);
    expect(passedExplicitNamesOnly).toHaveTextContent("nursery sets no profile.");
    expect(passedExplicitNamesOnly).toHaveTextContent("narrow-reject sets the profile reject-only, which does not admit it.");
    expect(passedExplicitNamesOnly.textContent).not.toContain("reached unless");
    vExplicitNamesOnly.unmount();

    // 6) Eight owned MACs (7 return profiles, 1 refuses, historical range path also refuses):
    //    keeps refusal visible within the bounded 4-item display, counts hidden alternatives accurately (3 more),
    //    prioritizes the recorded profile even at boundary index 3, and handles both with and without range overlap.
    const eightMacs = Array.from({ length: 8 }, (_, i) => `02:00:00:00:08:${(i + 1).toString(16).padStart(2, "0")}`);
    const unconfMac99 = "02:00:00:00:99:99";
    const eightNets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      ...eightMacs.slice(0, 7).map((m, i) => ({ id: `em-${i}`, name: `EM${i}`, entries: [m], system: false })),
      { id: "unconf-99", name: "Unconf99", entries: [unconfMac99], system: false },
    ];
    const eightProfs = [
      stock,
      { ...stock, id: "first-8", name: "First8", admitted_sources: [{ network: "em-0" }] },
      ...Array.from({ length: 5 }, (_, i) => ({ ...stock, id: `ep-${i}`, name: `EP${i}`, admitted_sources: [{ network: `em-${i + 1}` }] })),
      { ...stock, id: record.profile, name: "Applied8", admitted_sources: [{ network: "em-6" }] },
      { ...stock, id: "unconf-def", name: "UnconfDef", admitted_sources: [{ network: "unconf-99" }] },
    ];
    const eightClients = [
      { name: record.device, position: 0, macs: eightMacs, source_ips: [], tags: [], profile: "first-8" },
      ...Array.from({ length: 5 }, (_, i) => ({
        name: `er-${i}`,
        position: i + 1,
        macs: [],
        source_ips: [nestedCidr(32 - i)],
        tags: [],
        profile: `ep-${i}`,
      })),
      { name: "er-applied", position: 6, macs: [], source_ips: [nestedCidr(27)], tags: [], profile: record.profile },
    ];

    // 6a) With range overlap (8th MAC refuses AND historical range path refuses):
    mockApi([
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page(eightProfs) },
      { method: "GET", path: "/networks", body: page(eightNets) },
      { method: "GET", path: "/clients", body: page(eightClients) },
    ]);
    const vEightOverlap = renderApp(`/queries/${recordId(2)}`);
    const whyEightOverlap = await panel("Why this profile");
    const nowEightOverlap = (await within(whyEightOverlap).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowEightOverlap).toHaveTextContent(`profile ${record.profile} through client entry er-applied`);
      expect(nowEightOverlap).toHaveTextContent("3 more alternatives, or no profile (refused).");
    }, T);
    expect(nowEightOverlap.textContent).not.toContain("er-2");
    expect(nowEightOverlap.textContent).not.toContain("historically named by a source range without that MAC");
    expect(whyEightOverlap).not.toHaveTextContent("This differs from the profile applied then.");
    vEightOverlap.unmount();

    // 6b) Boundary prioritization when recorded profile is the 4th non-refusal outcome (index 3):
    //     reserving slot 4 for refusal must still promote the recorded profile into the 3 visible profile slots.
    const eightBoundaryMacs = [
      eightMacs[0]!,
      eightMacs[1]!,
      eightMacs[2]!,
      eightMacs[3]!,
      eightMacs[6]!,
      eightMacs[4]!,
      eightMacs[5]!,
      eightMacs[7]!,
    ];
    const eightBoundaryClients = [
      { name: record.device, position: 0, macs: eightBoundaryMacs, source_ips: [], tags: [], profile: "first-8" },
      { name: "er-0", position: 1, macs: [], source_ips: [nestedCidr(32)], tags: [], profile: "ep-0" },
      { name: "er-1", position: 2, macs: [], source_ips: [nestedCidr(31)], tags: [], profile: "ep-1" },
      { name: "er-2", position: 3, macs: [], source_ips: [nestedCidr(30)], tags: [], profile: "ep-2" },
      { name: "er-applied-idx3", position: 4, macs: [], source_ips: [nestedCidr(29)], tags: [], profile: record.profile },
      { name: "er-3", position: 5, macs: [], source_ips: [nestedCidr(28)], tags: [], profile: "ep-3" },
      { name: "er-4", position: 6, macs: [], source_ips: [nestedCidr(27)], tags: [], profile: "ep-4" },
    ];
    mockApi([
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page(eightProfs) },
      { method: "GET", path: "/networks", body: page(eightNets) },
      { method: "GET", path: "/clients", body: page(eightBoundaryClients) },
    ]);
    const vEightIdx3 = renderApp(`/queries/${recordId(2)}`);
    const whyEightIdx3 = await panel("Why this profile");
    const nowEightIdx3 = (await within(whyEightIdx3).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowEightIdx3).toHaveTextContent(`profile ${record.profile} through client entry er-applied-idx3`);
      expect(nowEightIdx3).toHaveTextContent("3 more alternatives, or no profile (refused).");
    }, T);
    expect(whyEightIdx3).not.toHaveTextContent("This differs from the profile applied then.");
    vEightIdx3.unmount();

    // 6c) Without range overlap (8th MAC still refuses, historical range path reaches unconfigured-MAC default):
    //     keeps refusal visible with exact overflow AND renders the distinct historical range fallback clause.
    const unconfDefaultSettings = { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: "unconf-def" } };
    mockApi([
      { method: "GET", path: "/settings", body: unconfDefaultSettings },
      { method: "GET", path: "/profiles", body: page(eightProfs) },
      { method: "GET", path: "/networks", body: page(eightNets) },
      { method: "GET", path: "/clients", body: page(eightClients) },
    ]);
    const vEightNoOverlap = renderApp(`/queries/${recordId(2)}`);
    const whyEightNoOverlap = await panel("Why this profile");
    const nowEightNoOverlap = (await within(whyEightNoOverlap).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowEightNoOverlap).toHaveTextContent(`profile ${record.profile} through client entry er-applied`);
      expect(nowEightNoOverlap).toHaveTextContent("3 more alternatives, or no profile (refused).");
      expect(nowEightNoOverlap).toHaveTextContent("If the record was historically named by a source range without that MAC, it depends on the device's MAC");
      expect(nowEightNoOverlap).toHaveTextContent("the default profile (unconf-def) admits an unconfigured MAC; otherwise no profile (refused)");
    }, T);
    vEightNoOverlap.unmount();

    // 6d) Explicit-MAC control carrying the 8th (refusing) MAC resolves concretely to refusal.
    mockApi([
      { method: "GET", path: `/logs/${recordId(2)}`, body: { ...recordDetail(2), device: eightMacs[7] } },
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page(eightProfs) },
      { method: "GET", path: "/networks", body: page(eightNets) },
      { method: "GET", path: "/clients", body: page(eightClients) },
    ]);
    const vEightExplicitRefuse = renderApp(`/queries/${recordId(2)}`);
    const whyEightExplicitRefuse = await panel("Why this profile");
    const nowEightExplicitRefuse = (await within(whyEightExplicitRefuse).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowEightExplicitRefuse).toHaveTextContent("No profile: the edge refuses queries from this source."), T);
    expect(nowEightExplicitRefuse.textContent).not.toContain("historically named");
    expect(whyEightExplicitRefuse).toHaveTextContent("This differs from the profile applied then.");
    vEightExplicitRefuse.unmount();
  });

  it("agrees with client/device editors for a named 2-MAC + source-range client (winning range vs MAC-only control)", async () => {
    const mac1 = "02:aa:bb:cc:dd:81";
    const mac2 = "02:aa:bb:cc:dd:82";
    const cidr24 = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;
    const macsOnly = { ...stock, id: "macs-only", name: "MacsOnly", admitted_sources: [{ network: "net-m12" }] };
    const nets = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-m12", name: "NetM12", entries: [mac1, mac2], system: false },
    ];
    const noDefault = { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } };

    // 1) Named client owning `[mac1, mac2]` AND winning `cidr24`, assigning `macs-only`, no default:
    //    surfaces both the MAC path (`macs-only`) and the range-only path (refused), matching `/clients/:name` & `/devices`.
    mockApi([
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Applied" }, macsOnly]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: record.device, position: 0, macs: [mac1, mac2], source_ips: [cidr24], tags: [], profile: "macs-only" }]),
      },
    ]);
    const vMacRange = renderApp(`/queries/${recordId(2)}`);
    const whyMacRange = await panel("Why this profile");
    const nowMacRange = (await within(whyMacRange).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => {
      expect(nowMacRange).toHaveTextContent(`profile macs-only`);
      expect(nowMacRange).toHaveTextContent("no profile (refused)");
    }, T);
    vMacRange.unmount();

    // 2) Definite-MAC control (explicit logged MAC `mac1`, same covering `source_ips: [cidr24]`):
    //    resolves concretely to `macs-only` on the MAC path without claiming refusal via range.
    mockApi([
      { method: "GET", path: `/logs/${recordId(2)}`, body: { ...recordDetail(2), device: mac1 } },
      { method: "GET", path: "/settings", body: noDefault },
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Applied" }, macsOnly]) },
      { method: "GET", path: "/networks", body: page(nets) },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: record.device, position: 0, macs: [mac1, mac2], source_ips: [cidr24], tags: [], profile: "macs-only" }]),
      },
    ]);
    const vMacOnly = renderApp(`/queries/${recordId(2)}`);
    const whyMacOnly = await panel("Why this profile");
    const nowMacOnly = (await within(whyMacOnly).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () => expect(nowMacOnly).toHaveTextContent(`macs-only, through the client entry ${record.device}`),
      T,
    );
    expect(nowMacOnly.textContent).not.toContain("no profile (refused)");
    expect(nowMacOnly.textContent).not.toContain("historically named");
    vMacOnly.unmount();
  });

  it("says what is known to have changed since: core's built versions and the profile's journal, and what it does not cover", async () => {
    const [bundle, version] = Object.entries(record.versions.bundles)[0]!;
    let builtAt = new Date(Date.parse(record.ts) - 60_000).toISOString();
    const status = (head: string) => [{ bundle, head, built_at: builtAt, feed_runs: {}, building: false }];
    const after = new Date(Date.parse(record.ts) + 3_600_000).toISOString();
    const before = new Date(Date.parse(record.ts) - 3_600_000).toISOString();
    const change = (id: number, at: string, entity_id: string): Rec => ({ id, at, entity: "profile", entity_id, diff: { op: "update" }, source_ip: "127.0.0.1" });
    let head = version + "0".repeat(48);
    let changes = [change(2, after, record.profile), change(1, before, "other")];
    // The edge held one more bundle than the record's profile uses.
    const detail = { ...(recordDetail(2) as Rec), versions: { ...(recordDetail(2) as { versions: Rec }).versions, bundles: { ...record.versions.bundles, "someone-elses": "1111111111111111" } } };
    const routes = [
      { method: "GET", path: `/logs/${recordId(2)}`, body: detail },
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Kids", allow: [], block: [bundle], trial_bundles: [], lookup_providers: [] }]) },
      { method: "GET", path: "/bundle-status", body: () => status(head) },
      { method: "GET", path: "/config-changes", body: () => page(changes) },
    ];
    mockApi(routes);
    const app = renderApp(`/queries/${recordId(2)}`);
    let since = await panel("Since then");
    const versions = await within(since).findByRole("list", { name: "Bundle versions since" }, T);
    expect(await within(versions).findByText("Core's built version is still the one this edge used.", undefined, T)).toBeInTheDocument();
    // Only the profile's bundles are compared: the edge holds every bundle of its configuration.
    await within(since).findByText("The bundles this profile uses now, of the 2 the edge held.", undefined, T);
    expect(within(versions).getAllByRole("listitem")).toHaveLength(1);
    expect(within(versions).queryByText("someone-elses")).toBeNull();
    expect(await within(since).findByText(/was changed once since/, undefined, T)).toBeInTheDocument();
    expect(within(since).getByRole("link", { name: "Its history" })).toHaveAttribute("href", expect.stringContaining(`/profiles/${record.profile}`));
    // It never says the decision would differ, and names what it cannot see.
    expect(within(since).getByText(/it does not say whether the decision would differ/)).toBeInTheDocument();
    expect(within(since).getByText(/Not covered: the client list, the default profile, which feeds a bundle holds, forward zones and lookup providers\./)).toBeInTheDocument();
    app.unmount();

    // Another head that core had built before the request: the edge was behind, nothing was built since.
    head = "f".repeat(64);
    const behind = renderApp(`/queries/${recordId(2)}`);
    since = await panel("Since then");
    expect(await within(since).findByText("The edge was using an older version than core had built then.", undefined, T)).toBeInTheDocument();
    expect(within(since).queryByText("Core has built it again since.")).toBeNull();
    behind.unmount();

    // Built again since; and the journal rows read do not reach back to the record.
    builtAt = after;
    changes = [change(3, after, "other")];
    renderApp(`/queries/${recordId(2)}`);
    since = await panel("Since then");
    expect(await within(since).findByText("Core has built it again since.", undefined, T)).toBeInTheDocument();
    expect(await within(since).findByText(/is among the changes read \(they reach back to .*, after this request\): older ones are in/, undefined, T)).toBeInTheDocument();
    expect(within(since).getByRole("link", { name: "History" })).toHaveAttribute("href", "/history");
  });

  it("preserves unknown admission on explicit-MAC, unread-range MAC lookup, hidden-MAC, bypassed unconfigured-MAC pass-overs, and escapes directional controls in client names", async () => {
    const macA = "02:aa:bb:cc:dd:71";
    const macB = "02:aa:bb:cc:dd:72";
    const macC = "02:aa:bb:cc:dd:73";
    const macU = "02:aa:bb:cc:dd:79";
    const mkClient = (name: string, macs: string[], source_ips: string[], profile: string | null, position = 0): ClientDef =>
      ({ name, macs, source_ips, profile, tags: [], position });
    const mkProf = (id: string, admitted_sources: SourceRef[]): ProfileDef =>
      ({ id, name: id, admitted_sources });

    // 1) Explicit-MAC query with unread network on matching range or default preserves unknown instead of recording a denial.
    const unreadRangeRes = chooseProfile(
      { device: macA, address: "10.0.0.5" },
      [mkClient("lan", [], ["10.0.0.0/24"], "p-unread", 0)],
      [mkProf("default", [{ network: "everyone" }]), mkProf("p-unread", [{ network: "custom-net" }])],
      "default",
      undefined,
    );
    expect(unreadRangeRes.hasUnknownFeasibleProfile).toBe(true);
    expect(unreadRangeRes.profileId).toBeNull();
    expect(unreadRangeRes.passedOver.some((p) => p.entry === "lan" && p.why === "not_admitted")).toBe(false);

    const unreadDefaultRes = chooseProfile(
      { device: macA, address: "10.0.0.5" },
      [mkClient("lan", [], ["10.0.0.0/24"], null, 0)],
      [mkProf("p-unread", [{ network: "custom-net" }])],
      "p-unread",
      undefined,
    );
    expect(unreadDefaultRes.hasUnknownFeasibleProfile).toBe(true);
    expect(unreadDefaultRes.defaultPassedOver).toBeUndefined();

    // 2) Known MAC admitted at the first unread range resolves definitively via that range while non-admitted MACs stay unknown.
    const roomUnreadClients = [
      mkClient("room", [macA, macB, macC], ["10.0.0.0/24"], "only-a", 0),
      mkClient("b-group", [macB], [], null, 1),
      mkClient("a-group", [macA], [], null, 2),
      mkClient("host", [], ["10.0.0.5/32"], "p-mixed", 3),
      mkClient("broad", [], ["10.0.0.0/16"], "default", 4),
    ];
    const roomUnreadProfs = [
      mkProf("default", [{ network: "everyone" }]),
      mkProf("only-a", [{ client: "a-group" }]),
      mkProf("p-mixed", [{ client: "b-group" }, { network: "unread-net" }]),
    ];
    const mixedRes = chooseProfile({ device: "room", address: "10.0.0.5" }, roomUnreadClients, roomUnreadProfs, "default", undefined);
    expect(mixedRes.feasibleProfiles).toContain("only-a");
    expect(mixedRes.feasibleProfiles).toContain("p-mixed");
    expect(mixedRes.hasUnknownFeasibleProfile).toBe(true);

    // 3) Hidden configured MAC whose owner profile references an unread network propagates hasUnknownFeasibleProfile.
    const hiddenUnreadClients = [
      mkClient("room", [macA, macB], [], "only-a", 0),
      mkClient("a-group", [macA], [], null, 1),
      mkClient("other-dev", [macC], [], "p-unread", 2),
    ];
    const hiddenUnreadRes = chooseProfile(
      { device: "room", address: "10.0.0.5" },
      hiddenUnreadClients,
      [mkProf("default", [{ network: "everyone" }]), mkProf("only-a", [{ client: "a-group" }]), mkProf("p-unread", [{ network: "custom-net" }])],
      "default",
      undefined,
    );
    expect(hiddenUnreadRes.hasUnknownFeasibleProfile).toBe(true);

    // 4) Pass-over after an earlier reachable unconfigured-MAC stop is qualified as bypassed_by_mac; without an earlier stop it stays unconditional.
    const bypassNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "u-net", name: "UNet", entries: [macU], system: false },
    ];
    const bypassProfs = [
      mkProf("u-only", [{ network: "u-net" }]),
      mkProf("closed", []),
    ];
    const bypassClients = [
      mkClient("room", [macA], [], null, 0),
      mkClient("narrow", [], ["10.0.0.5/32"], "u-only", 1),
      mkClient("broad", [], ["10.0.0.0/24"], "closed", 2),
    ];
    const bypassRes = chooseProfile({ device: "room", address: "10.0.0.5" }, bypassClients, bypassProfs, null, bypassNets);
    expect(bypassRes.passedOver.find((p) => p.entry === "narrow")).toMatchObject({ conditionalOnMac: true, conditionalReason: "mac_admits" });
    expect(bypassRes.passedOver.find((p) => p.entry === "broad")).toMatchObject({ conditionalOnMac: true, conditionalReason: "bypassed_by_mac" });

    const unconditionalClients = [
      mkClient("room", [macA], [], null, 0),
      mkClient("narrow", [], ["10.0.0.5/32"], "closed", 1),
      mkClient("broad", [], ["10.0.0.0/24"], "closed", 2),
    ];
    const unconditionalRes = chooseProfile({ device: "room", address: "10.0.0.5" }, unconditionalClients, bypassProfs, null, bypassNets);
    const narrowDenial = unconditionalRes.passedOver.find((p) => p.entry === "narrow");
    const broadDenial = unconditionalRes.passedOver.find((p) => p.entry === "broad");
    expect(narrowDenial).toMatchObject({ entry: "narrow", profile: "closed", why: "not_admitted" });
    expect(narrowDenial?.conditionalOnMac).toBeFalsy();
    expect(broadDenial).toMatchObject({ entry: "broad", profile: "closed", why: "not_admitted" });
    expect(broadDenial?.conditionalOnMac).toBeFalsy();

    // 5) Client name containing a directional control character is escaped via SafeText in PartialMacOtherOutcomes.
    const bidiName = "room\u202ename";
    const bidiDetail = { ...(recordDetail(2) as Rec), device: bidiName };
    const cidr24 = `${record.source_addr.split(".").slice(0, 3).join(".")}.0/24`;
    mockApi([
      { method: "GET", path: `/logs/${recordId(2)}`, body: bidiDetail },
      {
        method: "GET",
        path: "/profiles",
        body: page([
          stock,
          { ...stock, id: record.profile, name: "OnlyA", admitted_sources: [{ network: "only-a" }] },
          { ...stock, id: "unconf-range", name: "UnconfRange", admitted_sources: [{ network: "u-net" }] },
        ]),
      },
      {
        method: "GET",
        path: "/networks",
        body: page([
          { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
          { id: "only-a", name: "OnlyA", entries: [macA], system: false },
          { id: "u-net", name: "UNet", entries: [macU], system: false },
        ]),
      },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: bidiName, position: 0, macs: [macA, macB], source_ips: [cidr24], tags: [], profile: record.profile },
          { name: "lan-unconf", position: 1, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: "unconf-range" },
        ]),
      },
    ]);
    const vBidi = renderApp(`/queries/${recordId(2)}`);
    const whyBidi = await panel("Why this profile");
    const nowBidi = (await within(whyBidi).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () => expect(nowBidi.textContent).toContain("If the record matched by source range without room\\u{202e}name's MAC"),
      T,
    );
    expect(nowBidi.textContent).not.toContain("\u202e");
    vBidi.unmount();
  });

  it("keeps unread shadowed-range and unconfigured-MAC outcomes uncertain instead of refusal, and shows decidable profiles when /networks fails", async () => {
    const macA = "02:aa:bb:cc:dd:e1";
    const macU = "02:aa:bb:cc:dd:e9";
    const mkClient = (name: string, macs: string[], source_ips: string[], profile: string | null, position = 0): ClientDef =>
      ({ name, macs, source_ips, profile, tags: [], position });
    const mkProf = (id: string, admitted_sources: SourceRef[]): ProfileDef =>
      ({ id, name: id, admitted_sources });

    // 1) Shadowed range path hitting unread network sets altUnknown instead of claiming refusal.
    const shadowedUnread = chooseProfile(
      { device: "room", address: "10.0.0.5" },
      [
        mkClient("room", [macA], ["10.0.0.0/24"], "q-all", 0),
        mkClient("narrow", [], ["10.0.0.5/32"], "p-unread", 1),
      ],
      [mkProf("q-all", [{ network: "everyone" }]), mkProf("p-unread", [{ network: "custom-net" }])],
      null,
      undefined,
    );
    expect(shadowedUnread.dependsOnMac).toMatchObject({
      reason: "mac_or_shadowed_range",
      profile: "q-all",
      altProfile: null,
      altUnknown: true,
    });
    expect(shadowedUnread.hasUnknownFeasibleProfile).toBe(true);

    // 1b) Unread MAC path with shadowed or historical range fallback never appends a concrete refusal to ownedMacOutcomes.
    const unreadMacShadowed = chooseProfile(
      { device: "room", address: "10.0.0.5" },
      [
        mkClient("room", [macA], ["10.0.0.0/24"], "p-unread", 0),
        mkClient("narrow", [], ["10.0.0.5/32"], "q-all", 1),
      ],
      [mkProf("q-all", [{ network: "everyone" }]), mkProf("p-unread", [{ network: "custom-net" }])],
      null,
      undefined,
    );
    expect(unreadMacShadowed.dependsOnMac).toMatchObject({
      reason: "mac_or_shadowed_range",
      profile: "",
      macUnknown: true,
      altProfile: "q-all",
    });
    expect(unreadMacShadowed.hasUnknownFeasibleProfile).toBe(true);
    expect(unreadMacShadowed.ownedMacOutcomes ?? []).toEqual([]);

    const unreadMacHistorical = chooseProfile(
      { device: "room", address: "10.0.0.5" },
      [
        mkClient("room", [macA], [], "p-unread", 0),
        mkClient("lan", [], ["10.0.0.0/24"], "q-all", 1),
      ],
      [mkProf("q-all", [{ network: "everyone" }]), mkProf("p-unread", [{ network: "custom-net" }])],
      null,
      undefined,
    );
    expect(unreadMacHistorical.hasUnknownFeasibleProfile).toBe(true);
    expect(unreadMacHistorical.ownedMacOutcomes ?? []).toEqual([]);

    // 2a) Loaded network listing an unconfigured MAC (owned by no client) exercises byUnconfiguredMac: true.
    const unconfLoaded = chooseProfile(
      { device: "range-dev", address: "10.0.0.5" },
      [mkClient("range-dev", [], ["10.0.0.0/24"], "p-u", 0)],
      [mkProf("p-u", [{ network: "net-u" }])],
      null,
      [{ id: "net-u", name: "Net U", entries: [macU], system: false }],
    );
    expect(unconfLoaded.dependsOnMac).toMatchObject({ profile: "p-u", reason: "unconfigured_mac" });
    expect(unconfLoaded.rangeOutcomes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          profile: "p-u",
          through: { kind: "range_entry", entry: "range-dev", range: "10.0.0.0/24" },
          byUnconfiguredMac: true,
        }),
      ]),
    );

    // 2b) Omitted network catalog marks unread admission unknown without claiming definite refusal.
    const unconfUnread = chooseProfile(
      { device: "range-dev", address: "10.0.0.5" },
      [mkClient("range-dev", [], ["10.0.0.0/24"], "p-u-unread", 0)],
      [mkProf("p-u-unread", [{ network: "custom-net" }])],
      null,
      undefined,
    );
    expect(unconfUnread.hasUnknownFeasibleProfile).toBe(true);
    expect(unconfUnread.profileId).toBeNull();
    expect(unconfUnread.defaultPassedOver).toBeUndefined();
    expect(unconfUnread.rangeOutcomes ?? []).toEqual([]);

    // 3) When /networks fails (500), WhyProfile still shows a profile or refusal the chooser decides without the catalog,
    //    shows a resolved MAC path beside an unread shadowed range (without claiming a difference), and keeps
    //    "could not be read" when no profile is decided and admission depends on an unread custom network.
    mockApi([
      withProfile,
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: record.device, position: 0, macs: [macA], source_ips: [], tags: [], profile: record.profile }]),
      },
    ]);
    const vEveryone = renderApp(`/queries/${recordId(2)}`);
    const whyEveryone = await panel("Why this profile");
    const nowEveryone = (await within(whyEveryone).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowEveryone).toHaveTextContent(`${record.profile}, through the client entry ${record.device}`), T);
    vEveryone.unmount();

    mockApi([
      withProfile,
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      { method: "GET", path: "/clients", body: page([]) },
    ]);
    const vRefused = renderApp(`/queries/${recordId(2)}`);
    const whyRefused = await panel("Why this profile");
    const nowRefused = (await within(whyRefused).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowRefused).toHaveTextContent("No profile: the edge refuses queries from this source."), T);
    vRefused.unmount();

    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([
          stock,
          { ...stock, id: "q-all", name: "QAll", admitted_sources: [{ network: "everyone" }] },
          { ...stock, id: "p-unread", name: "Unread", admitted_sources: [{ network: "corp-net" }] },
        ]),
      },
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA], source_ips: [`${record.source_addr}/24`], tags: [], profile: "q-all" },
          { name: "narrow", position: 1, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: "p-unread" },
        ]),
      },
    ]);
    const vShadowed = renderApp(`/queries/${recordId(2)}`);
    const whyShadowed = await panel("Why this profile");
    const nowShadowed = (await within(whyShadowed).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(nowShadowed).toHaveTextContent(
          "give profile q-all while a range match would now not be known yet (admission depends on unread network definitions)",
        ),
      T,
    );
    expect(whyShadowed.textContent).not.toContain("This differs from the profile applied then.");
    vShadowed.unmount();

    // Unread MAC path with confirmed range-fallback refusal keeps the confirmed fallback refusal visible alongside the unread MAC path.
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([stock, { ...stock, id: record.profile, name: "Custom", admitted_sources: [{ network: "corp-net" }] }]),
      },
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: record.device, position: 0, macs: [macA], source_ips: [], tags: [], profile: record.profile }]),
      },
    ]);
    const vMacUnreadRefusal = renderApp(`/queries/${recordId(2)}`);
    const whyMacUnreadRefusal = await panel("Why this profile");
    const nowMacUnreadRefusal = (await within(whyMacUnreadRefusal).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(nowMacUnreadRefusal).toHaveTextContent(
          "Profile by MAC entry is not known yet (admission depends on unread network definitions); if the record was historically named by a source range without that MAC, it now gets no profile (refused).",
        ),
      T,
    );
    expect(whyMacUnreadRefusal.textContent).not.toContain("This differs from the profile applied then.");
    vMacUnreadRefusal.unmount();

    // When both the MAC path and range path depend on unread networks (and no known override exists), show "could not be read".
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([stock, { ...stock, id: record.profile, name: "Custom", admitted_sources: [{ network: "corp-net" }] }]),
      },
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: record.profile } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([{ name: record.device, position: 0, macs: [macA], source_ips: [], tags: [], profile: record.profile }]),
      },
    ]);
    const vCustom = renderApp(`/queries/${recordId(2)}`);
    const whyCustom = await panel("Why this profile");
    const nowCustom = (await within(whyCustom).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(() => expect(nowCustom).toHaveTextContent("could not be read"), T);
    vCustom.unmount();

    // 4) Known historical range fallback stays visible when /networks fails, while the unread MAC path stays unknown (not refused).
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([
          stock,
          { ...stock, id: "q-all", name: "QAll", admitted_sources: [{ network: "everyone" }] },
          { ...stock, id: "p-unread", name: "Unread", admitted_sources: [{ network: "corp-net" }] },
        ]),
      },
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA], source_ips: [], tags: [], profile: "p-unread" },
          { name: "lan", position: 1, macs: [], source_ips: [`${record.source_addr}/24`], tags: [], profile: "q-all" },
        ]),
      },
    ]);
    const vRangeFb = renderApp(`/queries/${recordId(2)}`);
    const whyRangeFb = await panel("Why this profile");
    const nowRangeFb = (await within(whyRangeFb).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(nowRangeFb).toHaveTextContent(
          "Profile by MAC entry is not known yet (admission depends on unread network definitions); if the record was historically named by a source range without that MAC, it now gets profile q-all through client entry lan",
        ),
      T,
    );
    expect(nowRangeFb.textContent).not.toContain("No profile by MAC entry");
    expect(whyRangeFb.textContent).not.toContain("This differs from the profile applied then.");
    vRangeFb.unmount();

    // 5) Partial MAC admission with an unread network keeps the admitted MAC visible, marks other MACs unknown (not "not all"),
    //    and qualifies broader range outcomes that follow an unread /32 candidate as fallbacks only.
    const macB = "02:aa:bb:cc:dd:99";
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([
          stock,
          { ...stock, id: "p-partial", name: "Partial", admitted_sources: [{ client: "a-group" }, { network: "corp-net" }] },
          { ...stock, id: "p-unread", name: "Unread", admitted_sources: [{ network: "corp-net" }] },
          { ...stock, id: "p-broad", name: "Broad", admitted_sources: [{ network: "everyone" }] },
        ]),
      },
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA, macB], source_ips: [`${record.source_addr}/24`], tags: [], profile: "p-partial" },
          { name: "a-group", position: 1, macs: [macA], source_ips: [], tags: [], profile: null },
          { name: "narrow-u", position: 2, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: "p-unread" },
          { name: "broad-all", position: 3, macs: [], source_ips: [`${record.source_addr}/16`], tags: [], profile: "p-broad" },
        ]),
      },
    ]);
    const vPartialUnk = renderApp(`/queries/${recordId(2)}`);
    const whyPartialUnk = await panel("Why this profile");
    const nowPartialUnk = (await within(whyPartialUnk).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(nowPartialUnk).toHaveTextContent(
          `the profile p-partial admits at least one MAC of the client entry ${record.device}, while admission for other MACs of ${record.device} is not known yet (admission depends on unread network definitions).`,
        ),
      T,
    );
    expect(nowPartialUnk).toHaveTextContent(
      "if earlier candidates with unread network admission do not admit it, it falls back to profile p-broad through client entry broad-all",
    );
    expect(nowPartialUnk.textContent).not.toContain("not all");
    expect(whyPartialUnk.textContent).not.toContain("This differs from the profile applied then.");
    vPartialUnk.unmount();

    // 6) Known configured-MAC overrides stay visible when primary MAC and range paths are unread (without claiming "No profile by source range").
    const macOther = "02:aa:bb:cc:dd:88";
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([
          stock,
          { ...stock, id: "p-unread", name: "Unread", admitted_sources: [{ network: "corp-net" }] },
          { ...stock, id: "p-other", name: "OtherAll", admitted_sources: [{ network: "everyone" }] },
        ]),
      },
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA], source_ips: [], tags: [], profile: "p-unread" },
          { name: "lan-u", position: 1, macs: [], source_ips: [`${record.source_addr}/24`], tags: [], profile: "p-unread" },
          { name: "other-mac", position: 2, macs: [macOther], source_ips: [], tags: [], profile: "p-other" },
        ]),
      },
    ]);
    const vMacOvr = renderApp(`/queries/${recordId(2)}`);
    const whyMacOvr = await panel("Why this profile");
    const nowMacOvr = (await within(whyMacOvr).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(nowMacOvr).toHaveTextContent(
          "Profile by MAC entry or source range is not known yet (admission depends on unread network definitions), though if the device's MAC (not held by the record) is now listed on another client entry such as other-mac (profile p-other).",
        ),
      T,
    );
    expect(nowMacOvr.textContent).not.toContain("No profile by source range");
    expect(nowMacOvr.textContent).not.toContain("No profile by MAC entry");
    expect(whyMacOvr.textContent).not.toContain("This differs from the profile applied then.");
    vMacOvr.unmount();

    // Range-only unread path with known configured-MAC override does not claim "No profile by source range".
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([
          stock,
          { ...stock, id: "p-unread", name: "Unread", admitted_sources: [{ network: "corp-net" }] },
          { ...stock, id: "p-other", name: "OtherAll", admitted_sources: [{ network: "everyone" }] },
        ]),
      },
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [], source_ips: [`${record.source_addr}/24`], tags: [], profile: "p-unread" },
          { name: "other-mac", position: 1, macs: [macOther], source_ips: [], tags: [], profile: "p-other" },
        ]),
      },
    ]);
    const vRangeOvr = renderApp(`/queries/${recordId(2)}`);
    const whyRangeOvr = await panel("Why this profile");
    const nowRangeOvr = (await within(whyRangeOvr).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () =>
        expect(nowRangeOvr).toHaveTextContent(
          "Profile by source range is not known yet (admission depends on unread network definitions), though if the device's MAC (not held by the record) is now listed on another client entry such as other-mac (profile p-other).",
        ),
      T,
    );
    expect(nowRangeOvr.textContent).not.toContain("No profile by source range");
    expect(whyRangeOvr.textContent).not.toContain("This differs from the profile applied then.");
    vRangeOvr.unmount();

    // 7) Shadowed-range partial_macs preserves the unread sibling range path when rangeOutcomes is empty.
    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: page([
          stock,
          { ...stock, id: "p-only-a", name: "OnlyA", admitted_sources: [{ client: "a-group" }] },
          { ...stock, id: "p-unread", name: "Unread", admitted_sources: [{ network: "corp-net" }] },
        ]),
      },
      { method: "GET", path: "/settings", body: { ...fixtures["/settings"], settings: { ...fixtures["/settings"].settings, default_profile: null } } },
      { method: "GET", path: "/networks", status: 500, body: { error: { code: "internal", message: "boom" } } },
      {
        method: "GET",
        path: "/clients",
        body: page([
          { name: record.device, position: 0, macs: [macA, macB], source_ips: [`${record.source_addr}/24`], tags: [], profile: "p-only-a" },
          { name: "a-group", position: 1, macs: [macA], source_ips: [], tags: [], profile: null },
          { name: "narrow-u", position: 2, macs: [], source_ips: [`${record.source_addr}/32`], tags: [], profile: "p-unread" },
        ]),
      },
    ]);
    const vShadowPartial = renderApp(`/queries/${recordId(2)}`);
    const whyShadowPartial = await panel("Why this profile");
    const nowShadowPartial = (await within(whyShadowPartial).findByText("By the client list now", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
    await waitFor(
      () => {
        expect(nowShadowPartial).toHaveTextContent(`the profile p-only-a admits some of the MACs of the client entry ${record.device}, not all.`);
        expect(nowShadowPartial).toHaveTextContent(
          `If the record matched by source range without ${record.device}'s MAC, admission is not known yet (admission depends on unread network definitions).`,
        );
      },
      T,
    );
    expect(whyShadowPartial.textContent).not.toContain("This differs from the profile applied then.");
    vShadowPartial.unmount();
  });
});
