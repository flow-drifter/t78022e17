import { describe, expect, it } from "vitest";
import type { ClientDef, NetworkDef, ProfileDef, SeenDevice } from "@/api/types";
import { isAddressOrRange } from "@/components/patterns/inputs";
import { parseIp, parseRangeRaw } from "@/lib/net";
import { isAddressKey, newClientOf, sourceAddressOf } from "./mac";
import { devicesNamedBy } from "./client-page";
import { CompiledAdmissions, compileClients, deviceEvalSlots, deviceMac, evaluateAt, lastIpOf, type SelectionOutcome } from "./selection";
import {
  clientEntryFor,
  collectTransitionEvalSlots,
  computeProtectionVariation,
  configuredSelection,
  devicesOf,
  devicesUsingProfile,
  evaluateClientDraft,
  evaluateDefaultChange,
  evaluateEntryChange,
  evaluateEntryChangeWithSubject,
  inRange,
  outcomeChanged,
  parseRange,
  protectionFor,
  protectionMapFor,
  protectionOf,
  resolveDeviceIdentityNaming,
} from "./protection";

// Which protection a device gets, worked out from the configuration as it is now (DESIGN §4).

const client = (name: string, c: Partial<ClientDef> = {}) => ({ name, macs: [], source_ips: [], ...c }) as ClientDef;
const device = (key: string, d: Partial<SeenDevice> = {}) => ({ key, addresses: [], ...d }) as SeenDevice;
const profiles = [{ id: "kids" }, { id: "default" }, { id: "guests" }] as ProfileDef[];

describe("source ranges", () => {
  it("contains an address of the same family inside the prefix, and only that", () => {
    expect(inRange("192.168.1.20", "192.168.1.0/24")).toBe(true);
    expect(inRange("192.168.2.20", "192.168.1.0/24")).toBe(false);
    expect(inRange("192.168.1.20", "192.168.1.20")).toBe(true);
    expect(inRange("192.168.1.21", "192.168.1.20")).toBe(false);
    expect(inRange("10.9.8.7", "0.0.0.0/0")).toBe(true);
    expect(inRange("192.168.1.129", "192.168.1.128/25")).toBe(true);
    expect(inRange("192.168.1.127", "192.168.1.128/25")).toBe(false);
    expect(inRange("fd00::1:2", "fd00::/16")).toBe(true);
    expect(inRange("fd01::1", "fd00::/16")).toBe(false);
    expect(inRange("fd00::1", "fd00::1")).toBe(true);
    // Never across families, and never for what is no range.
    expect(inRange("192.168.1.20", "fd00::/8")).toBe(false);
    expect(inRange("fd00::1", "0.0.0.0/0")).toBe(false);
    expect(inRange("192.168.1.20", "192.168.1.0/33")).toBe(false);
    expect(inRange("192.168.1.20", "lan")).toBe(false);
  });

  it("mirrors pinned ipnet 2.12.3 family-specific prefix widths, host-bit truncation and IPv4-mapped IPv6", () => {
    // Pinned ipnet 2.12.3: IPv4 accepts 1..=2 digits <= 32 (/08, /00) and rejects 3+ digits (/024, /000);
    // IPv6 accepts 1..=3 digits <= 128 (/064, /000) and rejects 4+ digits (/0064, /0000).
    for (const ok of [
      "10.0.0.0/08",
      "10.0.0.0/00",
      "2001:db8::/064",
      "2001:db8::/000",
      "::ffff:192.168.1.0/120",
      "::ffff:10.0.0.0/104",
    ]) {
      expect(parseRange(ok), ok).not.toBeNull();
      expect(isAddressOrRange(ok), ok).toBe(true);
    }
    expect(inRange("10.9.8.7", "10.0.0.0/08")).toBe(true);
    expect(inRange("2001:db8::1", "2001:db8::/064")).toBe(true);
    expect(inRange("fd00::1", "2001:db8::/000")).toBe(true);

    for (const bad of [
      "192.168.1.0/",
      "192.168.1.0/ ",
      "fd00::/",
      "192.168.1.0/000",
      "192.168.1.0/024",
      "2001:db8::/0064",
      "2001:db8::/0000",
      "192.168.1.0/24/32",
      "192.168.1.0/24/",
      "fd00::/64/128",
      "192.168.1.0/+24",
      "192.168.1.0/-1",
      "192.168.1.0/0x18",
      "192.168.1.0/1e1",
      "192.168.1.0 /24",
      "192.168.1.0/ 24",
      "192.168.01.0/24",
      "010.0.0.1",
      "fd00::/129",
      "2001:db8:::1/64",
    ]) {
      expect(parseRange(bad), bad).toBeNull();
      expect(isAddressOrRange(bad), bad).toBe(false);
      expect(inRange("192.168.1.20", bad), bad).toBe(false);
      expect(inRange("fd00::1", bad), bad).toBe(false);
    }
    // Truncates host bits and folds IPv4-mapped IPv6 ranges (>= /96) to IPv4 as core/edge do.
    expect(inRange("192.168.1.20", "192.168.1.99/24")).toBe(true);
    expect(parseRange("192.168.1.99/24")?.key).toBe(parseRange("192.168.1.0/24")?.key);
    expect(inRange("::ffff:192.168.1.20", "192.168.1.0/24")).toBe(true);
    expect(inRange("192.168.1.20", "::ffff:192.168.1.0/120")).toBe(true);
    expect(parseRange("::ffff:192.168.1.0/120")?.key).toBe(parseRange("192.168.1.0/24")?.key);
    expect(inRange("10.1.2.3", "::ffff:10.0.0.0/104")).toBe(true);
    expect(inRange("192.168.1.20", "::ffff:0.0.0.0/96")).toBe(true);
    expect(parseRange("::ffff:192.168.1.0/64")?.family).toBe(6);
  });
});

describe("the client entry that names a device", () => {
  const clients = [client("lan", { source_ips: ["192.168.1.0/24"] }), client("tablet", { macs: ["02:AA:BB:CC:DD:01"] }), client("guests", { source_ips: ["192.168.1.0/24", "10.0.0.0/8"] })];

  it("is found by MAC before any source range, however the MAC is written", () => {
    const tablet = device("02:aa:bb:cc:dd:01", { mac: "02-aa-bb-cc-dd-01", addresses: ["192.168.1.20"] });
    expect(clientEntryFor(tablet, clients)).toMatchObject({ entry: { name: "tablet" }, matchedBy: "mac" });
    // A device known only by its key, which is its MAC.
    expect(clientEntryFor(device("02:aa:bb:cc:dd:01"), clients)).toMatchObject({ entry: { name: "tablet" }, matchedBy: "mac" });
  });

  it("otherwise picks the most specific source range, with ties going to the first listed", () => {
    expect(clientEntryFor(device("192.168.1.30", { addresses: ["192.168.1.30"] }), clients)).toMatchObject({ entry: { name: "lan" }, matchedBy: "source_range" });
    expect(clientEntryFor(device("10.1.2.3", { addresses: ["10.1.2.3"] }), clients)).toMatchObject({ entry: { name: "guests" }, matchedBy: "source_range" });
    expect(clientEntryFor(device("192.0.2.11", { addresses: ["192.0.2.11"] }), clients)).toBeNull();
    // Longer prefix wins even when listed after a broader subnet.
    const overlapping = [
      client("broad", { source_ips: ["192.168.0.0/16"], profile: "default" }),
      client("narrow", { source_ips: ["192.168.1.0/24"], profile: "kids" }),
    ];
    expect(clientEntryFor(device("192.168.1.30", { addresses: ["192.168.1.30"] }), overlapping)).toMatchObject({ entry: { name: "narrow" }, matchedBy: "source_range" });
    // Identical canonical prefixes (even with different host bits or IPv4-mapped form) tie to the first owner.
    const tied = [
      client("first", { source_ips: ["192.168.1.99/24"] }),
      client("second", { source_ips: ["::ffff:192.168.1.0/120"] }),
    ];
    expect(clientEntryFor(device("192.168.1.30", { addresses: ["192.168.1.30"] }), tied)).toMatchObject({ entry: { name: "first" }, matchedBy: "source_range" });
  });

  it("never misreads an IPv6 device key or client name as a MAC address", () => {
    const macClients = [
      client("v6-collision", { macs: ["20:01:db:8a:bc:de"], profile: "kids" }),
      client("fe80-collision", { macs: ["fe:80:12:34:56:78"], profile: "kids" }),
      client("mapped-collision", { macs: ["ff:ff:19:21:68:11"], profile: "kids" }),
      client("name-collision", { macs: ["ff:ce:be:ef:12:34", "de:ad:be:ef:ca:fe", "aa:bb:cc:dd:ee:ff"], profile: "kids" }),
      client("v6-net", { source_ips: ["2001:db8::/32"], profile: "guests" }),
    ];
    const v6Dev = device("2001:db8::ab:cd:e", { mac: null, addresses: ["2001:db8::ab:cd:e"] });
    expect(clientEntryFor(v6Dev, macClients)).toMatchObject({ entry: { name: "v6-net" }, matchedBy: "source_range" });
    expect(clientEntryFor(device("fe80::1234:5678", { mac: null, addresses: ["fe80::1234:5678"] }), macClients)).toBeNull();
    expect(clientEntryFor(device("::ffff:192.168.1.1", { mac: null, addresses: ["::ffff:192.168.1.1"] }), macClients)).toBeNull();
    expect(clientEntryFor(device("office-beef-1234", { mac: null, addresses: ["192.0.2.50"] }), macClients)).toBeNull();
    expect(clientEntryFor(device("deadbeefcafe", { mac: null, addresses: ["192.0.2.50"] }), macClients)).toBeNull();
    expect(clientEntryFor(device("aabb.ccdd.eeff", { mac: null, addresses: ["192.0.2.50"] }), macClients)).toBeNull();
    expect(devicesNamedBy({ macs: ["20:01:db:8a:bc:de", "ff:ce:be:ef:12:34", "aa:bb:cc:dd:ee:ff"], source_ips: [] }, [
      v6Dev,
      device("office-beef-1234", { mac: null, addresses: ["192.0.2.50"] }),
      device("aabb.ccdd.eeff", { mac: null, addresses: ["192.0.2.50"] }),
    ])).toEqual([]);
    expect(sourceAddressOf("2001:db8::ab:cd:e")).toBe("2001:db8::ab:cd:e");
    expect(newClientOf(device("office-beef-1234", { mac: null, addresses: ["192.0.2.50"] }))).toEqual({
      name: "office-beef-1234",
      macs: [],
      source_ips: ["192.0.2.50"],
    });
    expect(newClientOf(device("aabb.ccdd.eeff", { mac: null, addresses: ["192.0.2.50"] }))).toEqual({
      name: "aabb.ccdd.eeff",
      macs: [],
      source_ips: ["192.0.2.50"],
    });
    // Strict IP key validation: valid core client names with colons or out-of-range octets survive Add as client.
    for (const nonIpKey of ["dead:beef:cafe", "deadbeefcafe", "010.0.0.1", "999.999.999.999"]) {
      expect(isAddressKey(nonIpKey), nonIpKey).toBe(false);
      expect(sourceAddressOf(nonIpKey), nonIpKey).toBeNull();
    }
    expect(isAddressKey("2001:db8::ab:cd:e")).toBe(true);
    expect(newClientOf(device("dead:beef:cafe", { mac: null, addresses: ["192.0.2.55"] }))).toEqual({
      name: "dead:beef:cafe",
      macs: [],
      source_ips: ["192.0.2.55"],
    });
    // Explicit MAC fields accept compact 12-hex and mixed separators as supported by core.
    expect(clientEntryFor(device("compact-dev", { mac: "02AABBCCDD01" }), [client("c1", { macs: ["02:aa-bb:cc:dd:01"] })])).toMatchObject({
      entry: { name: "c1" },
      matchedBy: "mac",
    });
  });
});

describe("protection", () => {
  const clients = [client("tablet", { macs: ["02:aa:bb:cc:dd:01"], profile: "kids" }), client("printer", { source_ips: ["192.168.1.9"] })];

  it("is the entry's profile, else the default, else none", () => {
    const tablet = protectionFor(
      device("tablet", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.1.20"], client: "tablet" }),
      clients,
      profiles,
      "default",
    );
    expect(tablet).toMatchObject({ profileId: "kids", source: "client", matchedBy: "mac", profile: { id: "kids" }, agrees: true });
    // An entry that names a device without assigning a profile leaves it on the default.
    const printer = protectionFor(device("192.168.1.9", { addresses: ["192.168.1.9"] }), clients, profiles, "default");
    expect(printer).toMatchObject({ profileId: "default", source: "default", entry: { name: "printer" }, matchedBy: "source_range" });
    const other = protectionFor(device("192.0.2.11", { addresses: ["192.0.2.11"] }), clients, profiles, null);
    expect(other).toMatchObject({ profileId: null, source: "none", entry: null, profile: null, agrees: true });
  });

  it("derives retained logged client identity from device.key, never from core's derived Device.client", () => {
    // Client-name-keyed device whose MAC was taken out of `tablet`: retained key IS "tablet" -> disagrees.
    const moved = device("tablet", { mac: "02:aa:bb:cc:dd:02", addresses: ["192.168.1.20"], client: null });
    expect(protectionFor(moved, clients, profiles, "default")).toMatchObject({
      entry: null,
      profileId: "default",
      source: "default",
      loggedClient: "tablet",
      agrees: false,
    });
    // MAC-keyed device with core-derived `client: "tablet"` does NOT infer retained log identity "tablet".
    const macKeyed = device("02:aa:bb:cc:dd:02", { mac: "02:aa:bb:cc:dd:02", addresses: ["192.168.1.20"], client: "tablet" });
    expect(protectionFor(macKeyed, clients, profiles, "default")).toMatchObject({
      entry: null,
      profileId: "default",
      source: "default",
      loggedClient: null,
      agrees: true,
    });
    // And a newly matched MAC-keyed device has `loggedClient: null`, disagreeing with its current entry.
    const fresh = protectionFor(
      device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.1.20"] }),
      clients,
      profiles,
      "default",
    );
    expect(fresh).toMatchObject({ entry: { name: "tablet" }, profileId: "kids", loggedClient: null, agrees: false });
  });

  it("counts the devices an entry names and those a profile reaches by the same rule", () => {
    const devices = [
      device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", client: "tablet" }),
      device("02:aa:bb:cc:dd:02", { mac: "02:aa:bb:cc:dd:02", client: "tablet" }),
      device("192.168.1.9", { addresses: ["192.168.1.9"] }),
    ];
    expect(devicesOf(clients[0]!, devices, clients).map((d) => d.key)).toEqual(["02:aa:bb:cc:dd:01"]);
    // Who gets a profile is core's `configured` (A-4), never worked out again here.
    const got = devices.map((d, i) => ({ ...d, configured: { profile: i === 0 ? "kids" : "default", reason: i === 0 ? "client_mac" : "default" } }));
    expect(devicesUsingProfile("kids", got).map((d) => d.key)).toEqual(["02:aa:bb:cc:dd:01"]);
    expect(devicesUsingProfile("default", got).map((d) => d.key)).toEqual(["02:aa:bb:cc:dd:02", "192.168.1.9"]);
    expect(devicesUsingProfile("default", devices)).toEqual([]);
  });

  it("falls through from a names-only MAC or narrower subnet to the most specific eligible range profile", () => {
    const nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "ten", name: "Ten", entries: ["10.0.0.0/8"], system: false },
    ];
    const profs: ProfileDef[] = [
      { id: "kids" },
      { id: "default" },
      { id: "guests" },
      { id: "ten-only", admitted_sources: [{ network: "ten" }] },
    ];
    const list = [
      client("named-mac", { macs: ["02:aa:bb:cc:dd:01"], profile: null }),
      client("broad", { source_ips: ["192.168.0.0/16"], profile: "guests" }),
      client("narrow-not-admitted", { source_ips: ["192.168.1.0/24"], profile: "ten-only" }),
    ];
    const d = device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.1.20"] });
    // Names-only MAC falls through to /24 (skipped because ten-only doesn't admit 192.168.1.20), then /16 (guests).
    expect(protectionFor(d, list, profs, "default", nets)).toMatchObject({
      profileId: "guests",
      source: "client",
      entry: { name: "broad" },
      matchedBy: "source_range",
    });
    // Canonical prefix ownership stays with the first owner even when names-only: duplicate /24 later does not take over.
    const dupPrefix = [
      client("first-names-only", { source_ips: ["192.168.1.0/24"], profile: null }),
      client("dup-with-profile", { source_ips: ["192.168.1.0/24"], profile: "kids" }),
      client("broad", { source_ips: ["192.168.0.0/16"], profile: "guests" }),
    ];
    expect(protectionFor(device("192.168.1.20", { addresses: ["192.168.1.20"] }), dupPrefix, profs, "default", nets)).toMatchObject({
      profileId: "guests",
      source: "client",
      entry: { name: "broad" },
      matchedBy: "source_range",
    });
  });
  it("matches independent core/edge fixture expectations (client:null on default/none and last_ip selection)", () => {
    // Independent fixture mirroring apps/picket-core/src/logs/protection.rs::tests::configured_follows_the_edges_choice.
    const coreNets: NetworkDef[] = [
      { id: "kids-net", name: "Kids net", entries: ["192.168.0.0/16"], system: false },
      { id: "adults-net", name: "Adults net", entries: ["aa:bb:cc:dd:ee:01"], system: false },
      { id: "strict-net", name: "Strict net", entries: ["0.0.0.0/0"], system: false },
    ];
    const coreProfiles: ProfileDef[] = [
      { id: "kids", admitted_sources: [{ network: "kids-net" }] },
      { id: "adults", admitted_sources: [{ network: "adults-net" }] },
      { id: "strict", admitted_sources: [{ network: "strict-net" }] },
      { id: "empty", admitted_sources: [] },
    ];
    const coreClients = [
      client("tablet", { macs: ["aa:bb:cc:dd:ee:02"], profile: "kids" }),
      client("lan", { source_ips: ["192.168.0.0/16"], profile: "kids" }),
      client("office", { source_ips: ["192.168.1.0/24"], profile: "adults" }),
      client("names-only", { source_ips: ["172.16.0.0/12"], profile: null }),
    ];
    const ctx = { profiles: coreProfiles, networks: coreNets };
    // kids doesn't admit 10.0.0.1 -> default strict with client: null.
    expect(configuredSelection(device("aa:bb:cc:dd:ee:02", { mac: "aa:bb:cc:dd:ee:02", addresses: ["10.0.0.1"] }), coreClients, "strict", ctx)).toEqual({
      profile: "strict",
      reason: "default",
      client: null,
    });
    expect(configuredSelection(device("aa:bb:cc:dd:ee:02", { mac: "aa:bb:cc:dd:ee:02", addresses: ["192.168.5.5"] }), coreClients, "strict", ctx)).toEqual({
      profile: "kids",
      reason: "client_mac",
      client: "tablet",
    });
    // Most specific range (office /24) skipped because adults doesn't admit without MAC -> falls through to lan /16.
    expect(configuredSelection(device("192.168.1.9", { mac: null, addresses: ["192.168.1.9"] }), coreClients, "strict", ctx)).toEqual({
      profile: "kids",
      reason: "client_range",
      client: "lan",
    });
    // With admitted MAC, office /24 wins.
    expect(configuredSelection(device("aa:bb:cc:dd:ee:01", { mac: "aa:bb:cc:dd:ee:01", addresses: ["192.168.1.9"] }), coreClients, "strict", ctx)).toEqual({
      profile: "adults",
      reason: "client_range",
      client: "office",
    });
    // Names-only entry with default fallback keeps configured.client === null, matching core.
    expect(configuredSelection(device("172.16.0.1", { mac: null, addresses: ["172.16.0.1"] }), coreClients, "strict", ctx)).toEqual({
      profile: "strict",
      reason: "default",
      client: null,
    });
    // last_ip selection: uses addresses[0] (newest seen), not older addresses[1].
    expect(configuredSelection(device("moved", { mac: null, addresses: ["172.16.0.1", "192.168.1.9"] }), coreClients, "strict", ctx)).toEqual({
      profile: "strict",
      reason: "default",
      client: null,
    });
    // protectionOf still exposes the names-only entry when core sends configured.client: null.
    const explicitCore = { profile: "strict", reason: "default", client: null };
    const fromCore = protectionOf(explicitCore, null, coreClients, coreProfiles, clientEntryFor(device("172.16.0.1", { mac: null, addresses: ["172.16.0.1"] }), coreClients));
    expect(fromCore).toMatchObject({ profileId: "strict", source: "default", entry: { name: "names-only" }, matchedBy: "source_range" });
  });
});

describe("client draft impact preview (edge selection rules)", () => {
  const nets: NetworkDef[] = [
    { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
    { id: "ten", name: "Ten", entries: ["10.0.0.0/8"], system: false },
  ];
  const profs: ProfileDef[] = [
    { id: "kids" },
    { id: "default" },
    { id: "guests" },
    { id: "ten-only", admitted_sources: [{ network: "ten" }] },
    { id: "deny-all", admitted_sources: [] },
  ];
  const ctx = { profiles: profs, networks: nets };

  it("lets a new MAC or more specific subnet beat an earlier broad subnet", () => {
    const existing = [client("broad", { source_ips: ["192.168.0.0/16"], profile: "guests", position: 0 })];
    const devs = [
      device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.1.20"] }),
      device("192.168.1.30", { mac: null, addresses: ["192.168.1.30"] }),
    ];

    const newMac = evaluateClientDraft(client("tablet", { macs: ["02:aa:bb:cc:dd:01"], profile: "kids" }), undefined, existing, devs, "default", ctx);
    expect(newMac.named.map((x) => x.device.key)).toEqual(["02:aa:bb:cc:dd:01"]);
    expect(newMac.named[0]?.addresses[0]?.outcome).toMatchObject({ profileId: "kids", source: "client" });
    expect(newMac.shadowed).toEqual([]);

    const newNarrow = evaluateClientDraft(client("narrow", { source_ips: ["192.168.1.0/24"], profile: "kids" }), undefined, existing, devs, "default", ctx);
    expect(newNarrow.named.map((x) => x.device.key)).toEqual(["02:aa:bb:cc:dd:01", "192.168.1.30"]);
    expect(newNarrow.shadowed).toEqual([]);
  });

  it("shadows an edited broad subnet at position 0 behind a later MAC or narrower subnet", () => {
    const broad = client("broad", { source_ips: ["192.168.0.0/16"], profile: "guests", position: 0 });
    const existing = [
      broad,
      client("narrow", { source_ips: ["192.168.1.0/24"], profile: "kids", position: 1 }),
      client("tablet", { macs: ["02:aa:bb:cc:dd:01"], profile: "kids", position: 2 }),
    ];
    const devs = [
      device("192.168.1.30", { mac: null, addresses: ["192.168.1.30"] }),
      device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.2.10"] }),
      device("192.168.3.10", { mac: null, addresses: ["192.168.3.10"] }),
    ];
    const impact = evaluateClientDraft(broad, broad, existing, devs, "default", ctx);
    expect(impact.named.map((x) => x.device.key)).toEqual(["192.168.3.10"]);
    expect(impact.shadowed).toMatchObject([
      { device: { key: "192.168.1.30" }, addresses: [{ winner: { name: "narrow" }, reason: "more_specific_range" }] },
      { device: { key: "02:aa:bb:cc:dd:01" }, addresses: [{ winner: { name: "tablet" }, reason: "mac" }] },
    ]);
  });

  it("applies first-owner tie breaking in intended list position without dropping colliding existing names on create", () => {
    const first = client("first", { source_ips: ["192.168.1.0/24"], profile: null, position: 0 });
    const second = client("second", { source_ips: ["192.168.1.0/24"], profile: "kids", position: 1 });
    const devs = [device("192.168.1.20", { mac: null, addresses: ["192.168.1.20"] })];

    // Editing first keeps position 0 and wins the tie.
    const editFirst = evaluateClientDraft({ ...first, profile: "guests" }, first, [first, second], devs, "default", ctx);
    expect(editFirst.named.map((x) => x.device.key)).toEqual(["192.168.1.20"]);
    expect(editFirst.shadowed).toEqual([]);

    // Editing second at position 1 loses the canonical prefix tie to first, even though first is names-only.
    const editSecond = evaluateClientDraft(second, second, [first, second], devs, "default", ctx);
    expect(editSecond.named).toEqual([]);
    expect(editSecond.profileOnly).toEqual([]);
    expect(editSecond.shadowed).toMatchObject([{ device: { key: "192.168.1.20" }, addresses: [{ winner: { name: "first" }, reason: "earlier" }] }]);

    // Creating a new client that happens to share an existing name does not remove the existing client from contention.
    const collidingCreate = evaluateClientDraft(client("first", { source_ips: ["192.168.1.0/24"], profile: "kids" }), undefined, [first], devs, "default", ctx);
    expect(collidingCreate.named).toEqual([]);
    expect(collidingCreate.shadowed).toMatchObject([{ device: { key: "192.168.1.20" }, addresses: [{ winner: { name: "first" }, reason: "earlier" }] }]);
  });

  it("models profile fallthrough both from a names-only draft and into a range draft", () => {
    const devs = [device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.1.20"] })];

    // Names-only MAC draft over an existing range client: draft names it, range client supplies the profile.
    const existingRange = [client("lan", { source_ips: ["192.168.1.0/24"], profile: "kids", position: 0 })];
    const namesOnlyMac = evaluateClientDraft(client("tablet", { macs: ["02:aa:bb:cc:dd:01"], profile: null }), undefined, existingRange, devs, "default", ctx);
    expect(namesOnlyMac.named).toHaveLength(1);
    expect(namesOnlyMac.named[0]?.addresses[0]?.outcome).toMatchObject({
      profileId: "kids",
      source: "client",
      profileClient: { entry: { name: "lan" }, matchedBy: "source_range" },
    });

    // Range draft with a profile under an existing names-only MAC client: MAC client names it, range draft supplies the profile.
    const existingMac = [client("tablet", { macs: ["02:aa:bb:cc:dd:01"], profile: null, position: 0 })];
    const rangeDraft = evaluateClientDraft(client("lan", { source_ips: ["192.168.1.0/24"], profile: "kids" }), undefined, existingMac, devs, "default", ctx);
    expect(rangeDraft.named).toEqual([]);
    expect(rangeDraft.shadowed).toEqual([]);
    expect(rangeDraft.profileOnly).toMatchObject([
      { device: { key: "02:aa:bb:cc:dd:01" }, addresses: [{ namedBy: { name: "tablet" }, outcome: { profileId: "kids", source: "client" } }] },
    ]);

    // Draft whose assigned profile does not admit the device still names it and falls through.
    const notAdmitted = evaluateClientDraft(client("tablet", { macs: ["02:aa:bb:cc:dd:01"], profile: "ten-only" }), undefined, existingRange, devs, "default", ctx);
    expect(notAdmitted.named).toHaveLength(1);
    expect(notAdmitted.named[0]?.addresses[0]?.outcome).toMatchObject({
      profileId: "kids",
      source: "client",
      profileClient: { entry: { name: "lan" } },
    });
  });

  it("represents unread settings/networks/profiles as unknown and empty admitted_sources as denies-all", () => {
    const devs = [device("192.168.1.20", { mac: null, addresses: ["192.168.1.20"] })];

    // Unread settings (`defaultProfile: undefined`) must yield unknown, never false refusal.
    const unreadSettings = evaluateClientDraft(client("lan", { source_ips: ["192.168.1.0/24"], profile: null }), undefined, [], devs, undefined, ctx);
    expect(unreadSettings.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "unknown", unknownCause: "settings" });
    expect(unreadSettings.defaultProfileStatus).toEqual({ kind: "unknown", cause: "settings" });

    // Unread networks for a restricted profile yields unknown, never false admission.
    const unreadNetworks = evaluateClientDraft(client("lan", { source_ips: ["192.168.1.0/24"], profile: "ten-only" }), undefined, [], devs, "default", { profiles: profs, networks: undefined });
    expect(unreadNetworks.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "unknown", unknownCause: "networks", unknownProfile: "ten-only" });
    expect(unreadNetworks.draftProfileStatus).toEqual({ kind: "unknown", cause: "networks" });

    // Unread profiles yields unknown, never false admission.
    const unreadProfiles = evaluateClientDraft(client("lan", { source_ips: ["192.168.1.0/24"], profile: "kids" }), undefined, [], devs, "default", { profiles: undefined, networks: nets });
    expect(unreadProfiles.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "unknown", unknownCause: "profiles", unknownProfile: "kids" });

    // Empty admitted_sources: [] always denies all and falls through, even when networks are unread.
    const emptyAdmitted = evaluateClientDraft(client("lan", { source_ips: ["192.168.1.0/24"], profile: "deny-all" }), undefined, [], devs, "default", { profiles: profs, networks: undefined });
    expect(emptyAdmitted.draftProfileStatus).toEqual({ kind: "denies_all" });
    expect(emptyAdmitted.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "default", profileId: "default" });
  });

  it("reports per-address/stack outcomes identically regardless of address array ordering", () => {
    const existing = [
      client("lan4", { source_ips: ["192.168.1.0/24"], profile: "kids", position: 0 }),
      client("lan6", { source_ips: ["fd00::/64"], profile: "guests", position: 1 }),
    ];
    const orderA = [device("dual", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.1.20", "fd00::1"] })];
    const orderB = [device("dual", { mac: "02:aa:bb:cc:dd:01", addresses: ["fd00:0:0::1", "::ffff:192.168.1.20"] })];

    const draft = client("tablet", { macs: ["02:aa:bb:cc:dd:01"], profile: null });
    const resA = evaluateClientDraft(draft, undefined, existing, orderA, "default", ctx);
    const resB = evaluateClientDraft(draft, undefined, existing, orderB, "default", ctx);

    const simplify = (r: ReturnType<typeof evaluateClientDraft>) =>
      r.named[0]?.addresses.map((a) => ({ address: a.address, profileId: a.outcome.profileId, client: a.outcome.profileClient?.entry.name }));
    expect(simplify(resA)).toEqual([
      { address: "192.168.1.20", profileId: "kids", client: "lan4" },
      { address: "fd00::1", profileId: "guests", client: "lan6" },
    ]);
    expect(simplify(resB)).toEqual(simplify(resA));
  });

  it("reports before/after protection loss when narrowing an existing client or clearing a fallthrough profile", () => {
    const broad = client("broad", { source_ips: ["192.168.0.0/16"], profile: "kids", position: 0 });
    const namedMac = client("named-mac", { macs: ["02:aa:bb:cc:dd:01"], profile: null, position: 1 });
    const all = [broad, namedMac];
    const devs = [
      device("stay", { mac: null, addresses: ["192.168.1.20"] }),
      device("dropped", { mac: null, addresses: ["192.168.2.20"] }),
      device("fallthrough-dropped", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.2.30"] }),
      device("multi", { mac: null, addresses: ["192.168.2.40", "192.168.1.40"] }),
    ];

    // Narrowing broad from /16 to /24 keeps 192.168.1.* and reports loss on 192.168.2.* (including fallthrough device and removed address of multi).
    const narrowed = evaluateClientDraft({ ...broad, source_ips: ["192.168.1.0/24"] }, broad, all, devs, "default", ctx);
    expect(narrowed.named.map((x) => x.device.key)).toEqual(["stay", "multi"]);
    expect(narrowed.named[1]?.addresses.map((a) => a.address)).toEqual(["192.168.1.40"]);
    expect(narrowed.lost.map((x) => ({ key: x.device.key, addrs: x.addresses.map((a) => ({ address: a.address, before: a.before.profileId, after: a.after.profileId })) }))).toEqual([
      { key: "dropped", addrs: [{ address: "192.168.2.20", before: "kids", after: "default" }] },
      { key: "fallthrough-dropped", addrs: [{ address: "192.168.2.30", before: "kids", after: "default" }] },
      { key: "multi", addrs: [{ address: "192.168.2.40", before: "kids", after: "default" }] },
    ]);

    // Clearing broad's profile reports loss for the fallthrough device named by named-mac.
    const clearedProfile = evaluateClientDraft({ ...broad, profile: null }, broad, all, [devs[2]!], "default", ctx);
    expect(clearedProfile.lost).toMatchObject([
      {
        device: { key: "fallthrough-dropped" },
        addresses: [{ leftNaming: false, leftProfile: true, before: { profileId: "kids" }, after: { profileId: "default", source: "default" } }],
      },
    ]);

    // Clearing all matchers from an existing entry still reports every previously reached device in `lost`.
    const emptied = evaluateClientDraft({ ...broad, source_ips: [] }, broad, all, [devs[0]!], "default", ctx);
    expect(emptied.lost.map((x) => x.device.key)).toEqual(["stay"]);
  });

  it("ignores incomplete or malformed prefixes and handles dual-stack addresses per family", () => {
    const devs = [
      device("192.168.1.20", { mac: null, addresses: ["192.168.1.20"] }),
      device("dual", { mac: null, addresses: ["192.168.1.20", "fd00::1"] }),
    ];
    const malformed = evaluateClientDraft(client("draft", { source_ips: ["192.168.1.0/", "192.168.1.0/24/32", "192.168.1.0/000"] }), undefined, [], devs, "default", ctx);
    expect(malformed.validMatchers).toBe(0);
    expect(malformed.named).toEqual([]);
    expect(malformed.shadowed).toEqual([]);

    // Dual-stack device matched by IPv6 draft is not shadowed by an IPv4-only client.
    const existingV4 = [client("lan4", { source_ips: ["192.168.1.0/24"], profile: "guests", position: 0 })];
    const v6Draft = evaluateClientDraft(client("lan6", { source_ips: ["fd00::/64"], profile: "kids" }), undefined, existingV4, devs, "default", ctx);
    expect(v6Draft.named.map((x) => x.device.key)).toEqual(["dual"]);
    expect(v6Draft.shadowed).toEqual([]);
  });

  it("computes affected devices on profile edits and deletes with fallthrough and specificity", () => {
    const broad = client("broad", { source_ips: ["192.168.0.0/16"], profile: "guests", position: 0 });
    const narrow = client("narrow", { source_ips: ["192.168.1.0/24"], profile: "kids", position: 1 });
    const namedMac = client("named-mac", { macs: ["02:aa:bb:cc:dd:01"], profile: null, position: 2 });
    const all = [broad, narrow, namedMac];
    const devs = [
      device("192.168.1.20", { mac: null, addresses: ["192.168.1.20"] }),
      device("192.168.2.20", { mac: null, addresses: ["192.168.2.20"] }),
      device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.2.30"] }),
    ];

    // Editing broad's profile affects 192.168.2.20 (named by broad) and 02:aa:bb:cc:dd:01 (falls through from named-mac), not 192.168.1.20 (narrow wins).
    const editBroad = evaluateEntryChange(broad, { ...broad, profile: "default" }, all, devs, "default", ctx);
    expect(editBroad.map((c) => c.device.key)).toEqual(["192.168.2.20", "02:aa:bb:cc:dd:01"]);

    // Deleting narrow moves 192.168.1.20 from kids to guests (from broad), not default.
    const deleteNarrow = evaluateEntryChange(narrow, null, all, devs, "default", ctx);
    expect(deleteNarrow).toHaveLength(1);
    expect(deleteNarrow[0]?.device.key).toBe("192.168.1.20");
    expect(deleteNarrow[0]?.addresses[0]?.after).toMatchObject({ profileId: "guests", source: "client", profileClient: { entry: { name: "broad" } } });
  });

  it("reports indirect effective protection changes when narrowing or widening a client referenced in admitted_sources", () => {
    const vipProfile: ProfileDef = { id: "vip", admitted_sources: [{ client: "staff-net" }] };
    const localCtx = { profiles: [...profs, vipProfile], networks: nets };
    const staffNet = client("staff-net", { source_ips: ["192.168.0.0/16"], profile: null, position: 0 });
    const aliceLaptop = client("alice-laptop", { macs: ["02:aa:bb:cc:dd:01"], profile: "vip", position: 1 });
    const all = [staffNet, aliceLaptop];
    const alice = device("alice-laptop", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.2.50"] });

    // Narrowing staff-net from /16 to 192.168.1.0/24 drops alice from vip even though alice-laptop names alice by MAC.
    const narrowed = evaluateClientDraft({ ...staffNet, source_ips: ["192.168.1.0/24"] }, staffNet, all, [alice], "default", localCtx);
    expect(narrowed.named).toEqual([]);
    expect(narrowed.lost).toEqual([]);
    expect(narrowed.indirect).toHaveLength(1);
    expect(narrowed.indirect[0]).toMatchObject({
      device: { key: "alice-laptop" },
      addresses: [
        {
          address: "192.168.2.50",
          before: { source: "client", profileId: "vip", profileClient: { entry: { name: "alice-laptop" } } },
          after: { source: "default", profileId: "default", profileClient: null },
        },
      ],
    });

    // Widening staff-net from 192.168.1.0/24 back to /16 grants vip to alice instead of dismissing alice as shadowed.
    const narrowStaff = { ...staffNet, source_ips: ["192.168.1.0/24"] };
    const widened = evaluateClientDraft(staffNet, narrowStaff, [narrowStaff, aliceLaptop], [alice], "default", localCtx);
    expect(widened.shadowed).toEqual([]);
    expect(widened.indirect).toHaveLength(1);
    expect(widened.indirect[0]).toMatchObject({
      device: { key: "alice-laptop" },
      addresses: [
        {
          address: "192.168.2.50",
          before: { source: "default", profileId: "default" },
          after: { source: "client", profileId: "vip", profileClient: { entry: { name: "alice-laptop" } } },
        },
      ],
    });
  });

  it("returns every canonical subject address from evaluateEntryChangeWithSubject even when unchanged, and batch-compiles protectionMapFor/evaluateDefaultChange", () => {
    const denyAll: ProfileDef = { id: "deny-all", admitted_sources: [] };
    const v4Only: ProfileDef = { id: "v4-only", admitted_sources: [{ network: "lan4" }] };
    const localNets: NetworkDef[] = [
      ...nets,
      { id: "lan4", name: "LAN v4", entries: ["192.168.1.0/24"], system: false },
    ];
    const localCtx = { profiles: [...profs, denyAll, v4Only], networks: localNets };
    const namedOnly = client("named-only", { macs: ["02:aa:bb:cc:dd:01"], profile: null, position: 0 });
    const dual = device("named-only", { mac: "02:aa:bb:cc:dd:01", addresses: ["fd00::1", "192.168.1.20"] });

    // Selecting deny-all (admitted_sources: []) leaves both stacks unchanged on default, yet subject still reports both.
    const evalDeny = evaluateEntryChangeWithSubject(namedOnly, { ...namedOnly, profile: "deny-all" }, [namedOnly], [dual], "default", localCtx, dual);
    expect(evalDeny.changes).toEqual([]);
    expect(evalDeny.subject).toHaveLength(2);
    expect(evalDeny.subject?.map((s) => ({ addr: s.address, before: s.before.profileId, after: s.after.profileId, afterSource: s.after.source }))).toEqual([
      { addr: "192.168.1.20", before: "default", after: "default", afterSource: "default" },
      { addr: "fd00::1", before: "default", after: "default", afterSource: "default" },
    ]);

    // Selecting v4-only changes 192.168.1.20 to v4-only while fd00::1 stays on default: subject includes both in canonical order.
    const evalV4 = evaluateEntryChangeWithSubject(namedOnly, { ...namedOnly, profile: "v4-only" }, [namedOnly], [dual], "default", localCtx, dual);
    expect(evalV4.subject?.map((s) => ({ addr: s.address, after: s.after.profileId, source: s.after.source }))).toEqual([
      { addr: "192.168.1.20", after: "v4-only", source: "client" },
      { addr: "fd00::1", after: "default", source: "default" },
    ]);

    // protectionMapFor matches protectionFor across a batch and evaluateDefaultChange detects null -> default as well as default -> null.
    const batch = [
      device("192.168.1.20", { addresses: ["192.168.1.20"], configured: { profile: "default", reason: "default", client: null } }),
      device("named-only", { mac: "02:aa:bb:cc:dd:01", addresses: ["192.168.1.30"], configured: { profile: "default", reason: "default", client: null } }),
    ];
    const map = protectionMapFor(batch, [namedOnly], profs, "default", localNets);
    for (const d of batch) {
      expect(map.get(d.key)).toEqual(protectionFor(d, [namedOnly], profs, "default", localNets));
    }
    expect(evaluateDefaultChange(null, "default", [namedOnly], batch, localCtx).changed.map((c) => c.device.key)).toEqual(["192.168.1.20", "named-only"]);
  });

  it("distinguishes missing-IP uncertainty for subnet-restricted admission, unread-network default changes, and permanently shadowed prefixes", () => {
    const mac = "02:aa:bb:cc:dd:01";
    const subnetVip: ProfileDef = { id: "vip", admitted_sources: [{ network: "office" }] };
    const macVip: ProfileDef = { id: "mac-vip", admitted_sources: [{ network: "onlymac" }] };
    const localNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "office", name: "Office", entries: ["10.0.0.0/8"], system: false },
      { id: "onlymac", name: "OnlyMAC", entries: [mac], system: false },
    ];
    const localProfs: ProfileDef[] = [{ id: "default" }, subnetVip, macVip, { id: "deny-all", admitted_sources: [] }];

    // 1) Missing IP on a MAC-matched device against subnet-restricted admission is unknown(address),
    //    whereas known IPs resolve definitively and direct MAC admission needs no IP.
    const macClient = client("tablet", { macs: [mac], profile: "vip", position: 0 });
    const unseen = device("tablet", { mac, addresses: [] });
    const draftSubnet = evaluateClientDraft(macClient, macClient, [macClient], [unseen], "default", { profiles: localProfs, networks: localNets });
    expect(draftSubnet.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "unknown", unknownCause: "address", unknownProfile: "vip" });
    const atInside = evaluateClientDraft(macClient, macClient, [macClient], [device("tablet", { mac, addresses: ["10.1.2.3"] })], "default", { profiles: localProfs, networks: localNets });
    expect(atInside.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "client", profileId: "vip" });
    const atOutside = evaluateClientDraft(macClient, macClient, [macClient], [device("tablet", { mac, addresses: ["192.0.2.5"] })], "default", { profiles: localProfs, networks: localNets });
    expect(atOutside.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "default", profileId: "default" });
    const draftDirectMac = evaluateClientDraft({ ...macClient, profile: "mac-vip" }, macClient, [macClient], [unseen], "default", { profiles: localProfs, networks: localNets });
    expect(draftDirectMac.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "client", profileId: "mac-vip" });

    // 2) evaluateDefaultChange reports uncertainty in `unknown` when admission networks have not loaded yet,
    //    rather than falsely returning zero affected devices.
    const lan = client("lan", { source_ips: ["10.0.0.0/8"], profile: "mac-vip", position: 0 });
    const host = device("10.0.0.6", { addresses: ["10.0.0.6"] });
    const beforeNets = evaluateDefaultChange("default", null, [lan], [host], { profiles: localProfs });
    expect(beforeNets.changed).toHaveLength(0);
    expect(beforeNets.unknown.map((x) => x.device.key)).toEqual(["10.0.0.6"]);
    const afterNets = evaluateDefaultChange("default", null, [lan], [host], { profiles: localProfs, networks: localNets });
    expect(afterNets.changed.map((x) => x.device.key)).toEqual(["10.0.0.6"]);
    expect(afterNets.unknown).toHaveLength(0);

    // 3) Permanently shadowed sole prefix vs entry with an additional unowned prefix, and otherNamedCount on unchanged siblings.
    const first = client("first", { source_ips: ["10.0.0.0/8"], profile: "default", position: 0 });
    const second = client("second", { source_ips: ["10.0.0.0/8"], profile: "kids", position: 1 });
    const perm = evaluateClientDraft(second, second, [first, second], [host], "default", { profiles: [...localProfs, { id: "kids" }], networks: localNets });
    expect(perm.ownedMatchers).toBe(0);
    expect(perm.permanentlyShadowed).toBe(true);
    const partialOwned = evaluateClientDraft({ ...second, source_ips: ["10.0.0.0/8", "172.16.0.0/16"] }, second, [first, second], [host], "default", { profiles: [...localProfs, { id: "kids" }], networks: localNets });
    expect(partialOwned.ownedMatchers).toBe(1);
    expect(partialOwned.permanentlyShadowed).toBe(false);

    const shared = client("shared", { source_ips: ["10.0.0.0/8"], profile: null, position: 0 });
    const d1 = device("10.0.0.1", { addresses: ["10.0.0.1"] });
    const d2 = device("10.0.0.2", { addresses: ["10.0.0.2"] });
    const unchangedEval = evaluateEntryChangeWithSubject(shared, { ...shared, profile: "deny-all" }, [shared], [d1, d2], "default", { profiles: localProfs, networks: localNets }, d1);
    expect(unchangedEval.changes).toEqual([]);
    expect(unchangedEval.otherNamedCount).toBe(1);
  });

  it("matches core wildcard-without-address configured semantics, preserves missing-IP range fallback, includes unread /24 fallthrough siblings, preserves unavailable default settings, and detects empty-inventory range fallthrough", () => {
    const mac = "02:aa:bb:cc:dd:01";
    const localNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "onlymac", name: "OnlyMAC", entries: [mac], system: false },
      { id: "lan4", name: "LAN v4", entries: ["192.168.1.0/24"], system: false },
      { id: "custom", name: "Custom", entries: ["10.99.0.0/16"], system: false },
    ];
    const localProfs: ProfileDef[] = [
      { id: "default", admitted_sources: [{ network: "everyone" }] },
      { id: "p1", admitted_sources: [{ network: "everyone" }] },
      { id: "p2", admitted_sources: [{ network: "everyone" }] },
      { id: "mac-vip", admitted_sources: [{ network: "onlymac" }] },
      { id: "everyone-plus-mac", admitted_sources: [{ network: "everyone" }, { network: "onlymac" }] },
      { id: "custom-vip", admitted_sources: [{ network: "custom" }] },
    ];
    const ctx = { profiles: localProfs, networks: localNets };

    // 1) Known configuration (`configuredSelection`) matches core: wildcard prefixes (`everyone` / `0.0.0.0/0` + `::/0`)
    //    do not admit when `ip === null`, while direct MAC admission still applies (even alongside `everyone`).
    const laptop = client("laptop", { macs: [mac], profile: "p1", position: 0 });
    const unseenLaptop = device("laptop", { mac, addresses: [] });
    expect(configuredSelection(unseenLaptop, [laptop], "default", ctx)).toEqual({
      profile: null,
      reason: "none",
      client: null,
    });
    const laptopDirect = client("laptop", { macs: [mac], profile: "everyone-plus-mac", position: 0 });
    expect(configuredSelection(unseenLaptop, [laptopDirect], "default", ctx)).toEqual({
      profile: "everyone-plus-mac",
      reason: "client_mac",
      client: "laptop",
    });

    // 2) Prediction mode: clearing a MAC-assigned profile on an unseen named device preserves possible 10/8 range fallback.
    const officeRange = client("office", { source_ips: ["10.0.0.0/8"], profile: "p2", position: 1 });
    const clearWithRange = evaluateEntryChangeWithSubject(laptop, { ...laptop, profile: null }, [laptop, officeRange], [], "default", ctx, unseenLaptop);
    expect(clearWithRange.subject?.[0]?.before).toMatchObject({ source: "client", profileId: "p1" });
    expect(clearWithRange.subject?.[0]?.after).toMatchObject({ source: "unknown", unknownCause: "address" });
    const clearWithoutRange = evaluateEntryChangeWithSubject(laptop, { ...laptop, profile: null }, [laptop], [], "default", ctx, unseenLaptop);
    expect(clearWithoutRange.subject?.[0]?.after).toMatchObject({ source: "default", profileId: "default" });

    // 3) Unread more-specific /24 may fall through to edited /8: include sibling change instead of reporting zero,
    //    unless an intermediate /16 definitely intercepts fallthrough.
    const narrow = client("narrow", { source_ips: ["10.1.2.0/24"], profile: "custom-vip", position: 0 });
    const broad = client("broad", { source_ips: ["10.0.0.0/8"], profile: "p1", position: 1 });
    const mid = client("mid", { source_ips: ["10.1.0.0/16"], profile: "default", position: 1 });
    const devIn24 = device("10.1.2.5", { addresses: ["10.1.2.5"] });
    const devIn8Only = device("10.2.0.5", { addresses: ["10.2.0.5"] });
    const unreadCtx = { profiles: localProfs }; // networks unread!
    const editBroad = evaluateEntryChangeWithSubject(broad, { ...broad, profile: "p2" }, [narrow, broad], [devIn24, devIn8Only], "default", unreadCtx, devIn8Only);
    expect(editBroad.changes.map((c) => c.device.key)).toEqual(["10.1.2.5", "10.2.0.5"]);
    const deleteBroad = evaluateEntryChange(broad, null, [narrow, broad], [devIn24, devIn8Only], "default", unreadCtx);
    expect(deleteBroad.map((c) => c.device.key)).toEqual(["10.1.2.5", "10.2.0.5"]);
    const blockedByMid = evaluateEntryChangeWithSubject(broad, { ...broad, profile: "p2" }, [narrow, mid, broad], [devIn24, devIn8Only], "default", unreadCtx, devIn8Only);
    expect(blockedByMid.changes.map((c) => c.device.key)).toEqual(["10.2.0.5"]);

    // 4) evaluateDefaultChange preserves unavailable currentDefault (`undefined`) as unknown(settings)
    //    and reports per-address retained + changed slots for dual-stack devices.
    const lan4 = client("lan4", { source_ips: ["192.168.1.0/24"], profile: "p1", position: 0 });
    const dual = device("dual-box", { addresses: ["fd00::1", "192.168.1.20"] });
    const unavailableDef = evaluateDefaultChange(undefined, null, [lan4], [dual], ctx);
    expect(unavailableDef.changed).toHaveLength(0);
    expect(unavailableDef.unknown).toHaveLength(1);
    expect(unavailableDef.unknown[0]?.addresses[0]?.before).toMatchObject({ source: "unknown", unknownCause: "settings" });
    expect(unavailableDef.unknown[0]?.retained.map((r) => r.address)).toEqual(["192.168.1.20"]);

    const clearDefaultDual = evaluateDefaultChange("default", null, [lan4], [dual], ctx);
    expect(clearDefaultDual.changed).toHaveLength(1);
    expect(clearDefaultDual.changed[0]?.addresses.map((a) => ({ addr: a.address, after: a.after.source }))).toEqual([
      { addr: "fd00::1", after: "none" },
    ]);
    expect(clearDefaultDual.changed[0]?.retained.map((r) => ({ addr: r.address, profile: r.before.profileId }))).toEqual([
      { addr: "192.168.1.20", profile: "p1" },
    ]);

    // 5) Empty-inventory names-only /16 under profiled /8 detects possible range fallthrough even when default is null.
    const sub16 = client("sub16", { source_ips: ["10.1.0.0/16"], profile: null });
    const emptyDraft = evaluateClientDraft(sub16, undefined, [broad], [], null, ctx);
    expect(emptyDraft.possibleRangeFallthrough).toEqual({ clients: ["broad"], hasUnknown: false });
    const disjointDraft = evaluateClientDraft(client("other", { source_ips: ["172.16.0.0/16"], profile: null }), undefined, [broad], [], null, ctx);
    expect(disjointDraft.possibleRangeFallthrough).toEqual({ clients: [], hasUnknown: false });

    // 6) Empty-inventory names-only /16 falling through to /8 admitted by an unconfigured MAC stays possible,
    //    and disappears once another client entry owns that MAC.
    const unconfMac = "02:aa:bb:cc:dd:99";
    const unconfNets: NetworkDef[] = [...localNets, { id: "unconf-only", name: "UnconfOnly", entries: [unconfMac], system: false }];
    const unconfProfs: ProfileDef[] = [...localProfs, { id: "unconf-vip", admitted_sources: [{ network: "unconf-only" }] }];
    const broadUnconf = client("broad-vip", { source_ips: ["10.0.0.0/8"], profile: "unconf-vip", position: 0 });
    const unconfDraft = evaluateClientDraft(sub16, undefined, [broadUnconf], [], null, { profiles: unconfProfs, networks: unconfNets });
    expect(unconfDraft.possibleRangeFallthrough).toEqual({ clients: ["broad-vip"], hasUnknown: false });
    const macOwnedElsewhere = client("owner", { macs: [unconfMac], profile: "default", position: 1 });
    const ownedDraft = evaluateClientDraft(sub16, undefined, [broadUnconf, macOwnedElsewhere], [], null, { profiles: unconfProfs, networks: unconfNets });
    expect(ownedDraft.possibleRangeFallthrough).toEqual({ clients: [], hasUnknown: false });

    // 7) Addressless names-only device cannot be promised refusal when a range client could supply a profile.
    const namedNoProf = client("laptop", { macs: [mac], profile: null, position: 0 });
    const unseenNamedOnly = evaluateClientDraft(namedNoProf, namedNoProf, [namedNoProf, officeRange], [unseenLaptop], null, ctx);
    expect(unseenNamedOnly.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "unknown", unknownCause: "address" });
    const unseenNoRange = evaluateClientDraft(namedNoProf, namedNoProf, [namedNoProf], [unseenLaptop], null, ctx);
    expect(unseenNoRange.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "none", profileId: null });

    // 8) Client draft evaluator matches device evaluator when editing /8 below unread /24 and unconditional /16:
    //    10.1.2.5 is definitively shadowed by narrow/mid and must NOT appear in `unknown`.
    const draftBlockedByMid = evaluateClientDraft({ ...broad, profile: "p2" }, broad, [narrow, mid, broad], [devIn24, devIn8Only], "default", unreadCtx);
    expect(draftBlockedByMid.unknown).toEqual([]);
    expect(draftBlockedByMid.shadowed.map((s) => s.device.key)).toEqual(["10.1.2.5"]);
    expect(draftBlockedByMid.shadowed[0]?.addresses[0]?.reason).toBe("more_specific_range");
    const draftUnblocked = evaluateClientDraft({ ...broad, profile: "p2" }, broad, [narrow, broad], [devIn24, devIn8Only], "default", unreadCtx);
    expect(draftUnblocked.unknown.map((u) => u.device.key)).toEqual(["10.1.2.5"]);
  });

  it("stops empty-inventory fallthrough at intervening unconditional ranges, preserves addressless range-only MAC-default uncertainty, and computes saved default status from before-edit clients", () => {
    const unconfMac = "02:aa:bb:cc:dd:88";
    const nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "unconf-only", name: "UnconfOnly", entries: [unconfMac], system: false },
      { id: "half24", name: "Half24", entries: ["10.1.2.0/25"], system: false },
    ];
    const profs: ProfileDef[] = [
      { id: "p1", admitted_sources: [{ network: "everyone" }] },
      { id: "unconf-vip", admitted_sources: [{ network: "unconf-only" }] },
      { id: "half-prof", admitted_sources: [{ network: "half24" }] },
    ];
    const ctx = { profiles: profs, networks: nets };

    // 1) Names-only /24 under intervening unconditional /16 above MAC-restricted /8 stops at /16,
    //    whereas a partial-subnet or MAC-only /16 still leaves /8 reachable on fallthrough.
    const sub24 = client("sub24", { source_ips: ["10.1.2.0/24"], profile: null });
    const midUncond = client("mid", { source_ips: ["10.1.0.0/16"], profile: "p1", position: 0 });
    const broadVip = client("broad-vip", { source_ips: ["10.0.0.0/8"], profile: "unconf-vip", position: 1 });
    expect(evaluateClientDraft(sub24, undefined, [midUncond, broadVip], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid"],
      hasUnknown: false,
    });
    expect(evaluateClientDraft({ ...sub24, profile: "p1" }, sub24, [sub24, midUncond, broadVip], [], null, ctx).savedPossibleRangeFallthrough).toEqual({
      clients: ["mid"],
      hasUnknown: false,
    });

    const midHalf = client("mid-half", { source_ips: ["10.1.0.0/16"], profile: "half-prof", position: 0 });
    expect(evaluateClientDraft(sub24, undefined, [midHalf, broadVip], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-half", "broad-vip"],
      hasUnknown: false,
    });
    // Same unconfigured MAC on both /16 and /8: /16 already consumes that MAC, so /8 cannot supply;
    // a distinct unconfigured MAC on /8 remains reachable.
    const unconfMac2 = "02:aa:bb:cc:dd:89";
    const ctx2 = {
      profiles: [...profs, { id: "unconf-vip-2", admitted_sources: [{ network: "unconf-only-2" }] }],
      networks: [...nets, { id: "unconf-only-2", name: "UnconfOnly2", entries: [unconfMac2], system: false }],
    };
    const midMacOnly = client("mid-mac", { source_ips: ["10.1.0.0/16"], profile: "unconf-vip", position: 0 });
    expect(evaluateClientDraft(sub24, undefined, [midMacOnly, broadVip], [], null, ctx2).possibleRangeFallthrough).toEqual({
      clients: ["mid-mac"],
      hasUnknown: false,
    });
    const broadVip2 = client("broad-vip-2", { source_ips: ["10.0.0.0/8"], profile: "unconf-vip-2", position: 1 });
    expect(evaluateClientDraft(sub24, undefined, [midMacOnly, broadVip2], [], null, ctx2).possibleRangeFallthrough).toEqual({
      clients: ["mid-mac", "broad-vip-2"],
      hasUnknown: false,
    });

    // 2) Addressless range-only device `lan` with no profile and a default admitting an unconfigured MAC
    //    preserves `unknown(mac)` instead of falsely promising refusal; owning that MAC elsewhere or using
    //    an address-only key (`10.0.0.5`) resolves to refusal.
    const lan = client("lan", { source_ips: ["10.0.0.0/24"], profile: null, position: 0 });
    const addrlessLan = device("lan", { mac: null, addresses: [] });
    const editLan = evaluateEntryChangeWithSubject(lan, { ...lan, profile: "p1" }, [lan], [], "unconf-vip", ctx, addrlessLan);
    expect(editLan.subject?.[0]?.before).toMatchObject({ source: "unknown", unknownCause: "mac", unknownProfile: "unconf-vip" });
    const defToUnconf = evaluateDefaultChange(null, "unconf-vip", [lan], [addrlessLan], ctx);
    expect(defToUnconf.changed).toHaveLength(0);
    expect(defToUnconf.unknown).toHaveLength(1);
    expect(defToUnconf.unknown[0]?.addresses[0]?.after).toMatchObject({ source: "unknown", unknownCause: "mac", unknownProfile: "unconf-vip" });

    const macOwner = client("owner", { macs: [unconfMac], profile: "p1", position: 1 });
    const editLanOwned = evaluateEntryChangeWithSubject(lan, { ...lan, profile: "p1" }, [lan, macOwner], [], "unconf-vip", ctx, addrlessLan);
    expect(editLanOwned.subject?.[0]?.before).toMatchObject({ source: "none", profileId: null });
    const addrOnlyDev = device("10.0.0.5", { addresses: ["10.0.0.5"] });
    expect(evaluateDefaultChange(null, "unconf-vip", [lan], [addrOnlyDev], ctx)).toEqual({ changed: [], unknown: [] });

    // 3) `savedDefaultProfileStatus` is computed from the before-edit client list: removing both /0 ranges
    //    from a client referenced by the default (alongside an unread network) keeps the previous default
    //    status as `admitted_all` even though the post-edit default status becomes `unknown(networks)`.
    const wide = client("wide", { source_ips: ["0.0.0.0/0", "::/0"], profile: null, position: 0 });
    const defWithClientAndUnreadNet: ProfileDef = {
      id: "def",
      admitted_sources: [{ client: "wide" }, { network: "custom" }],
    };
    const editWide = evaluateClientDraft(
      { ...wide, source_ips: ["10.0.0.0/24"], profile: "p1" },
      wide,
      [wide],
      [],
      "def",
      { profiles: [...profs, defWithClientAndUnreadNet] },
    );
    expect(editWide.savedDefaultProfileStatus).toEqual({ kind: "admitted_all" });
    expect(editWide.defaultProfileStatus).toEqual({ kind: "unknown", cause: "networks" });
  });

  it("models remaining reachable sources after earlier admissions (split halves, duplicate halves, MAC/IP, tied order, sub-range shadowing)", () => {
    const ownedMac = "02:aa:bb:cc:dd:10";
    const ownedMac2 = "02:aa:bb:cc:dd:11";
    const unconf1 = "02:aa:bb:cc:dd:51";
    const unconf2 = "02:aa:bb:cc:dd:52";
    const nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "both-halves", name: "BothHalves", entries: ["10.1.2.0/25", "10.1.2.128/25"], system: false },
      { id: "first-half", name: "FirstHalf", entries: ["10.1.2.0/25"], system: false },
      { id: "second-half", name: "SecondHalf", entries: ["10.1.2.128/25"], system: false },
      { id: "first-half-u1", name: "FirstHalfU1", entries: ["10.1.2.0/25", unconf1], system: false },
      { id: "first-half-u2", name: "FirstHalfU2", entries: ["10.1.2.0/25", unconf2], system: false },
      { id: "v6-halves", name: "V6Halves", entries: ["2001:db8:1::/65", "2001:db8:1:0:8000::/65"], system: false },
      { id: "only-owned-mac", name: "OnlyOwnedMac", entries: [ownedMac], system: false },
      { id: "only-10-1", name: "Only10_1", entries: ["10.1.0.0/16"], system: false },
      { id: "only-10-1-2", name: "Only10_1_2", entries: ["10.1.2.0/24"], system: false },
    ];
    const profs: ProfileDef[] = [
      { id: "all", admitted_sources: [{ network: "everyone" }] },
      { id: "p-halves", admitted_sources: [{ network: "both-halves" }] },
      { id: "p-first", admitted_sources: [{ network: "first-half" }] },
      { id: "p-second", admitted_sources: [{ network: "second-half" }] },
      { id: "p-first-u1", admitted_sources: [{ network: "first-half-u1" }] },
      { id: "p-first-u2", admitted_sources: [{ network: "first-half-u2" }] },
      { id: "p-v6-halves", admitted_sources: [{ network: "v6-halves" }] },
      { id: "p-mac", admitted_sources: [{ network: "only-owned-mac" }] },
      { id: "p-10-1", admitted_sources: [{ network: "only-10-1" }] },
      { id: "p-10-1-2", admitted_sources: [{ network: "only-10-1-2" }] },
    ];
    const ctx = { profiles: profs, networks: nets };
    const sub24 = client("sub24", { source_ips: ["10.1.2.0/24"], profile: null });

    // 1) /24 below /16 admitting both /25 halves never reaches /8 (IPv4 and IPv6).
    const midHalves = client("mid-halves", { source_ips: ["10.1.0.0/16"], profile: "p-halves", position: 0 });
    const broadAll = client("broad", { source_ips: ["10.0.0.0/8"], profile: "all", position: 1 });
    expect(evaluateClientDraft(sub24, undefined, [midHalves, broadAll], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-halves"],
      hasUnknown: false,
    });
    const subV6 = client("sub-v6", { source_ips: ["2001:db8:1::/64"], profile: null });
    const midV6 = client("mid-v6", { source_ips: ["2001:db8:1::/48"], profile: "p-v6-halves", position: 0 });
    const broadV6 = client("broad-v6", { source_ips: ["2001:db8::/32"], profile: "all", position: 1 });
    expect(evaluateClientDraft(subV6, undefined, [midV6, broadV6], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-v6"],
      hasUnknown: false,
    });

    // 2) When both enclosing profiles admit only the same /25 half, the second cannot supply.
    const midFirst = client("mid-first", { source_ips: ["10.1.0.0/16"], profile: "p-first", position: 0 });
    const broadFirst = client("broad-first", { source_ips: ["10.0.0.0/8"], profile: "p-first", position: 1 });
    expect(evaluateClientDraft(sub24, undefined, [midFirst, broadFirst], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-first"],
      hasUnknown: false,
    });

    // 3) Two enclosing entries covering opposite /25 halves together exhaust /24 so /8 is unreachable.
    const midSecond = client("mid-second", { source_ips: ["10.0.0.0/12"], profile: "p-second", position: 1 });
    expect(evaluateClientDraft(sub24, undefined, [midFirst, midSecond, broadAll], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-first", "mid-second"],
      hasUnknown: false,
    });

    // 4) Combined IP + unconfigured MAC: same half + same MAC excludes /8; same half + distinct MAC keeps /8 reachable.
    const midFirstU1 = client("mid-u1", { source_ips: ["10.1.0.0/16"], profile: "p-first-u1", position: 0 });
    const broadFirstU1 = client("broad-u1", { source_ips: ["10.0.0.0/8"], profile: "p-first-u1", position: 1 });
    const broadFirstU2 = client("broad-u2", { source_ips: ["10.0.0.0/8"], profile: "p-first-u2", position: 1 });
    expect(evaluateClientDraft(sub24, undefined, [midFirstU1, broadFirstU1], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-u1"],
      hasUnknown: false,
    });
    expect(evaluateClientDraft(sub24, undefined, [midFirstU1, broadFirstU2], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-u1", "broad-u2"],
      hasUnknown: false,
    });

    // 5) Tied canonical prefix order: first owner owns /16 exclusively; second listing same /16 plus /8 cannot supply when /16 already covers /24.
    const tiedFirst = client("tied-first", { source_ips: ["10.1.0.0/16"], profile: "p-halves", position: 0 });
    const tiedSecond = client("tied-second", { source_ips: ["10.1.0.0/16", "10.0.0.0/8"], profile: "all", position: 1 });
    expect(evaluateClientDraft(sub24, undefined, [tiedFirst, tiedSecond], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["tied-first"],
      hasUnknown: false,
    });

    // 6) Owned MAC on names-only client: /16 admitting that MAC exhausts 10.1/16 so /8 admitting only 10.1/16 cannot supply;
    //    adding a second owned MAC not admitted by /16 restores /8 reachability.
    const macOnly1 = client("mac-only-1", { macs: [ownedMac], profile: null });
    const macOnly2 = client("mac-only-2", { macs: [ownedMac, ownedMac2], profile: null });
    const midMac = client("mid-mac", { source_ips: ["10.1.0.0/16"], profile: "p-mac", position: 0 });
    const broad10_1 = client("broad-10-1", { source_ips: ["10.0.0.0/8"], profile: "p-10-1", position: 1 });
    expect(evaluateClientDraft(macOnly1, undefined, [midMac, broad10_1], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-mac"],
      hasUnknown: false,
    });
    expect(evaluateClientDraft(macOnly2, undefined, [midMac, broad10_1], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-mac", "broad-10-1"],
      hasUnknown: false,
    });

    // 7) Sub-range shadowing: queries named by names-only /16 are strictly outside a child /24, so /8 admitting only that /24 cannot supply.
    const parent16 = client("parent16", { source_ips: ["10.1.0.0/16"], profile: null });
    const child24 = client("child24", { source_ips: ["10.1.2.0/24"], profile: "all", position: 0 });
    const broadChildOnly = client("broad-child", { source_ips: ["10.0.0.0/8"], profile: "p-10-1-2", position: 1 });
    expect(evaluateClientDraft(parent16, undefined, [child24, broadChildOnly], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: [],
      hasUnknown: false,
    });
  });

  it("handles bounded 4096-entry benign and adversarial client draft inputs without Cartesian blowups", () => {
    const N = 4096;
    const makeMac = (i: number) =>
      `02:00:00:00:${((i >> 8) & 0xff).toString(16).padStart(2, "0")}:${(i & 0xff).toString(16).padStart(2, "0")}`;
    const makeIp = (i: number) => `10.${(i >> 16) & 0xff}.${(i >> 8) & 0xff}.${i & 0xff}`;
    const makeCidr24 = (i: number) => `10.${(i >> 8) & 0xff}.${i & 0xff}.0/24`;

    const bigNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      ...Array.from({ length: 16 }, (_, k) => ({
        id: `bn-${k}`,
        name: `BN${k}`,
        entries: Array.from({ length: 256 }, (_, j) => `172.16.${k}.${j}/32`),
        system: false,
      })),
    ];
    const bigProfs: ProfileDef[] = [
      { id: "p1", admitted_sources: [{ network: "everyone" }] },
      { id: "big-net", admitted_sources: Array.from({ length: 16 }, (_, k) => ({ network: `bn-${k}` })) },
      { id: "deny", admitted_sources: [] },
    ];
    const rangeClients = Array.from({ length: N }, (_, i) =>
      client(`r-${i}`, { source_ips: [makeCidr24(i)], profile: "big-net", position: i }),
    );

    // 1) 4096 owned /32 ranges vs 4096 enclosing /24 clients admitting 4096 disjoint 172.16/16 ranges.
    const savedRanges = client("many-ranges", {
      source_ips: Array.from({ length: N }, (_, i) => `${makeIp(i * 256 + 1)}/32`),
      profile: null,
    });
    const resRanges = evaluateClientDraft(savedRanges, savedRanges, [savedRanges, ...rangeClients], [], null, {
      profiles: bigProfs,
      networks: bigNets,
    });
    expect(resRanges.possibleRangeFallthrough).toEqual({ clients: [], hasUnknown: false });

    // 2) 4096 owned MACs vs 4096 range clients (all denied -> previously O(N^2) Cartesian scan).
    const denyClients = Array.from({ length: N }, (_, i) =>
      client(`d-${i}`, { source_ips: [makeCidr24(i)], profile: "deny", position: i }),
    );
    const manyMacs = client("many-macs", { macs: Array.from({ length: N }, (_, i) => makeMac(i)), profile: null });
    const resMacs = evaluateClientDraft(manyMacs, undefined, denyClients, [], null, {
      profiles: bigProfs,
      networks: bigNets,
    });
    expect(resMacs.possibleRangeFallthrough).toEqual({ clients: [], hasUnknown: false });

    // 3) 4096 devices vs 4096 draft /32 ranges.
    const devs = Array.from({ length: N }, (_, i) => device(makeIp(i * 256 + 1), { addresses: [makeIp(i * 256 + 1)] }));
    const resDevs = evaluateClientDraft(savedRanges, undefined, [], devs, "p1", { profiles: bigProfs, networks: bigNets });
    expect(resDevs.named).toHaveLength(N);
  });

  it("carries hidden/unconfigured MAC alternatives across edits (including adding a formerly unknown MAC owner), excludes ::ffff:0:0/96 from native IPv6 reach, and bounds 256-MAC/2048-host timing and 128-profile shared-interval retention", () => {
    // 1) Hidden/unconfigured MAC alternatives for range-named seen IPs across edits:
    const unconfMac = "02:aa:bb:cc:dd:99";
    const nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "unconf-only", name: "UnconfOnly", entries: [unconfMac], system: false },
      { id: "fffe96", name: "FFFE96", entries: ["::fffe:0:0/96"], system: false },
    ];
    const profs: ProfileDef[] = [
      { id: "p1", admitted_sources: [{ network: "everyone" }] },
      { id: "kids", admitted_sources: [{ network: "everyone" }] },
      { id: "vip", admitted_sources: [{ network: "unconf-only" }] },
      { id: "p-fffe96", admitted_sources: [{ network: "fffe96" }] },
    ];
    const ctx = { profiles: profs, networks: nets };

    const lanVip = client("lan", { source_ips: ["10.0.0.0/24"], profile: "vip", position: 0 });
    const seenLan = device("lan", { mac: null, addresses: ["10.0.0.10"] });

    // Adding a formerly unknown MAC owner assigning `kids`: must keep `lan` unknown(mac) rather than claiming refusal in `indirect`.
    const newOwnerKids = client("owner", { macs: [unconfMac], profile: "kids" });
    const addOwnerKids = evaluateClientDraft(newOwnerKids, undefined, [lanVip], [seenLan], null, ctx);
    expect(addOwnerKids.indirect).toEqual([]);
    expect(addOwnerKids.unknown).toHaveLength(1);
    expect(addOwnerKids.unknown[0]?.addresses[0]?.outcome).toMatchObject({
      source: "unknown",
      unknownCause: "mac",
      unknownProfile: "kids",
    });

    // Adding a names-only MAC owner claiming `unconfMac`: `lan` can still get `vip` via fallthrough, so never claim refusal.
    const newOwnerNone = client("owner", { macs: [unconfMac], profile: null });
    const addOwnerNone = evaluateClientDraft(newOwnerNone, undefined, [lanVip], [seenLan], null, ctx);
    expect(addOwnerNone.indirect).toEqual([]);
    expect(addOwnerNone.unknown).toHaveLength(1);
    expect(addOwnerNone.unknown[0]?.addresses[0]?.outcome).toMatchObject({
      source: "unknown",
      unknownCause: "mac",
      unknownProfile: "vip",
    });

    // Editing `lan` itself to add its formerly unconfigured MAC keeps `lan` in `named` with `unknown(mac, vip)` (not false fallback to default).
    const editLanAddMac = evaluateClientDraft({ ...lanVip, macs: [unconfMac] }, lanVip, [lanVip], [seenLan], "p1", ctx);
    expect(editLanAddMac.named).toHaveLength(1);
    expect(editLanAddMac.named[0]?.addresses[0]?.outcome).toMatchObject({
      source: "unknown",
      unknownCause: "mac",
      unknownProfile: "vip",
    });

    // Adding a formerly unknown MAC owner when `lan` assigns `p1` (everyone) still reports `lan` in `unknown` because its hidden MAC may match `owner`.
    const lanP1 = client("lan", { source_ips: ["10.0.0.0/24"], profile: "p1", position: 0 });
    const addOwnerOverP1 = evaluateClientDraft(newOwnerKids, undefined, [lanP1], [seenLan], null, ctx);
    expect(addOwnerOverP1.unknown).toHaveLength(1);
    expect(addOwnerOverP1.unknown[0]?.addresses[0]?.outcome).toMatchObject({
      source: "unknown",
      unknownCause: "mac",
      unknownProfile: "kids",
    });

    // `evaluateEntryChangeWithSubject` adding a formerly unknown MAC onto an existing client carries the hidden-MAC alternative.
    const existingOther = client("other", { macs: ["02:aa:bb:cc:dd:01"], profile: "kids", position: 1 });
    const editOther = evaluateEntryChangeWithSubject(
      existingOther,
      { ...existingOther, macs: ["02:aa:bb:cc:dd:01", unconfMac] },
      [lanVip, existingOther],
      [seenLan],
      null,
      ctx,
    );
    expect(editOther.changes).toHaveLength(1);
    expect(editOther.changes[0]?.addresses[0]?.after).toMatchObject({
      source: "unknown",
      unknownCause: "mac",
      unknownProfile: "kids",
    });

    // 2) Exclude mapped `::ffff:0:0/96` from native IPv6 reach (`::fffe:0:0/95` vs reachable `::fffe:0:0/96`):
    const draft95 = client("v6-95", { source_ips: ["::fffe:0:0/95"], profile: null });
    const mid94 = client("mid-94", { source_ips: ["::fffc:0:0/94"], profile: "p-fffe96", position: 0 });
    const broad0 = client("broad-0", { source_ips: ["::/0"], profile: "p1", position: 1 });
    expect(evaluateClientDraft(draft95, undefined, [mid94, broad0], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["mid-94"],
      hasUnknown: false,
    });
    // Cross-check against enumeration across both halves of `::fffe:0:0/95` (`::fffe:0:0/96` and folded `::ffff:0:0/96`).
    const enumCompiled = compileClients([mid94, broad0, draft95]);
    const enumAdm = new CompiledAdmissions(enumCompiled, ctx);
    const sampleV6 = ["::fffe:0:0", "::fffe:0:1", "::fffe:ffff:ffff", "::ffff:0.0.0.0", "::ffff:10.0.0.1", "::ffff:255.255.255.255"];
    const enumHits = new Set<string>();
    for (const raw of sampleV6) {
      const ip = parseIp(raw);
      const out = evaluateAt(enumCompiled, enumAdm, null, ip, null);
      if (out.naming?.entry.name === "v6-95" && out.source === "client" && out.profileClient?.entry.name) {
        enumHits.add(out.profileClient.entry.name);
      }
    }
    expect([...enumHits]).toEqual(["mid-94"]);
    const range95 = parseRange("::fffe:0:0/95");
    expect(range95).not.toBeNull();
    if (range95) expect(enumAdm.admitsEntireRange("p-fffe96", range95)).toBe(true);

    // Child owning `::fffe:0:0/96` exhausts all native IPv6 reach of `::fffe:0:0/95` (both for names-only `/95` and for MAC fallthrough).
    const child96 = client("child-96", { source_ips: ["::fffe:0:0/96"], profile: "p1", position: 0 });
    expect(evaluateClientDraft(draft95, undefined, [child96, broad0], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: [],
      hasUnknown: false,
    });
    const macDraft = client("mac-only", { macs: ["02:aa:bb:cc:dd:77"], profile: null });
    const parent95 = client("parent-95", { source_ips: ["::fffe:0:0/95"], profile: "kids", position: 1 });
    expect(evaluateClientDraft(macDraft, undefined, [child96, parent95], [], null, ctx).possibleRangeFallthrough).toEqual({
      clients: ["child-96"],
      hasUnknown: false,
    });

    // 3) Supported 256 draft MACs, 9 admission networks, 2048 disjoint /32 hosts under /8 (no quadratic union copying):
    const makeMac = (i: number) =>
      `02:00:00:00:${((i >> 8) & 0xff).toString(16).padStart(2, "0")}:${(i & 0xff).toString(16).padStart(2, "0")}`;
    const draftMacs256 = Array.from({ length: 256 }, (_, i) => makeMac(i));
    const w1Nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      ...Array.from({ length: 9 }, (_, b) => ({
        id: `bit-${b}`,
        name: `Bit ${b}`,
        entries: draftMacs256.filter((_, idx) => ((idx >> b) & 1) === 1 || (b === 8 && idx % 3 === 0)),
        system: false,
      })),
    ];
    const w1Profs: ProfileDef[] = [
      { id: "all", admitted_sources: [{ network: "everyone" }] },
      ...Array.from({ length: 9 }, (_, b) => ({ id: `pb-${b}`, admitted_sources: [{ network: `bit-${b}` }] })),
    ];
    const w1Clients: ClientDef[] = [
      client("root8", { source_ips: ["10.0.0.0/8"], profile: "all", position: 0 }),
      ...Array.from({ length: 2048 }, (_, i) =>
        client(`h-${i}`, { source_ips: [`10.${(i >> 8) & 0xff}.${i & 0xff}.1/32`], profile: `pb-${i % 9}`, position: i + 1 }),
      ),
    ];
    const w1Draft = client("draft-256", { macs: draftMacs256, profile: null });
    const w1Res = evaluateClientDraft(w1Draft, undefined, w1Clients, [], null, { profiles: w1Profs, networks: w1Nets });
    expect(w1Res.possibleRangeFallthrough.clients).toHaveLength(2049);

    // 4) 128 profiles referencing the same 4 clients with 8192 disjoint ranges share one compiled interval array (no 128x duplication):
    const w2Clients: ClientDef[] = Array.from({ length: 4 }, (_, c) =>
      client(`big-${c}`, {
        source_ips: Array.from({ length: 2048 }, (_, i) => `10.${c * 8 + ((i >> 8) & 7)}.${i & 0xff}.1/32`),
        profile: null,
        position: c,
      }),
    );
    const w2Profs: ProfileDef[] = Array.from({ length: 128 }, (_, p) => ({
      id: `prof-${p}`,
      admitted_sources: [{ client: "big-0" }, { client: "big-1" }, { client: "big-2" }, { client: "big-3" }],
    }));
    const w2Compiled = compileClients(w2Clients);
    const w2Adm = new CompiledAdmissions(w2Compiled, { profiles: w2Profs, networks: [] });
    const firstRule = w2Adm.getRuleInfo("prof-0");
    expect(firstRule).not.toBeNull();
    expect(firstRule?.v4Intervals).toHaveLength(8192);
    for (let p = 1; p < 128; p++) {
      expect(w2Adm.getRuleInfo(`prof-${p}`)).toBe(firstRule);
    }
    // Profiles sharing the same 4 IP clients while differing only in MAC-only networks also share the same v4Intervals reference.
    const w2bNets: NetworkDef[] = Array.from({ length: 8 }, (_, p) => ({
      id: `mnet-${p}`,
      name: `M${p}`,
      entries: [makeMac(p)],
      system: false,
    }));
    const w2bProfs: ProfileDef[] = Array.from({ length: 8 }, (_, p) => ({
      id: `mprof-${p}`,
      admitted_sources: [{ client: "big-0" }, { client: "big-1" }, { client: "big-2" }, { client: "big-3" }, { network: `mnet-${p}` }],
    }));
    const w2bAdm = new CompiledAdmissions(w2Compiled, { profiles: w2bProfs, networks: w2bNets });
    const firstMacRule = w2bAdm.getRuleInfo("mprof-0");
    for (let p = 1; p < 8; p++) {
      expect(w2bAdm.getRuleInfo(`mprof-${p}`)?.v4Intervals).toBe(firstMacRule?.v4Intervals);
    }

    // 5) Order-independent multi-MAC probe ([A, B] vs [B, A]) where A stays vip and B moves fallback -> vip:
    const [mA, mB, mC, mX] = ["02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:04"];
    const multiCtx = {
      profiles: [
        { id: "vip", admitted_sources: [{ network: "allow-ac" }, { client: "owner" }] },
        { id: "fallback" },
      ] as ProfileDef[],
      networks: [{ id: "allow-ac", name: "AllowAC", entries: [mA, mC], system: false }] as NetworkDef[],
    };
    const lanMulti = client("lan", { source_ips: ["10.0.0.0/24"], profile: "vip", position: 0 });
    const savedOwner = client("owner", { macs: [mX], profile: null, position: 1 });
    const seenMulti = device("lan", { mac: null, addresses: ["10.0.0.10"], client: "lan" });
    const multiCounts: number[] = [];
    for (const order of [
      [mA, mB],
      [mB, mA],
    ]) {
      const editOwner = { ...savedOwner, macs: [mX, ...order] };
      const afterC = compileClients([lanMulti, editOwner]);
      const afterA = new CompiledAdmissions(afterC, multiCtx);
      const ip10 = parseIp("10.0.0.10");
      for (const m of [mA, mB, mC, null]) {
        expect(evaluateAt(afterC, afterA, m, ip10, "fallback").profileId).toBe(m ? "vip" : "fallback");
      }
      const ev = evaluateEntryChangeWithSubject(savedOwner, editOwner, [lanMulti, savedOwner], [seenMulti], "fallback", multiCtx, seenMulti);
      const dr = evaluateClientDraft(editOwner, savedOwner, [lanMulti, savedOwner], [seenMulti], "fallback", multiCtx);
      multiCounts.push(ev.changes.length);
      expect(dr.unknown).toHaveLength(1);
      expect(ev.subject?.[0]?.after.unknownProfile).toBe("vip");
    }
    expect(multiCounts).toEqual([1, 1]);

    // 6) Guaranteed same profile across both MAC and range paths keeps known profile `p1` and marks naming uncertainty only:
    const namesOnly24 = client("lan", { source_ips: ["10.0.0.0/24"], profile: null, position: 0 });
    const draftBothPaths = client("owner", { macs: [mA], source_ips: ["10.0.0.0/8"], profile: "p1" });
    const bothRes = evaluateClientDraft(draftBothPaths, undefined, [namesOnly24], [seenMulti], "default", ctx);
    expect(bothRes.unknown).toHaveLength(1);
    expect(bothRes.unknown[0]?.addresses[0]).toMatchObject({
      outcome: { source: "client", profileId: "p1" },
      namingUncertainByMac: true,
      alwaysProfiledByDraft: true,
    });
    const draftSameProfile = client("owner", { macs: [mA], source_ips: [], profile: "p1" });
    const sameRes = evaluateClientDraft(draftSameProfile, undefined, [lanP1], [seenMulti], "default", ctx);
    expect(sameRes.unknown).toHaveLength(1);
    expect(sameRes.unknown[0]?.addresses[0]).toMatchObject({
      outcome: { source: "client", profileId: "p1" },
      namingUncertainByMac: true,
      alwaysProfiledByDraft: false,
    });

    // 7) 128 profiles sharing 4096 disjoint addresses + 1 distinct address each share the common piece without materializing 524,416 intervals,
    //    and 128 profiles sharing 4096 MACs across two client banks while varying IP networks share one MAC set:
    const commonIps = Array.from({ length: 4096 }, (_, i) => `10.${i >> 8}.${i & 255}.1`);
    const commonClient = client("common", { source_ips: commonIps, profile: null, position: 0 });
    const extraNets: NetworkDef[] = Array.from({ length: 128 }, (_, i) => ({
      id: `extra-${i}`,
      name: `Extra ${i}`,
      entries: [`192.0.2.${i}`],
      system: false,
    }));
    const extraProfs: ProfileDef[] = extraNets.map((n, i) => ({
      id: `ep-${i}`,
      admitted_sources: [{ client: "common" }, { network: n.id }],
    }));
    const extraAdm = new CompiledAdmissions(compileClients([commonClient]), { profiles: extraProfs, networks: extraNets });
    const commonPieceRefs = new Set<unknown>();
    let v4IntervalsGetterCalls = 0;
    const probeInCommon = parseIp("10.1.2.1");
    const probeOutside = parseIp("198.51.100.1");
    for (const p of extraProfs) {
      const pid = p.id ?? "";
      const rule = extraAdm.getRuleInfo(pid);
      expect(rule).not.toBeNull();
      expect(rule?.v4Pieces).toHaveLength(2);
      commonPieceRefs.add(rule?.v4Pieces[0]);
      if (rule) {
        const desc = Object.getOwnPropertyDescriptor(rule, "v4Intervals");
        if (desc?.get) {
          type Rule = NonNullable<typeof rule>;
          const origGet = desc.get as (this: Rule) => Rule["v4Intervals"];
          Object.defineProperty(rule, "v4Intervals", {
            configurable: true,
            enumerable: desc.enumerable,
            get(this: Rule) {
              v4IntervalsGetterCalls++;
              return origGet.call(this);
            },
          });
        }
      }
      // Selection checks must consult shared `v4Pieces` directly without invoking the flattening getter.
      expect(extraAdm.check(pid, null, probeInCommon).status).toBe("admitted");
      expect(extraAdm.check(pid, null, probeOutside).status).toBe("denied");
    }
    expect(commonPieceRefs.size).toBe(1);
    expect(v4IntervalsGetterCalls).toBe(0);
    // Test the lazy `v4Intervals` getter merge result separately on a single rule.
    const sampleRule = extraAdm.getRuleInfo("ep-0");
    expect(sampleRule?.v4Intervals).toHaveLength(4097);
    expect(v4IntervalsGetterCalls).toBe(1);

    // Cross-piece range coalescing still holds (`0.0.0.0/1` + `128.0.0.0/1` across separate large pieces covers all IPv4).
    const halfNets: NetworkDef[] = [
      { id: "h0", name: "H0", entries: ["10.0.0.0/25"], system: false },
      { id: "h1", name: "H1", entries: ["10.0.0.128/25"], system: false },
      { id: "v4lo", name: "V4Lo", entries: ["0.0.0.0/1", ...Array.from({ length: 64 }, (_, i) => `192.0.2.${i}`)], system: false },
      { id: "v4hi", name: "V4Hi", entries: ["128.0.0.0/1", ...Array.from({ length: 64 }, (_, i) => `198.51.100.${i}`)], system: false },
    ];
    const halfProfs: ProfileDef[] = [
      { id: "split24", admitted_sources: [{ network: "h0" }, { network: "h1" }] },
      { id: "allv4", admitted_sources: [{ network: "v4lo" }, { network: "v4hi" }] },
    ];
    const halfAdm = new CompiledAdmissions(compileClients([]), { profiles: halfProfs, networks: halfNets });
    const r24 = parseRange("10.0.0.0/24");
    expect(r24).not.toBeNull();
    if (r24) expect(halfAdm.admitsEntireRange("split24", r24)).toBe(true);
    expect(halfAdm.getRuleInfo("allv4")?.admitsAllV4).toBe(true);

    const macBanks = [0, 1].map((k) =>
      client(`bank${k}`, { macs: Array.from({ length: 2048 }, (_, i) => makeMac(k * 2048 + i)), profile: null, position: k }),
    );
    const macShareProfs: ProfileDef[] = Array.from({ length: 128 }, (_, i) => ({
      id: `mp-${i}`,
      admitted_sources: [{ client: "bank0" }, { client: "bank1" }, { network: `extra-${i}` }],
    }));
    const macShareAdm = new CompiledAdmissions(compileClients(macBanks), { profiles: macShareProfs, networks: extraNets });
    const sharedMacSets = new Set(macShareProfs.map((p) => macShareAdm.getRuleInfo(p.id ?? "")?.macs));
    expect(sharedMacSets.size).toBe(1);
    expect([...sharedMacSets][0]?.size).toBe(4096);

    // 8) Universal-MAC subtree counterexample (covered across every MAC by alternating non-universal children/grandchildren)
    //    must NOT falsely report the covered `/9` universal-MAC node as reachable, verified against concrete enumeration:
    const altMacs = [mA, mB];
    const altNets: NetworkDef[] = [
      { id: "n-all", name: "All", entries: altMacs, system: false },
      { id: "n-a", name: "A", entries: [mA], system: false },
      { id: "n-b", name: "B", entries: [mB], system: false },
    ];
    const altProfs: ProfileDef[] = [
      { id: "p-all", admitted_sources: [{ network: "n-all" }] },
      { id: "p-a", admitted_sources: [{ network: "n-a" }] },
      { id: "p-b", admitted_sources: [{ network: "n-b" }] },
      { id: "p-site", admitted_sources: [{ network: "everyone" }] },
    ];
    const altClients: ClientDef[] = [
      client("site", { source_ips: ["10.0.0.0/8"], profile: "p-site", position: 0 }),
      client("half-a", { source_ips: ["10.0.0.0/9"], profile: "p-all", position: 1 }),
      client("half-b", { source_ips: ["10.128.0.0/9"], profile: "p-all", position: 2 }),
      client("q0", { source_ips: ["10.0.0.0/10"], profile: "p-a", position: 3 }),
      client("q1", { source_ips: ["10.64.0.0/10"], profile: "p-a", position: 4 }),
      client("e0", { source_ips: ["10.0.0.0/11"], profile: "p-b", position: 5 }),
      client("e1", { source_ips: ["10.32.0.0/11"], profile: "p-b", position: 6 }),
      client("e2", { source_ips: ["10.64.0.0/11"], profile: "p-b", position: 7 }),
      client("e3", { source_ips: ["10.96.0.0/11"], profile: "p-b", position: 8 }),
    ];
    const altDraft = client("alt-fleet", { macs: altMacs, profile: null });
    const altRes = evaluateClientDraft(altDraft, undefined, altClients, [], null, {
      profiles: altProfs,
      networks: [{ id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true }, ...altNets],
    });
    expect(altRes.possibleRangeFallthrough.clients).not.toContain("site");
    expect(altRes.possibleRangeFallthrough.clients).not.toContain("half-a");
    expect(altRes.possibleRangeFallthrough.clients).toEqual(["half-b", "q0", "q1", "e0", "e1", "e2", "e3"]);

    // 9) Supported 4096 draft MACs x 4092 disjoint /32 hosts + two /9 (all-fleet) covering unreachable /8 (site):
    const fleetMacs = Array.from({ length: 4096 }, (_, i) => makeMac(i));
    const fleetDraft = client("fleet", { macs: fleetMacs, profile: null });
    const fleetSaved = client("fleet", { macs: [fleetMacs[0] ?? mA], profile: null, position: 4095 });
    const fleetNets: NetworkDef[] = [{ id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true }];
    const fleetProfs: ProfileDef[] = [
      { id: "default", admitted_sources: [{ network: "everyone" }] },
      { id: "all-fleet", admitted_sources: [{ client: "fleet" }] },
    ];
    for (let j = 0; j < 12; j++) {
      const entries = fleetMacs.filter((_, i) => (i & (1 << j)) !== 0);
      const refs: { network: string }[] = [];
      for (let pos = 0; pos < entries.length; pos += 256) {
        const id = `grp-${j}-${pos}`;
        fleetNets.push({ id, name: id, entries: entries.slice(pos, pos + 256), system: false });
        refs.push({ network: id });
      }
      fleetProfs.push({ id: `grp-${j}`, admitted_sources: refs });
    }
    const fleetClients: ClientDef[] = [
      client("site", { source_ips: ["10.0.0.0/8"], profile: "default", position: 0 }),
      client("half-1", { source_ips: ["10.0.0.0/9"], profile: "all-fleet", position: 1 }),
      client("half-2", { source_ips: ["10.128.0.0/9"], profile: "all-fleet", position: 2 }),
      ...Array.from({ length: 4092 }, (_, i) =>
        client(`host-${i}`, { source_ips: [`10.${i >> 8}.${i & 255}.1/32`], profile: `grp-${i % 12}`, position: i + 3 }),
      ),
      fleetSaved,
    ];
    const fleetRes = evaluateClientDraft(fleetDraft, fleetSaved, fleetClients, [], null, {
      profiles: fleetProfs,
      networks: fleetNets,
    });
    expect(fleetRes.possibleRangeFallthrough.clients).toHaveLength(4094);
    expect(fleetRes.possibleRangeFallthrough.clients).not.toContain("site");

    // 10) Populated 4096 clients + 4096 draft MACs + 1000 distinct range-named devices stays bounded
    //     by evaluating only per-address chains with bitsets instead of scanning global rep MACs:
    const fleetDevices1000: SeenDevice[] = Array.from({ length: 1000 }, (_, i) =>
      device(`host-${i}`, { mac: null, addresses: [`10.${i >> 8}.${i & 255}.1`], client: `host-${i}` }),
    );
    const fleetDevRes = evaluateClientDraft(fleetDraft, fleetSaved, fleetClients, fleetDevices1000, null, {
      profiles: fleetProfs,
      networks: fleetNets,
    });
    expect(fleetDevRes.unknown).toHaveLength(1000);
    expect(fleetDevRes.possibleRangeFallthrough.clients).toHaveLength(4094);

    // 11) 128 profiles sharing a 4096-MAC bank plus one distinct MAC each share the bank piece without
    //     materializing 524,416 Set entries across profiles:
    const commonMacBank = client("mac-bank", { macs: fleetMacs, profile: null, position: 0 });
    const extraMacNets: NetworkDef[] = Array.from({ length: 128 }, (_, i) => ({
      id: `extra-mac-${i}`,
      name: `ExtraMAC ${i}`,
      entries: [`02:ee:00:00:00:${i.toString(16).padStart(2, "0")}`],
      system: false,
    }));
    const extraMacProfs: ProfileDef[] = extraMacNets.map((n, i) => ({
      id: `emp-${i}`,
      admitted_sources: [{ client: "mac-bank" }, { network: n.id }],
    }));
    const extraMacAdm = new CompiledAdmissions(compileClients([commonMacBank]), {
      profiles: extraMacProfs,
      networks: extraMacNets,
    });
    const uniqueMacPieceSets = new Set<ReadonlySet<string>>();
    for (let i = 0; i < extraMacProfs.length; i++) {
      const pid = extraMacProfs[i]?.id ?? "";
      const rule = extraMacAdm.getRuleInfo(pid);
      expect(rule).not.toBeNull();
      expect(rule?.macPieces).toHaveLength(2);
      for (const piece of rule?.macPieces ?? []) uniqueMacPieceSets.add(piece);
      expect(extraMacAdm.check(pid, fleetMacs[0] ?? null, null).status).toBe("admitted");
      expect(extraMacAdm.check(pid, `02:ee:00:00:00:${i.toString(16).padStart(2, "0")}`, null).status).toBe("admitted");
    }
    expect(uniqueMacPieceSets.size).toBe(129);
    const totalRetainedMacPieceEntries = [...uniqueMacPieceSets].reduce((n, s) => n + s.size, 0);
    expect(totalRetainedMacPieceEntries).toBe(4096 + 128);
  });

  it("excludes completely shadowed enclosing ranges from missing-address fallback, including per-MAC and dual-stack coverage", () => {
    const macA = "02:00:00:00:00:20";
    const ctx = {
      profiles: [
        { id: "guest" },
        { id: "office" },
        { id: "deny", admitted_sources: [] },
      ] as ProfileDef[],
      networks: [{ id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true }] as NetworkDef[],
    };
    const clients: ClientDef[] = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "guest", position: 0 }),
      client("right", { source_ips: ["10.128.0.0/9"], profile: "guest", position: 1 }),
      client("site", { source_ips: ["10.0.0.0/8"], profile: "office", position: 2 }),
    ];
    const compiled = compileClients(clients);
    const adm = new CompiledAdmissions(compiled, ctx);
    // Every concrete IPv4/IPv6 address resolves to `guest` because left+right shadow 100% of site's /8.
    expect(evaluateAt(compiled, adm, null, null, "guest")).toMatchObject({ source: "default", profileId: "guest" });
    expect(evaluateAt(compiled, adm, macA, null, "guest")).toMatchObject({ source: "default", profileId: "guest" });

    // Addressless MAC draft inherits guaranteed `guest` and excludes unreachable `site` from fallthrough suppliers.
    const draft = client("new-mac", { macs: [macA], profile: null });
    const draftRes = evaluateClientDraft(draft, undefined, clients, [device(macA, { mac: macA, addresses: [] })], "guest", ctx);
    expect(draftRes.named[0]?.addresses[0]?.outcome).toMatchObject({ source: "default", profileId: "guest" });
    expect(draftRes.possibleRangeFallthrough.clients).toEqual(["left", "right"]);

    // Dual-stack: IPv6 /32 shadowed by two /33s also preserves guaranteed `guest`.
    const dualClients: ClientDef[] = [
      ...clients,
      client("v6-left", { source_ips: ["2001:db8::/33"], profile: "guest", position: 3 }),
      client("v6-right", { source_ips: ["2001:db8:8000::/33"], profile: "guest", position: 4 }),
      client("v6-site", { source_ips: ["2001:db8::/32"], profile: "office", position: 5 }),
    ];
    const dualCompiled = compileClients(dualClients);
    const dualAdm = new CompiledAdmissions(dualCompiled, ctx);
    expect(evaluateAt(dualCompiled, dualAdm, null, null, "guest")).toMatchObject({ source: "default", profileId: "guest" });

    // Per-MAC shadowing: `left` admits MAC `macA` (not IP) with `office-a`, `right` admits 10.128.0.0/9 with `office-a`,
    // and default is `office-a` (admitting `macA` + `10.128.0.0/9`): for `macA`, `site` (/8 -> guest) is 100% shadowed.
    const macShadowNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "office-src", name: "OfficeSrc", entries: [macA, "10.128.0.0/9"], system: false },
    ];
    const macShadowProfs: ProfileDef[] = [
      { id: "office-a", admitted_sources: [{ network: "office-src" }] },
      { id: "guest", admitted_sources: [{ network: "everyone" }] },
    ];
    const macShadowClients: ClientDef[] = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "office-a", position: 0 }),
      client("right", { source_ips: ["10.128.0.0/9"], profile: "office-a", position: 1 }),
      client("site", { source_ips: ["10.0.0.0/8"], profile: "guest", position: 2 }),
    ];
    const macShadowCompiled = compileClients(macShadowClients);
    const macShadowAdm = new CompiledAdmissions(macShadowCompiled, { profiles: macShadowProfs, networks: macShadowNets });
    expect(evaluateAt(macShadowCompiled, macShadowAdm, macA, null, "office-a")).toMatchObject({ source: "default", profileId: "office-a" });
    // Without `macA`, `left` denies 10.0.0.1 -> `site` (`guest`) IS reachable -> unknown("address").
    expect(evaluateAt(macShadowCompiled, macShadowAdm, null, null, "office-a")).toMatchObject({ source: "unknown", unknownCause: "address" });

    // Unknown-network variant: when `left`'s profile depends on unread networks, `site` (/8 -> office) stays potentially reachable.
    const unreadProfs: ProfileDef[] = [
      { id: "guest", admitted_sources: [{ network: "everyone" }] },
      { id: "guest-custom", admitted_sources: [{ network: "missing-net" }] },
      { id: "office", admitted_sources: [{ network: "everyone" }] },
    ];
    const unreadClients: ClientDef[] = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "guest-custom", position: 0 }),
      client("right", { source_ips: ["10.128.0.0/9"], profile: "guest", position: 1 }),
      client("site", { source_ips: ["10.0.0.0/8"], profile: "office", position: 2 }),
    ];
    const unreadCompiled = compileClients(unreadClients);
    const unreadAdm = new CompiledAdmissions(unreadCompiled, { profiles: unreadProfs, networks: undefined });
    expect(evaluateAt(unreadCompiled, unreadAdm, null, null, "guest")).toMatchObject({ source: "unknown", unknownCause: "address" });
  });

  it("handles deep 110-level IPv6 prefix chains, distinct-leaf suffixes, missing-address fleets, and shared small/unconfigured banks in bounded time and memory", () => {
    const makeMac = (i: number) =>
      `02:00:01:00:${((i >>> 8) & 0xff).toString(16).padStart(2, "0")}:${(i & 0xff).toString(16).padStart(2, "0")}`;

    // 1) 110-level IPv6 prefix chain with 4096 clients/MACs and 1000 retained /128 devices (empty leaf profile).
    const depth = 110;
    const count = 1000;
    const bank = Array.from({ length: 4096 }, (_, i) => makeMac(i));
    const nets: NetworkDef[] = Array.from({ length: depth }, (_, k) => ({
      id: `n${k}`,
      name: `n${k}`,
      entries: bank.filter((_, i) => i % depth === k),
      system: false,
    }));
    const chainProfs: ProfileDef[] = [
      { id: "none", admitted_sources: [] },
      { id: "base" },
      ...nets.map((n, k) => ({ id: `p${k}`, admitted_sources: [{ network: n.id }] })),
    ];
    const saved = client("draft", { source_ips: ["192.0.2.245/32"], profile: null, macs: [] });
    const draft = { ...saved, macs: bank };
    const layers = Array.from({ length: depth }, (_, k) =>
      client(`l${k}`, { source_ips: [`2001:db8::/${118 - k}`], profile: `p${k}` }),
    );
    const leaves = Array.from({ length: count }, (_, i) =>
      client(`leaf${i}`, { source_ips: [`2001:db8::${i.toString(16)}/128`], profile: "none" }),
    );
    const padding = Array.from({ length: 4096 - layers.length - leaves.length - 1 }, (_, i) =>
      client(`unused${i}`, { source_ips: [`172.20.${i >>> 8}.${i & 255}`], profile: null }),
    );
    const chainClients = [...layers, ...leaves, ...padding, saved];
    const chainDevices = leaves.map((c) => device(c.name ?? "", { mac: null, addresses: [c.source_ips?.[0]?.split("/")[0] ?? ""], client: c.name ?? "" }));
    const chainOut = evaluateClientDraft(draft, saved, chainClients, chainDevices, "base", { profiles: chainProfs, networks: nets });
    expect(chainOut.unknown).toHaveLength(count);

    // 2) Distinct non-empty leaf profiles sitting above the same 110-level shared IPv6 suffix.
    const distinctLeafCount = 200;
    const leafNets: NetworkDef[] = Array.from({ length: distinctLeafCount }, (_, i) => ({
      id: `ln${i}`,
      name: `ln${i}`,
      entries: [bank[i] ?? makeMac(i)],
      system: false,
    }));
    const distinctProfs: ProfileDef[] = [
      ...chainProfs,
      ...leafNets.map((n, i) => ({ id: `lp${i}`, admitted_sources: [{ network: n.id }] })),
    ];
    const distinctLeaves = Array.from({ length: distinctLeafCount }, (_, i) =>
      client(`dleaf${i}`, { source_ips: [`2001:db8::${i.toString(16)}/128`], profile: `lp${i}` }),
    );
    const distinctDevices = distinctLeaves.map((c) =>
      device(c.name ?? "", { mac: null, addresses: [c.source_ips?.[0]?.split("/")[0] ?? ""], client: c.name ?? "" }),
    );
    const distinctOut = evaluateClientDraft(
      draft,
      saved,
      [...layers, ...distinctLeaves, saved],
      distinctDevices,
      "base",
      { profiles: distinctProfs, networks: [...nets, ...leafNets] },
    );
    expect(distinctOut.unknown).toHaveLength(distinctLeafCount);

    // 3) Missing-address fleet: 4094 /32 clients sharing one 4096-MAC profile + 1000 addressless devices.
    const members = client("owner", { macs: bank, profile: null });
    const homes = Array.from({ length: 4094 }, (_, i) =>
      client(`r${i}`, { source_ips: [`10.${i >>> 8}.${i & 255}.1/32`], profile: "shared" }),
    );
    const editSaved = client("edit", { source_ips: ["192.0.2.12"], profile: "base" });
    const editNext = { ...editSaved, source_ips: ["192.0.2.13"] };
    const missingDevices = Array.from({ length: 1000 }, (_, i) => device(`r${i}`, { mac: null, addresses: [], client: `r${i}` }));
    const missingOut = evaluateClientDraft(editNext, editSaved, [members, ...homes, editSaved], missingDevices, "base", {
      profiles: [{ id: "shared", admitted_sources: [{ client: "owner" }] }, { id: "base" }],
      networks: [],
    });
    expect(missingOut.unknown).toHaveLength(0);

    // 4) Real-caller sharing: 64 small shared banks (32 IPs + 32 MACs each) + 128 per-profile extras
    //    coalesce the 64 shared banks once so retained slots equal 2048 + 128 = 2176 (not 262,272).
    const commonBanks = Array.from({ length: 64 }, (_, k) =>
      client(`bank${k}`, {
        source_ips: Array.from({ length: 32 }, (_, j) => `172.16.${k}.${j * 2}`),
        macs: Array.from({ length: 32 }, (_, j) => makeMac(k * 32 + j)),
        profile: null,
      }),
    );
    const extras = Array.from({ length: 128 }, (_, k) =>
      client(`extra${k}`, { source_ips: [`192.0.2.${k}`], macs: [makeMac(2048 + k)], profile: null }),
    );
    const sharedProfs: ProfileDef[] = extras.map((c, i) => ({
      id: `sp${i}`,
      admitted_sources: [...commonBanks, c].map((x) => ({ client: x.name ?? "" })),
    }));
    const sharedRanges = sharedProfs.map((pr, i) =>
      client(`lan${i}`, { source_ips: [`10.0.${i}.0/24`], profile: pr.id }),
    );
    const retainedIpPieces = new Set<readonly unknown[]>();
    const retainedMacPieces = new Set<ReadonlySet<string>>();
    const origGetRuleInfo = CompiledAdmissions.prototype.getRuleInfo;
    CompiledAdmissions.prototype.getRuleInfo = function (pid: string) {
      const r = origGetRuleInfo.call(this, pid);
      if (r) {
        for (const piece of r.v4Pieces) retainedIpPieces.add(piece);
        for (const piece of r.macPieces) retainedMacPieces.add(piece);
      }
      return r;
    };
    try {
      evaluateClientDraft(client("own", { macs: [makeMac(8000)], profile: null }), undefined, [...commonBanks, ...extras, ...sharedRanges], [], null, {
        profiles: sharedProfs,
        networks: [],
      });
    } finally {
      CompiledAdmissions.prototype.getRuleInfo = origGetRuleInfo;
    }
    expect([...retainedIpPieces].reduce((sum, s) => sum + s.length, 0)).toBe(2048 + 128);
    expect([...retainedMacPieces].reduce((sum, s) => sum + s.size, 0)).toBe(2048 + 128);

    // 5) Multi-piece unconfigured-MAC fallthrough shares the common network's unconfigured subset
    //    across all 129 profiles (257 retained entries, zero flattened getUnconfiguredMacs calls).
    const sharedUnconfNet: NetworkDef = {
      id: "net-common",
      name: "net-common",
      entries: Array.from({ length: 128 }, (_, j) => makeMac(j)),
      system: false,
    };
    const extraUnconfNets: NetworkDef[] = [
      ...Array.from({ length: 128 }, (_, i) => ({ id: `different${i}`, name: `different${i}`, entries: [makeMac(256 + i)], system: false })),
      { id: "root-extra", name: "root-extra", entries: [makeMac(900)], system: false },
    ];
    const mixedProfs: ProfileDef[] = extraUnconfNets.map((z) => ({
      id: z.id,
      admitted_sources: [{ network: "net-common" }, { network: z.id }],
    }));
    const unconfClients: ClientDef[] = [
      client("root", { source_ips: ["10.0.0.0/8"], profile: "root-extra" }),
      ...extraUnconfNets.slice(0, -1).map((z, i) => client(`site${i}`, { source_ips: [`10.${i}.0.0/16`], profile: z.id })),
    ];
    const flattenedCalls = new Set<ReadonlySet<string>>();
    const pieceSets = new Set<ReadonlySet<string>>();
    const origGetUnconf = CompiledAdmissions.prototype.getUnconfiguredMacs;
    const origGetUnconfPieces = CompiledAdmissions.prototype.getUnconfiguredMacPieces;
    CompiledAdmissions.prototype.getUnconfiguredMacs = function (r) {
      const s = origGetUnconf.call(this, r);
      flattenedCalls.add(s);
      return s;
    };
    CompiledAdmissions.prototype.getUnconfiguredMacPieces = function (r) {
      const pieces = origGetUnconfPieces.call(this, r);
      for (const piece of pieces) pieceSets.add(piece);
      return pieces;
    };
    try {
      const res = evaluateClientDraft(
        client("range-draft", { source_ips: Array.from({ length: 128 }, (_, i) => `10.${i}.2.3/32`), profile: null }),
        undefined,
        unconfClients,
        [],
        null,
        { profiles: mixedProfs, networks: [sharedUnconfNet, ...extraUnconfNets] },
      );
      expect(res.possibleRangeFallthrough.clients).toHaveLength(129);
    } finally {
      CompiledAdmissions.prototype.getUnconfiguredMacs = origGetUnconf;
      CompiledAdmissions.prototype.getUnconfiguredMacPieces = origGetUnconfPieces;
    }
    expect(flattenedCalls.size).toBe(0);
    expect([...pieceSets].reduce((sum, s) => sum + s.size, 0)).toBe(128 + 129);
  });

  it("computes actual draft naming vs profile reachability across split coverage, gaps, fallthrough, ties, alternate families, and admission", () => {
    const macA = "02:00:00:00:00:aa";
    const macU = "02:00:00:00:00:bb";
    const nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "only-v4-8", name: "OnlyV4_8", entries: ["10.0.0.0/8"], system: false },
      { id: "only-10-0-10", name: "Only10_0_10", entries: ["10.0.0.0/10"], system: false },
      { id: "only-mac-a", name: "OnlyMacA", entries: [macA], system: false },
      { id: "only-mac-u", name: "OnlyMacU", entries: [macU], system: false },
    ];
    const profs: ProfileDef[] = [
      { id: "default" },
      { id: "p1" },
      { id: "deny", admitted_sources: [] },
      { id: "v4-8-only", admitted_sources: [{ network: "only-v4-8" }] },
      { id: "quarter", admitted_sources: [{ network: "only-10-0-10" }] },
      { id: "mac-a", admitted_sources: [{ network: "only-mac-a" }] },
      { id: "mac-u", admitted_sources: [{ network: "only-mac-u" }] },
      { id: "unread-net", admitted_sources: [{ network: "missing-net" }] },
    ];
    const ctx = { profiles: profs, networks: nets };

    // 1) /8 -> p1 completely covered by two /9 clients admitting everyone: neither naming nor profile is reachable.
    const twoNines = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "default", position: 0 }),
      client("right", { source_ips: ["10.128.0.0/9"], profile: "default", position: 1 }),
    ];
    const draft8 = client("broad", { source_ips: ["10.0.0.0/8"], profile: "p1" });
    const resTwoNines = evaluateClientDraft(draft8, undefined, twoNines, [], "default", ctx);
    expect(resTwoNines.permanentlyShadowed).toBe(false);
    expect(resTwoNines.reachability).toEqual({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });
    // Edge-selector equivalence: sample IPs across both halves never name or get `p1` from `broad`.
    const cTwo = compileClients([...twoNines, draft8]);
    const aTwo = new CompiledAdmissions(cTwo, ctx);
    for (const ip of ["10.0.0.1", "10.127.255.254", "10.128.0.1", "10.255.255.254"]) {
      const out = evaluateAt(cTwo, aTwo, null, parseIp(ip), "default");
      expect(out.naming?.entry.name).not.toBe("broad");
      expect(out.profileClient?.entry.name).not.toBe("broad");
    }

    // 2) Split coverage by several more-specific entries (/9 + two /10s): also unreachable for both naming and profile.
    const splitThree = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "default", position: 0 }),
      client("q2", { source_ips: ["10.128.0.0/10"], profile: "default", position: 1 }),
      client("q3", { source_ips: ["10.192.0.0/10"], profile: "default", position: 2 }),
    ];
    expect(evaluateClientDraft(draft8, undefined, splitThree, [], "default", ctx).reachability).toMatchObject({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });

    // 3) Genuinely reachable gap (/9 + /10 leaving 10.192.0.0/10 uncovered): both naming and profile are reachable.
    const withGap = splitThree.slice(0, 2);
    expect(evaluateClientDraft(draft8, undefined, withGap, [], "default", ctx).reachability).toMatchObject({
      canName: true,
      profile: "reachable",
      allOwnedRangesCoveredForNaming: false,
      profileOnlyByFallthrough: false,
    });
    const cGap = compileClients([...withGap, draft8]);
    const aGap = new CompiledAdmissions(cGap, ctx);
    expect(evaluateAt(cGap, aGap, null, parseIp("10.192.0.1"), "default")).toMatchObject({
      naming: { entry: { name: "broad" } },
      profileId: "p1",
      profileClient: { entry: { name: "broad" } },
    });

    // 4) Narrower fallthrough control (left /9 is names-only or denies all, right /9 admits everyone):
    //    cannot name devices directly, yet `p1` IS reachable by fallthrough.
    for (const leftProfile of [null, "deny", "quarter", "mac-a"] as const) {
      const fallthroughClients = [
        client("left", { source_ips: ["10.0.0.0/9"], profile: leftProfile, position: 0 }),
        client("right", { source_ips: ["10.128.0.0/9"], profile: "default", position: 1 }),
      ];
      const resFt = evaluateClientDraft(draft8, undefined, fallthroughClients, [], "default", ctx);
      expect(resFt.reachability).toEqual({
        canName: false,
        profile: "reachable",
        allOwnedRangesCoveredForNaming: true,
        profileOnlyByFallthrough: true,
      });
      const cFt = compileClients([...fallthroughClients, draft8]);
      const aFt = new CompiledAdmissions(cFt, ctx);
      const witnessIp = leftProfile === "quarter" ? "10.64.0.1" : "10.0.0.1";
      expect(evaluateAt(cFt, aFt, null, parseIp(witnessIp), "default")).toMatchObject({
        naming: { entry: { name: "left" } },
        profileId: "p1",
        profileClient: { entry: { name: "broad" } },
      });
    }

    // 5) Same-prefix tie: earlier names-only /8 owns the canonical prefix permanently.
    const sameTie = [client("first-8", { source_ips: ["10.0.0.0/8"], profile: null, position: 0 })];
    const resTie = evaluateClientDraft(draft8, undefined, sameTie, [], "default", ctx);
    expect(resTie.permanentlyShadowed).toBe(true);
    expect(resTie.reachability).toMatchObject({ canName: false, profile: "unreachable" });

    // 6) Alternate family: IPv4 /8 covered by two /9s + uncovered IPv6 /32.
    const dualDraft = client("dual-broad", { source_ips: ["10.0.0.0/8", "2001:db8::/32"], profile: "p1" });
    expect(evaluateClientDraft(dualDraft, undefined, twoNines, [], "default", ctx).reachability).toMatchObject({
      canName: true,
      profile: "reachable",
      allOwnedRangesCoveredForNaming: false,
      profileOnlyByFallthrough: false,
    });
    // When the draft profile admits ONLY IPv4 10.0.0.0/8 (covered by two /9s), IPv6 /32 can be named
    // while the profile itself is unreachable!
    const dualV4OnlyDraft = { ...dualDraft, profile: "v4-8-only" };
    expect(evaluateClientDraft(dualV4OnlyDraft, undefined, twoNines, [], "default", ctx).reachability).toMatchObject({
      canName: true,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: false,
      profileOnlyByFallthrough: false,
    });

    // 7) MAC-restricted draft profile on a range: unreachable when the only admitted MAC is owned by an
    //    entry admitting everyone; reachable when an unconfigured MAC can reach the range.
    const ownerA = client("owner-a", { macs: [macA], profile: "default", position: 0 });
    expect(
      evaluateClientDraft(client("range-mac-a", { source_ips: ["10.0.0.0/8"], profile: "mac-a" }), undefined, [ownerA], [], null, ctx).reachability,
    ).toMatchObject({ canName: true, profile: "unreachable" });
    expect(
      evaluateClientDraft(client("range-mac-u", { source_ips: ["10.0.0.0/8"], profile: "mac-u" }), undefined, [ownerA], [], null, ctx).reachability,
    ).toMatchObject({ canName: true, profile: "reachable" });
    // Unreachable when the narrower /9 child already admits that same MAC `macU` while the other /9 admits everyone.
    expect(
      evaluateClientDraft(
        client("range-mac-u-blocked", { source_ips: ["10.0.0.0/8"], profile: "mac-u" }),
        undefined,
        [
          client("left", { source_ips: ["10.0.0.0/9"], profile: "mac-u", position: 0 }),
          client("right", { source_ips: ["10.128.0.0/9"], profile: "default", position: 1 }),
        ],
        [],
        null,
        ctx,
      ).reachability,
    ).toMatchObject({ canName: false, profile: "unreachable" });

    // 8) Unread networks on a covering narrower /9 keep profile reachability explicitly unknown rather than unreachable.
    const unreadNine = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "unread-net", position: 0 }),
      client("right", { source_ips: ["10.128.0.0/9"], profile: "default", position: 1 }),
    ];
    expect(
      evaluateClientDraft(draft8, undefined, unreadNine, [], "default", { profiles: profs, networks: undefined }).reachability,
    ).toMatchObject({ canName: false, profile: "unknown", profileUnknownCause: "networks" });

    // 9) Alternating halves of 1,024 host addresses (512 admitting all + 512 sharing a 4,096-MAC admission set):
    //    must stay fast (no quadratic per-MAC one-by-one interval subtraction) for both shared and separate MAC profiles,
    //    and accurately detect a reachable control gap.
    const bigMacs = Array.from({ length: 4096 }, (_, i) =>
      `02:00:02:00:${((i >>> 8) & 0xff).toString(16).padStart(2, "0")}:${(i & 0xff).toString(16).padStart(2, "0")}`,
    );
    const evenHosts: string[] = [];
    const oddHosts: string[] = [];
    for (let i = 0; i < 1024; i++) {
      const host = `10.10.${i >>> 8}.${i & 255}/32`;
      if ((i & 1) === 0) evenHosts.push(host);
      else oddHosts.push(host);
    }
    const altNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "mac-bank-a", name: "MacBankA", entries: bigMacs, system: false },
      { id: "mac-bank-b", name: "MacBankB", entries: [...bigMacs], system: false },
      { id: "mac-bank-short", name: "MacBankShort", entries: bigMacs.slice(0, 4095), system: false },
    ];
    const altProfs: ProfileDef[] = [
      { id: "default" },
      { id: "shared-macs", admitted_sources: [{ network: "mac-bank-a" }] },
      { id: "copy-macs", admitted_sources: [{ network: "mac-bank-b" }] },
      { id: "short-macs", admitted_sources: [{ network: "mac-bank-short" }] },
    ];
    const draft1024 = client("broad-22", { source_ips: ["10.10.0.0/22"], profile: "shared-macs" });
    const altSharedClients = [
      client("evens", { source_ips: evenHosts, profile: "default", position: 0 }),
      client("odds", { source_ips: oddHosts, profile: "shared-macs", position: 1 }),
    ];
    const resAltShared = evaluateClientDraft(draft1024, undefined, altSharedClients, [], "default", {
      profiles: altProfs,
      networks: altNets,
    });
    expect(resAltShared.reachability).toEqual({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });

    // Separate profile referencing a separate network with the same 4,096 MACs (no shared Set reference):
    const altCopyClients = [
      client("evens", { source_ips: evenHosts, profile: "default", position: 0 }),
      client("odds", { source_ips: oddHosts, profile: "copy-macs", position: 1 }),
    ];
    const resAltCopy = evaluateClientDraft(draft1024, undefined, altCopyClients, [], "default", {
      profiles: altProfs,
      networks: altNets,
    });
    expect(resAltCopy.reachability).toEqual({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });

    // Control: child admits 4,095 of the 4,096 MACs -> the 4,096th MAC reaches `broad-22` by fallthrough!
    const altControlClients = [
      client("evens", { source_ips: evenHosts, profile: "default", position: 0 }),
      client("odds", { source_ips: oddHosts, profile: "short-macs", position: 1 }),
    ];
    const resAltCtrl = evaluateClientDraft(draft1024, undefined, altControlClients, [], "default", {
      profiles: altProfs,
      networks: altNets,
    });
    expect(resAltCtrl.reachability).toEqual({
      canName: false,
      profile: "reachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: true,
    });
    const cCtrl = compileClients([...altControlClients, draft1024]);
    const aCtrl = new CompiledAdmissions(cCtrl, { profiles: altProfs, networks: altNets });
    expect(evaluateAt(cCtrl, aCtrl, bigMacs[4095] ?? null, parseIp("10.10.0.1"), "default")).toMatchObject({
      naming: { entry: { name: "odds" } },
      profileId: "shared-macs",
      profileClient: { entry: { name: "broad-22" } },
    });
  });

  it("proves correlated identical/subsuming unread-network shadowing unreachable while preserving different-admission, gap, and tie controls", () => {
    const unreadProfs: ProfileDef[] = [
      { id: "office", admitted_sources: [{ network: "office" }] },
      { id: "office-copy", admitted_sources: [{ network: "office" }] },
      { id: "office-sup", admitted_sources: [{ network: "office" }, { network: "corp" }] },
      { id: "other-unread", admitted_sources: [{ network: "other" }] },
    ];
    const draft8 = client("broad-office", { source_ips: ["10.0.0.0/8"], profile: "office" });
    const seenInLeft = device("left", { mac: null, addresses: ["10.0.0.5"], client: "left" });

    // 1) Two /9 -> office covering /8 -> office with unread network `office`: proven unreachable, seen device shadowed (not unknown).
    const sameIdHalves = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "office", position: 0 }),
      client("right", { source_ips: ["10.128.0.0/9"], profile: "office", position: 1 }),
    ];
    const sameRes = evaluateClientDraft(draft8, undefined, sameIdHalves, [seenInLeft], null, {
      profiles: unreadProfs,
      networks: undefined,
    });
    expect(sameRes.reachability).toEqual({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });
    expect(sameRes.unknown).toHaveLength(0);
    expect(sameRes.shadowed).toHaveLength(1);
    expect(sameRes.shadowed[0]?.addresses[0]?.reason).toBe("more_specific_range");

    // 2) Distinct profile IDs with identical or superset unread `admitted_sources` also prove /8 unreachable.
    const subsumingHalves = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "office-copy", position: 0 }),
      client("right", { source_ips: ["10.128.0.0/9"], profile: "office-sup", position: 1 }),
    ];
    expect(
      evaluateClientDraft(draft8, undefined, subsumingHalves, [], null, {
        profiles: unreadProfs,
        networks: undefined,
      }).reachability,
    ).toEqual({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });

    // 3) Control: genuinely different unread admission on one /9 stays unknown, and seen device stays unknown.
    const diffHalves = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "other-unread", position: 0 }),
      client("right", { source_ips: ["10.128.0.0/9"], profile: "office", position: 1 }),
    ];
    const diffRes = evaluateClientDraft(draft8, undefined, diffHalves, [seenInLeft], null, {
      profiles: unreadProfs,
      networks: undefined,
    });
    expect(diffRes.reachability).toMatchObject({
      canName: false,
      profile: "unknown",
      profileUnknownCause: "networks",
    });
    expect(diffRes.unknown).toHaveLength(1);

    // 4) Control: incomplete coverage (gap 10.192.0.0/10) stays reachable for naming and unknown for profile.
    const gapClients = [
      client("left", { source_ips: ["10.0.0.0/9"], profile: "office", position: 0 }),
      client("quarter", { source_ips: ["10.128.0.0/10"], profile: "office", position: 1 }),
    ];
    expect(
      evaluateClientDraft(draft8, undefined, gapClients, [], null, {
        profiles: unreadProfs,
        networks: undefined,
      }).reachability,
    ).toMatchObject({
      canName: true,
      profile: "unknown",
      profileUnknownCause: "networks",
    });

    // 5) Control: same-prefix tie is permanently shadowed and unreachable even with unread networks.
    const tieClients = [client("first", { source_ips: ["10.0.0.0/8"], profile: null, position: 0 })];
    const tieRes = evaluateClientDraft(draft8, undefined, tieClients, [], null, {
      profiles: unreadProfs,
      networks: undefined,
    });
    expect(tieRes.permanentlyShadowed).toBe(true);
    expect(tieRes.reachability).toMatchObject({ canName: false, profile: "unreachable" });

    // 6) Control: unread `/profiles` still proves same-profile-ID full coverage unreachable, while differing ID stays unknown.
    expect(
      evaluateClientDraft(draft8, undefined, sameIdHalves, [], null, {
        profiles: undefined,
        networks: undefined,
      }).reachability,
    ).toMatchObject({ canName: false, profile: "unreachable" });
    expect(
      evaluateClientDraft(draft8, undefined, diffHalves, [], null, {
        profiles: undefined,
        networks: undefined,
      }).reachability,
    ).toMatchObject({ canName: false, profile: "unknown", profileUnknownCause: "profiles" });

    // 7) IPv6 identical-admission unread-network shadowing (/32 covered by two /33 -> office).
    const draftV6 = client("broad-v6", { source_ips: ["2001:db8::/32"], profile: "office" });
    const v6Halves = [
      client("v6-lo", { source_ips: ["2001:db8::/33"], profile: "office", position: 0 }),
      client("v6-hi", { source_ips: ["2001:db8:8000::/33"], profile: "office", position: 1 }),
    ];
    expect(
      evaluateClientDraft(draftV6, undefined, v6Halves, [], null, {
        profiles: unreadProfs,
        networks: undefined,
      }).reachability,
    ).toEqual({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });
  });

  it("accounts for combined prefix-path unread admissions (/9 A + /10 B covering /8 A∨B) in selection and reachability with negative controls", () => {
    const profs: ProfileDef[] = [
      { id: "only-a", admitted_sources: [{ network: "net-a" }] },
      { id: "only-b", admitted_sources: [{ network: "net-b" }] },
      { id: "only-c", admitted_sources: [{ network: "net-c" }] },
      { id: "ab", admitted_sources: [{ network: "net-a" }, { network: "net-b" }] },
      { id: "ab-pin", admitted_sources: [{ network: "net-a" }, { network: "net-b" }, { client: "pin" }] },
      { id: "ab-mac", admitted_sources: [{ network: "net-a" }, { network: "net-b" }, { client: "mac-src" }] },
    ];
    const twoNinesA = [
      client("a0", { source_ips: ["10.0.0.0/9"], profile: "only-a", position: 0 }),
      client("a1", { source_ips: ["10.128.0.0/9"], profile: "only-a", position: 1 }),
    ];
    const fourTensB = [
      client("b0", { source_ips: ["10.0.0.0/10"], profile: "only-b", position: 2 }),
      client("b1", { source_ips: ["10.64.0.0/10"], profile: "only-b", position: 3 }),
      client("b2", { source_ips: ["10.128.0.0/10"], profile: "only-b", position: 4 }),
      client("b3", { source_ips: ["10.192.0.0/10"], profile: "only-b", position: 5 }),
    ];
    const draft8AB = client("wide8", { source_ips: ["10.0.0.0/8"], profile: "ab" });
    const seenQ0 = device("b0", { mac: null, addresses: ["10.0.0.5"], client: "b0" });
    const seenQ3 = device("a1", { mac: null, addresses: ["10.192.0.5"], client: "a1" });
    const ctxUnread = { profiles: profs, networks: undefined };

    // 1) Full combined coverage: two /9 -> A + four /10 -> B cover /8 -> A ∨ B.
    const fullClients = [...twoNinesA, ...fourTensB];
    const fullRes = evaluateClientDraft(draft8AB, undefined, fullClients, [seenQ0], null, ctxUnread);
    expect(fullRes.reachability).toEqual({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });
    expect(fullRes.unknown).toHaveLength(0);
    expect(fullRes.shadowed).toHaveLength(1);
    expect(fullRes.shadowed[0]?.addresses[0]?.reason).toBe("more_specific_range");

    // Deleting a saved /8 -> ab or changing default null -> ab also recognizes combined prefix shadowing.
    const savedWide8 = { ...draft8AB, position: 6 };
    expect(evaluateEntryChange(savedWide8, null, [...fullClients, savedWide8], [seenQ0], null, ctxUnread)).toHaveLength(0);
    const defImpact = evaluateDefaultChange(null, "ab", fullClients, [seenQ0], ctxUnread);
    expect(defImpact.changed).toHaveLength(0);
    expect(defImpact.unknown).toHaveLength(0);

    // 2) Negative control: missing one /10 child (10.192.0.0/10) leaves B uncovered there -> draft and seen device there stay unknown.
    const missingChildRes = evaluateClientDraft(
      draft8AB,
      undefined,
      [...twoNinesA, ...fourTensB.slice(0, 3)],
      [seenQ0, seenQ3],
      null,
      ctxUnread,
    );
    expect(missingChildRes.reachability).toMatchObject({ canName: false, profile: "unknown", profileUnknownCause: "networks" });
    expect(missingChildRes.unknown.map((x) => x.device.key)).toEqual(["a1"]);
    expect(missingChildRes.shadowed.map((x) => x.device.key)).toEqual(["b0"]);

    // 3) Negative control: different unknown ref (`b3` admits C instead of B) keeps draft and device at 10.192.0.5 unknown.
    const diffRefClients = [...twoNinesA, ...fourTensB.slice(0, 3), { ...fourTensB[3]!, profile: "only-c" }];
    const diffRefRes = evaluateClientDraft(draft8AB, undefined, diffRefClients, [seenQ3], null, ctxUnread);
    expect(diffRefRes.reachability).toMatchObject({ canName: false, profile: "unknown", profileUnknownCause: "networks" });
    expect(diffRefRes.unknown).toHaveLength(1);

    // 4) Negative control: eligible known sources (known IP inside /8, known MAC in profile, or owned MAC on draft).
    const pinClient = client("pin", { source_ips: ["10.0.0.5/32"], profile: null, position: 6 });
    const seenPin = device("pin", { mac: null, addresses: ["10.0.0.5"], client: "pin" });
    const seenQ1 = device("b1", { mac: null, addresses: ["10.64.0.5"], client: "b1" });
    const pinRes = evaluateClientDraft(
      { ...draft8AB, profile: "ab-pin" },
      undefined,
      [...fullClients, pinClient],
      [seenPin, seenQ1],
      null,
      ctxUnread,
    );
    expect(pinRes.reachability).toMatchObject({ canName: false, profile: "unknown", profileUnknownCause: "networks" });
    expect(pinRes.unknown.map((x) => x.device.key)).toEqual(["pin"]);
    expect(pinRes.shadowed.map((x) => x.device.key)).toEqual(["b1"]);

    const macSrc = client("mac-src", { macs: ["02:00:00:00:00:aa"], profile: null, position: 6 });
    expect(
      evaluateClientDraft({ ...draft8AB, profile: "ab-mac" }, undefined, [...fullClients, macSrc], [], null, ctxUnread).reachability,
    ).toMatchObject({ canName: false, profile: "unknown", profileUnknownCause: "networks" });

    expect(
      evaluateClientDraft({ ...draft8AB, macs: ["02:00:00:00:00:bb"] }, undefined, fullClients, [], null, ctxUnread).reachability,
    ).toMatchObject({ canName: true, profile: "unknown", profileUnknownCause: "networks" });

    // 5) IPv6 combined coverage (/32 -> ab covered by two /33 -> A and four /34 -> B) and missing /34 control.
    const v6Clients = [
      client("v6-a0", { source_ips: ["2001:db8::/33"], profile: "only-a", position: 0 }),
      client("v6-a1", { source_ips: ["2001:db8:8000::/33"], profile: "only-a", position: 1 }),
      client("v6-b0", { source_ips: ["2001:db8::/34"], profile: "only-b", position: 2 }),
      client("v6-b1", { source_ips: ["2001:db8:4000::/34"], profile: "only-b", position: 3 }),
      client("v6-b2", { source_ips: ["2001:db8:8000::/34"], profile: "only-b", position: 4 }),
      client("v6-b3", { source_ips: ["2001:db8:c000::/34"], profile: "only-b", position: 5 }),
    ];
    const draftV6 = client("wide-v6", { source_ips: ["2001:db8::/32"], profile: "ab" });
    const seenV6 = device("v6-b0", { mac: null, addresses: ["2001:db8::1"], client: "v6-b0" });
    const v6FullRes = evaluateClientDraft(draftV6, undefined, v6Clients, [seenV6], null, ctxUnread);
    expect(v6FullRes.reachability).toEqual({
      canName: false,
      profile: "unreachable",
      allOwnedRangesCoveredForNaming: true,
      profileOnlyByFallthrough: false,
    });
    expect(v6FullRes.unknown).toHaveLength(0);
    expect(v6FullRes.shadowed).toHaveLength(1);

    const v6GapRes = evaluateClientDraft(
      draftV6,
      undefined,
      v6Clients.slice(0, 5),
      [device("v6-a1", { mac: null, addresses: ["2001:db8:c000::1"], client: "v6-a1" })],
      null,
      ctxUnread,
    );
    expect(v6GapRes.reachability).toMatchObject({ canName: false, profile: "unknown", profileUnknownCause: "networks" });
    expect(v6GapRes.unknown).toHaveLength(1);
  });

  it("shares equivalent leaf prefix paths in evaluateDefaultChange across 1,000 devices x 100 nested IPv6 prefixes without conflating distinct MACs or partial IP splits", () => {
    const clients: ClientDef[] = [];
    const profiles: ProfileDef[] = [
      { id: "default", admitted_sources: [{ network: "everyone" }] },
      { id: "target-ab", admitted_sources: [{ network: "net-0" }, { network: "net-1" }] },
    ];
    const networks: NetworkDef[] = [{ id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true }];
    for (let i = 0; i < 100; i++) {
      const netId = `net-${i}`;
      networks.push({ id: netId, name: netId, entries: [`02:ff:00:00:00:${i.toString(16).padStart(2, "0")}`], system: false });
      profiles.push({ id: `p-${i}`, admitted_sources: [{ network: netId }] });
      clients.push(client(`v6-${i}`, { source_ips: [`2001:db8::/${18 + i}`], profile: `p-${i}`, position: i }));
    }
    const fleetDevices = Array.from({ length: 1000 }, (_, i) =>
      device(`rdev-${i}`, { mac: null, addresses: [`2001:db8::${(i + 1).toString(16)}`], client: "v6-99" }),
    );

    // 1) Loaded unconfigured-MAC 100-level nested IPv6 chain + 1,000 range-named seen devices:
    const resLoaded = evaluateDefaultChange(null, "target-ab", clients, fleetDevices, { profiles, networks });
    expect(resLoaded.changed).toHaveLength(0);
    expect(resLoaded.unknown).toHaveLength(0);

    // 2) Unread networks on the same 100-level nested IPv6 chain + 1,000 devices:
    const resUnread = evaluateDefaultChange(null, "target-ab", clients, fleetDevices, { profiles, networks: undefined });
    expect(resUnread.changed).toHaveLength(0);
    expect(resUnread.unknown).toHaveLength(0);

    // 3) Small control: distinct MACs and partial-IP predicate inside the same leaf are never conflated.
    const specialMac = "02:aa:bb:cc:dd:77";
    const otherMac = "02:aa:bb:cc:dd:78";
    const smallNets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "host-1", name: "Host1", entries: ["2001:db8::1/128"], system: false },
      { id: "mac-s", name: "MacS", entries: [specialMac], system: false },
    ];
    const smallProfs: ProfileDef[] = [
      { id: "default" },
      { id: "only-h1", admitted_sources: [{ network: "host-1" }] },
      { id: "only-ms", admitted_sources: [{ network: "mac-s" }] },
    ];
    const smallClients = [
      client("leaf64", { source_ips: ["2001:db8::/64"], profile: "only-h1", position: 0 }),
      client("mac-c", { macs: [specialMac], profile: "only-ms", position: 1 }),
    ];
    const smallDevices = [
      device("2001:db8::1", { mac: null, addresses: ["2001:db8::1"] }), // stops at leaf64
      device("2001:db8::2", { mac: null, addresses: ["2001:db8::2"] }), // falls through to default
      device(specialMac, { mac: specialMac, addresses: ["2001:db8::2"] }), // stops at mac-c
      device(otherMac, { mac: otherMac, addresses: ["2001:db8::2"] }), // falls through to default
    ];
    const smallRes = evaluateDefaultChange(null, "default", smallClients, smallDevices, { profiles: smallProfs, networks: smallNets });
    expect(smallRes.changed.map((x) => x.device.key)).toEqual(["2001:db8::2", otherMac]);
    expect(smallRes.unknown).toHaveLength(0);
  });

  it("excludes impossible wide /29 (/125) suppliers on MAC-only profileless drafts when combined /30+/31 (/126+/127) children intercept A and B", () => {
    const profs: ProfileDef[] = [
      { id: "only-a", admitted_sources: [{ network: "net-a" }] },
      { id: "only-b", admitted_sources: [{ network: "net-b" }] },
      { id: "ab", admitted_sources: [{ network: "net-a" }, { network: "net-b" }] },
    ];
    const draftMac = "02:aa:bb:cc:dd:01";
    const macDraft = client("mac-only", { macs: [draftMac], source_ips: [], profile: null });

    // IPv4: /29 (A∨B) covered by two /30 (A) and four /31 (B)
    const v4Clients = [
      client("wide29", { source_ips: ["10.0.0.0/29"], profile: "ab", position: 0 }),
      client("a0", { source_ips: ["10.0.0.0/30"], profile: "only-a", position: 1 }),
      client("a1", { source_ips: ["10.0.0.4/30"], profile: "only-a", position: 2 }),
      client("b0", { source_ips: ["10.0.0.0/31"], profile: "only-b", position: 3 }),
      client("b1", { source_ips: ["10.0.0.2/31"], profile: "only-b", position: 4 }),
      client("b2", { source_ips: ["10.0.0.4/31"], profile: "only-b", position: 5 }),
      client("b3", { source_ips: ["10.0.0.6/31"], profile: "only-b", position: 6 }),
    ];
    const unreadFull = evaluateClientDraft(macDraft, undefined, v4Clients, [], null, { profiles: profs, networks: undefined });
    expect(unreadFull.possibleRangeFallthrough.clients).not.toContain("wide29");
    expect(unreadFull.possibleRangeFallthrough.clients).toEqual(["a0", "a1", "b0", "b1", "b2", "b3"]);

    // Gap control (one /31 removed): wide29 becomes reachable on 10.0.0.6/31
    const unreadGap = evaluateClientDraft(macDraft, undefined, v4Clients.slice(0, 6), [], null, { profiles: profs, networks: undefined });
    expect(unreadGap.possibleRangeFallthrough.clients).toContain("wide29");

    // Loaded controls: complete coverage excludes wide29; gap admitting 10.0.0.6/31 includes wide29
    const loadedFull = evaluateClientDraft(macDraft, undefined, v4Clients, [], null, {
      profiles: profs,
      networks: [
        { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
        { id: "net-a", name: "A", entries: [draftMac], system: false },
        { id: "net-b", name: "B", entries: ["10.0.0.0/29"], system: false },
      ],
    });
    expect(loadedFull.possibleRangeFallthrough.clients).not.toContain("wide29");
    const loadedGap = evaluateClientDraft(macDraft, undefined, v4Clients.slice(0, 6), [], null, {
      profiles: profs,
      networks: [
        { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
        { id: "net-a", name: "A", entries: [], system: false },
        { id: "net-b", name: "B", entries: ["10.0.0.6/31"], system: false },
      ],
    });
    expect(loadedGap.possibleRangeFallthrough.clients).toContain("wide29");

    // IPv6: /125 (A∨B) covered by two /126 (A) and four /127 (B), complete vs missing /127
    const v6Clients = [
      client("wide125", { source_ips: ["2001:db8::/125"], profile: "ab", position: 0 }),
      client("v6-a0", { source_ips: ["2001:db8::/126"], profile: "only-a", position: 1 }),
      client("v6-a1", { source_ips: ["2001:db8::4/126"], profile: "only-a", position: 2 }),
      client("v6-b0", { source_ips: ["2001:db8::/127"], profile: "only-b", position: 3 }),
      client("v6-b1", { source_ips: ["2001:db8::2/127"], profile: "only-b", position: 4 }),
      client("v6-b2", { source_ips: ["2001:db8::4/127"], profile: "only-b", position: 5 }),
      client("v6-b3", { source_ips: ["2001:db8::6/127"], profile: "only-b", position: 6 }),
    ];
    expect(
      evaluateClientDraft(macDraft, undefined, v6Clients, [], null, { profiles: profs, networks: undefined }).possibleRangeFallthrough.clients,
    ).not.toContain("wide125");
    expect(
      evaluateClientDraft(macDraft, undefined, v6Clients.slice(0, 6), [], null, { profiles: profs, networks: undefined }).possibleRangeFallthrough.clients,
    ).toContain("wide125");
  });

  it("proves addressless default change unset -> A∨B unreachable when full IPv4 and IPv6 spaces cover A and B, while preserving gap and MAC controls", () => {
    const devMac = "02:aa:bb:cc:dd:09";
    const profs: ProfileDef[] = [
      { id: "only-a", admitted_sources: [{ network: "net-a" }] },
      { id: "only-b", admitted_sources: [{ network: "net-b" }] },
      { id: "ab", admitted_sources: [{ network: "net-a" }, { network: "net-b" }] },
      { id: "ab-mac", admitted_sources: [{ network: "net-a" }, { network: "net-b" }, { client: "mac-owner" }] },
    ];
    const fullSpace = [
      client("v4-a0", { source_ips: ["0.0.0.0/1"], profile: "only-a", position: 0 }),
      client("v4-a1", { source_ips: ["128.0.0.0/1"], profile: "only-a", position: 1 }),
      client("v4-b0", { source_ips: ["0.0.0.0/2"], profile: "only-b", position: 2 }),
      client("v4-b1", { source_ips: ["64.0.0.0/2"], profile: "only-b", position: 3 }),
      client("v4-b2", { source_ips: ["128.0.0.0/2"], profile: "only-b", position: 4 }),
      client("v4-b3", { source_ips: ["192.0.0.0/2"], profile: "only-b", position: 5 }),
      client("v6-a0", { source_ips: ["::/1"], profile: "only-a", position: 6 }),
      client("v6-a1", { source_ips: ["8000::/1"], profile: "only-a", position: 7 }),
      client("v6-b0", { source_ips: ["::/2"], profile: "only-b", position: 8 }),
      client("v6-b1", { source_ips: ["4000::/2"], profile: "only-b", position: 9 }),
      client("v6-b2", { source_ips: ["8000::/2"], profile: "only-b", position: 10 }),
      client("v6-b3", { source_ips: ["c000::/2"], profile: "only-b", position: 11 }),
    ];
    const addrless = device("range-only-no-ip", { mac: null, addresses: [] });
    const ctxUnread = { profiles: profs, networks: undefined };

    // 1) Full IPv4 + IPv6 coverage of A and B: zero affected and zero unknown.
    const resFull = evaluateDefaultChange(null, "ab", fullSpace, [addrless], ctxUnread);
    expect(resFull.changed).toHaveLength(0);
    expect(resFull.unknown).toHaveLength(0);

    // 2) Missing IPv6 quarter (`c000::/2` dropped): stays unknown.
    const resV6Gap = evaluateDefaultChange(null, "ab", fullSpace.slice(0, 11), [addrless], ctxUnread);
    expect(resV6Gap.changed).toHaveLength(0);
    expect(resV6Gap.unknown).toHaveLength(1);

    // 3) Missing IPv4 quarter (`192.0.0.0/2` dropped): stays unknown.
    const resV4Gap = evaluateDefaultChange(null, "ab", [...fullSpace.slice(0, 5), ...fullSpace.slice(6)], [addrless], ctxUnread);
    expect(resV4Gap.unknown).toHaveLength(1);

    // 4) Reachable control even WITH MAC: addressless MAC device admitted directly by `ab-mac` stays unknown,
    //    whereas under `ab` (not admitting that MAC directly) full A+B coverage still gives 0 affected/unknown.
    const macAddrless = device(devMac, { mac: devMac, addresses: [] });
    const withMacOwner = [...fullSpace, client("mac-owner", { macs: [devMac], profile: null, position: 12 })];
    expect(evaluateDefaultChange(null, "ab-mac", withMacOwner, [macAddrless], ctxUnread).unknown).toHaveLength(1);
    const macCovered = evaluateDefaultChange(null, "ab", withMacOwner, [macAddrless], ctxUnread);
    expect(macCovered.changed).toHaveLength(0);
    expect(macCovered.unknown).toHaveLength(0);
  });

  it("resolves Identity naming owners separately from Protection range suppliers, including multi-address and multi-MAC cases", () => {
    const mac1 = "02:aa:bb:cc:dd:01";
    const mac2 = "02:aa:bb:cc:dd:02";
    const macUnowned = "02:aa:bb:cc:dd:99";
    const nursery = client("nursery", { macs: [mac1], profile: null, position: 0 });
    const house = client("house", { source_ips: ["10.0.0.0/24"], profile: "kids", position: 1 });
    const compiled = compileClients([nursery, house]);

    // 1) MAC owner `nursery` wins Identity across all addresses while `house` supplies `kids` in Protection.
    const dev = device("nursery", { mac: mac1, macs: [mac1], addresses: ["10.0.0.5", "10.0.1.5"], client: "nursery" });
    expect(resolveDeviceIdentityNaming(dev, compiled)).toEqual({
      kind: "single",
      entry: nursery,
      matchedBy: "mac",
    });
    const prot = protectionOf(
      { profile: "kids", reason: "client_range", client: "house" },
      "nursery",
      [nursery, house],
      profiles,
      { entry: nursery, matchedBy: "mac" },
    );
    expect(prot.entry?.name).toBe("house");
    expect(prot.agrees).toBe(true);

    // 2) Multi-address split without MAC (`10.0.0.5` -> `nursery-sub`, `10.0.0.200` -> `house`, `192.168.1.5` -> none).
    const nurserySub = client("nursery-sub", { source_ips: ["10.0.0.0/25"], profile: null, position: 0 });
    const compiledRanges = compileClients([nurserySub, house]);
    expect(
      resolveDeviceIdentityNaming(
        device("multi-box", { mac: null, macs: [], addresses: ["10.0.0.5", "10.0.0.200", "192.168.1.5"] }),
        compiledRanges,
      ),
    ).toEqual({
      kind: "ambiguous",
      by: "address",
      entries: [
        { entry: nurserySub, labels: ["10.0.0.5"] },
        { entry: house, labels: ["10.0.0.200"] },
        { entry: null, labels: ["192.168.1.5"] },
      ],
    });

    // 3) Multi-MAC split (`mac1` -> `nursery`, `mac2` -> `guest`, plus `macUnowned` -> `house`/`none` by address).
    const guest = client("guest", { macs: [mac2], profile: null, position: 0 });
    const compiledMultiMac = compileClients([guest, nursery, house]);
    expect(
      resolveDeviceIdentityNaming(
        device("nursery", { mac: mac1, macs: [mac1, mac2], addresses: ["10.0.0.5"] }),
        compiledMultiMac,
      ),
    ).toEqual({
      kind: "ambiguous",
      by: "mac",
      entries: [
        { entry: nursery, labels: [mac1] },
        { entry: guest, labels: [mac2] },
      ],
    });
    expect(
      resolveDeviceIdentityNaming(
        device("nursery", { mac: mac1, macs: [mac1, macUnowned], addresses: ["10.0.0.5", "192.168.1.5"] }),
        compiledMultiMac,
      ),
    ).toEqual({
      kind: "ambiguous",
      by: "mac_and_address",
      entries: [
        { entry: nursery, labels: [mac1] },
        { entry: house, labels: [`${macUnowned} at 10.0.0.5`] },
        { entry: null, labels: [`${macUnowned} at 192.168.1.5`] },
      ],
    });
  });

  it("evaluates every known MAC on client draft, entry change, seen-device list, and default change, while keeping deep multi-MAC fleet performance bounded", () => {
    const mac1 = "02:aa:bb:cc:dd:41";
    const mac2 = "02:aa:bb:cc:dd:42";
    const profs: ProfileDef[] = [
      { id: "default", admitted_sources: [{ network: "everyone" }] },
      { id: "second-only", admitted_sources: [{ network: "net-mac2" }] },
    ];
    const nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"] },
      { id: "net-mac2", name: "NetMac2", entries: [mac2] },
    ];
    const radioClient = client("radio", { macs: [mac1, mac2], profile: null, position: 0 });
    const radioDev = device("radio", { mac: mac1, macs: [mac1, mac2], addresses: ["10.0.0.5", "2001:db8::5"] });
    const ctx = { profiles: profs, networks: nets };

    // 1) Client draft assigning `second-only` to `radio` sees `mac2` change on both IP families while `mac1` stays on default.
    const draftRes = evaluateClientDraft({ ...radioClient, profile: "second-only" }, radioClient, [radioClient], [radioDev], "default", ctx);
    expect(draftRes.named).toHaveLength(1);
    expect(draftRes.named[0]!.addresses.filter((a) => a.outcome.profileId === "second-only")).toHaveLength(2);
    expect(draftRes.named[0]!.addresses.filter((a) => a.outcome.profileId === "default")).toHaveLength(2);

    // 2) Entry change evaluation reports `radio` as affected via `mac2`.
    const entryRes = evaluateEntryChangeWithSubject(radioClient, { ...radioClient, profile: "second-only" }, [radioClient], [radioDev], "default", ctx, radioDev);
    expect(entryRes.changes).toHaveLength(1);
    expect(entryRes.changes[0]!.addresses).toHaveLength(2);

    // 3) Default change `null -> second-only` detects `radio` changing on `mac2` and retaining refusal on `mac1`.
    const defRes = evaluateDefaultChange(null, "second-only", [radioClient], [radioDev], ctx);
    expect(defRes.changed).toHaveLength(1);
    expect(
      defRes.changed[0]!.addresses.map((a) => [a.mac, a.ipLabel, a.address, a.before.source, a.after.source, a.after.profileId]),
    ).toEqual([
      [mac2, "10.0.0.5", `${mac2} at 10.0.0.5`, "none", "default", "second-only"],
      [mac2, "2001:db8::5", `${mac2} at 2001:db8::5`, "none", "default", "second-only"],
    ]);
    expect(
      defRes.changed[0]!.retained.map((a) => [a.mac, a.ipLabel, a.address, a.before.source, a.after.source, a.after.profileId]),
    ).toEqual([
      [mac1, "10.0.0.5", `${mac1} at 10.0.0.5`, "none", "none", null],
      [mac1, "2001:db8::5", `${mac1} at 2001:db8::5`, "none", "none", null],
    ]);

    // 4) Seen-device protection map flags per-MAC variation (collapsing redundant IPs when outcome depends solely on MAC).
    const protMap = protectionMapFor(
      [{ ...radioDev, configured: { profile: "default", reason: "default", client: null } }],
      [{ ...radioClient, profile: "second-only" }],
      profs,
      "default",
      nets,
    );
    const radioProt = protMap.get("radio");
    expect(radioProt?.varies?.by).toBe("mac");
    expect(radioProt?.varies?.outcomes.map((o) => [o.label, o.outcome.profileId])).toEqual([
      [mac1, "default"],
      [mac2, "second-only"],
    ]);

    // 5) Fleet scaling guard: 1,000 two-MAC seen devices across 100 nested IPv6 prefixes finish in bounded time.
    const chainClients = Array.from({ length: 100 }, (_, i) =>
      client(`p6-${i}`, { source_ips: [`2001:db8::/${128 - i}`], profile: "second-only", position: i }),
    );
    const fleetDevices = Array.from({ length: 1000 }, (_, i) => {
      const mA = `02:00:00:01:${((i >> 8) & 255).toString(16).padStart(2, "0")}:${(i & 255).toString(16).padStart(2, "0")}`;
      const mB = `02:00:00:02:${((i >> 8) & 255).toString(16).padStart(2, "0")}:${(i & 255).toString(16).padStart(2, "0")}`;
      return device(`fleet-${i}`, {
        mac: mA,
        macs: [mA, mB],
        addresses: ["2001:db8::"],
        configured: { profile: null, reason: "none", client: null },
      });
    });
    const fleetDef = evaluateDefaultChange(null, "default", chainClients, fleetDevices, { profiles: profs, networks: nets });
    expect(fleetDef.changed).toHaveLength(1000);

    const fleetProtLoaded = protectionMapFor(fleetDevices, chainClients, profs, "default", nets);
    const fleetProtUnread = protectionMapFor(fleetDevices, chainClients, profs, "default", undefined);
    expect(fleetProtLoaded.size).toBe(1000);
    expect(fleetProtUnread.size).toBe(1000);
  });

  it("expands feasible range-only slots for named MAC+range clients (observed and addressless) while respecting narrower ranges", () => {
    const mac1 = "02:aa:bb:cc:dd:91";
    const mac2 = "02:aa:bb:cc:dd:92";
    const profs: ProfileDef[] = [
      { id: "default", admitted_sources: [{ network: "everyone" }] },
      { id: "macs-only", admitted_sources: [{ network: "net-m12" }] },
      { id: "p-all", admitted_sources: [{ network: "everyone" }] },
    ];
    const nets: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "net-m12", name: "NetM12", entries: [mac1, mac2], system: false },
    ];
    const radio = client("radio", { macs: [mac1, mac2], source_ips: ["192.0.2.0/24"], profile: "macs-only", position: 0 });
    const narrow = client("narrow", { source_ips: ["192.0.2.0/25"], profile: null, position: 1 });
    const hiHalf = client("hi-half", { source_ips: ["192.0.2.128/25"], profile: null, position: 2 });

    // Observed IP inside winning /24 includes `without MAC`.
    const c1 = compileClients([radio]);
    const dev1 = device("radio", { mac: mac1, macs: [mac1, mac2], addresses: ["192.0.2.10"] });
    const slots1 = deviceEvalSlots(dev1, c1).slots;
    expect(slots1.map((s) => [s.slotLabel, s.allowUnconfiguredMac, Boolean(s.rangeOnly)])).toEqual([
      [mac1, false, false],
      [mac2, false, false],
      ["without MAC", true, true],
    ]);

    // Observed IP shadowed by narrower /25 excludes `without MAC`; IP in upper half includes it.
    const c2 = compileClients([radio, narrow]);
    const devShadowed = device("radio", { mac: mac1, macs: [mac1, mac2], addresses: ["192.0.2.10"] });
    expect(deviceEvalSlots(devShadowed, c2).slots.map((s) => s.slotLabel)).toEqual([mac1, mac2]);
    const devMixed = device("radio", { mac: mac1, macs: [mac1, mac2], addresses: ["192.0.2.10", "192.0.2.200"] });
    expect(deviceEvalSlots(devMixed, c2).slots.map((s) => s.slotLabel)).toEqual([
      `${mac1} at 192.0.2.10`,
      `${mac1} at 192.0.2.200`,
      `${mac2} at 192.0.2.10`,
      `${mac2} at 192.0.2.200`,
      "without MAC at 192.0.2.200",
    ]);

    // Addressless MAC+range: uncovered includes `without MAC`; 100%-covered by two /25s excludes it.
    const devAddrless = device("radio", { mac: mac1, macs: [mac1, mac2], addresses: [] });
    expect(deviceEvalSlots(devAddrless, c1).slots.map((s) => s.slotLabel)).toEqual([mac1, mac2, "without MAC"]);
    const cFullCovered = compileClients([radio, narrow, hiHalf]);
    expect(deviceEvalSlots(devAddrless, cFullCovered).slots.map((s) => s.slotLabel)).toEqual([mac1, mac2]);

    // Addressless MAC+range with `p-all` has uniform outcome across MACs and range-only (no false variation).
    const radioAll = client("radio", { macs: [mac1, mac2], source_ips: ["192.0.2.0/24"], profile: "p-all", position: 0 });
    const mapAll = protectionMapFor(
      [{ ...devAddrless, configured: { profile: "p-all", reason: "client_mac", client: "radio" } }],
      [radioAll],
      profs,
      null,
      nets,
    );
    expect(mapAll.get("radio")?.varies).toBeUndefined();

    // Addressless MAC+range with `macs-only` surfaces `without MAC` refused even when default is null.
    const mapMacsOnly = protectionMapFor(
      [{ ...devAddrless, configured: { profile: "macs-only", reason: "client_mac", client: "radio" } }],
      [radio],
      profs,
      null,
      nets,
    );
    expect(mapMacsOnly.get("radio")?.varies?.by).toBe("mac");
    expect(mapMacsOnly.get("radio")?.varies?.outcomes.map((o) => [o.label, o.outcome.source, o.outcome.profileId])).toEqual([
      [mac1, "client", "macs-only"],
      [mac2, "client", "macs-only"],
      ["without MAC", "none", null],
    ]);
  });

  it("matches brute-force per-slot evaluation across partial-IP splits, MAC+range sparse slots, and unread dependencies, and scales on 160x16x32x100 fleets", () => {
    const macPool = [
      "02:aa:bb:cc:dd:01",
      "02:aa:bb:cc:dd:02",
      "02:aa:bb:cc:dd:03",
      "02:aa:bb:cc:dd:04",
    ];
    const ipPool = ["10.0.0.1", "10.0.0.130", "192.0.2.10", "192.0.2.200", "2001:db8::1", "2001:db8:0:1::5", "fd00::1"];
    const rangePool = ["10.0.0.0/24", "10.0.0.0/25", "192.0.2.0/24", "192.0.2.0/25", "2001:db8::/32", "2001:db8:0:1::/64"];
    const netList: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "n-v4h", name: "V4H", entries: ["10.0.0.0/25", "192.0.2.0/25"], system: false },
      { id: "n-v6h", name: "V6H", entries: ["2001:db8:0:1::/64"], system: false },
      { id: "n-m1", name: "M1", entries: [macPool[0]!], system: false },
      { id: "n-mix", name: "Mix", entries: ["10.0.0.0/25", macPool[1]!, "02:aa:bb:cc:dd:ff"], system: false },
    ];
    const profList: ProfileDef[] = [
      { id: "p-all", admitted_sources: [{ network: "everyone" }] },
      { id: "p-closed", admitted_sources: [] },
      { id: "p-v4h", admitted_sources: [{ network: "n-v4h" }] },
      { id: "p-v6h", admitted_sources: [{ network: "n-v6h" }] },
      { id: "p-m1", admitted_sources: [{ network: "n-m1" }] },
      { id: "p-mix", admitted_sources: [{ network: "n-mix" }] },
    ];
    const profChoices: (string | null)[] = [null, "p-all", "p-closed", "p-v4h", "p-v6h", "p-m1", "p-mix"];
    const oKey = (o: SelectionOutcome) =>
      `${o.source}\0${o.profileId ?? ""}\0${o.profileClient?.entry.name ?? ""}\0${o.unknownCause ?? ""}\0${o.unknownProfile ?? ""}`;

    let seed = 0x5eed145;
    const rand = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed / 0x100000000;
    };
    const pick = <T,>(arr: readonly T[]): T => arr[Math.floor(rand() * arr.length)]!;

    // 1) Seeded randomized equivalence oracle (60 diverse cases including partial-IP splits & unread networks).
    for (let t = 0; t < 60; t++) {
      const cl: ClientDef[] = Array.from({ length: 4 }, (_, i) =>
        client(`c${i}`, {
          position: i,
          macs: macPool.filter(() => rand() < 0.35),
          source_ips: rangePool.filter(() => rand() < 0.35),
          profile: pick(profChoices),
        }),
      );
      const c0 = cl[0]!;
      const devs: SeenDevice[] = [
        device(c0.name!, {
          mac: c0.macs?.[0] ?? null,
          macs: c0.macs ?? [],
          addresses: ipPool.filter(() => rand() < 0.45),
          configured: pick([
            { profile: null, reason: "none" as const, client: null },
            { profile: "p-all", reason: "default" as const, client: null },
          ]),
        }),
        device("multi-seen", {
          mac: macPool[0],
          macs: macPool.slice(0, 3),
          addresses: ipPool.filter(() => rand() < 0.45),
          configured: { profile: null, reason: "none" as const, client: null },
        }),
      ].map((d) => (d.addresses.length > 0 ? d : { ...d, addresses: [pick(ipPool)] }));

      const usedNets = rand() < 0.4 ? undefined : netList;
      const curDef = pick([undefined, null, "p-all", "p-v4h", "p-m1", "p-mix"] as const);
      const nextDef = pick([null, "p-all", "p-v4h", "p-v6h", "p-mix"] as const);

      const compiled = compileClients(cl);
      const admissions = new CompiledAdmissions(compiled, { profiles: profList, networks: usedNets });
      const optMap = protectionMapFor(devs, cl, profList, curDef, usedNets);
      for (const d of devs) {
        const { slots } = deviceEvalSlots(d, compiled);
        const lastIp = lastIpOf(d);
        const lastIpKey = lastIp ? `${lastIp.family}:${lastIp.value}` : null;
        const pMac = deviceMac(d);
        const brute = slots.map((s) => {
          let out = evaluateAt(compiled, admissions, s.mac, s.ip, curDef, { allowUnconfiguredMac: s.allowUnconfiguredMac });
          const sIpKey = s.ip ? `${s.ip.family}:${s.ip.value}` : null;
          if (
            !s.rangeOnly &&
            !s.allowUnconfiguredMac &&
            s.mac === pMac &&
            sIpKey === lastIpKey &&
            out.source === "unknown" &&
            out.unknownCause !== "mac" &&
            out.unknownCause !== "address"
          ) {
            out =
              d.configured.reason === "default"
                ? { naming: out.naming, profileId: d.configured.profile ?? null, source: "default", profileClient: null }
                : { naming: out.naming, profileId: null, source: "none", profileClient: null };
          }
          return { s, out, k: oKey(out) };
        });
        const uniqueKeys = new Set(brute.map((b) => b.k));
        const optVaries = optMap.get(d.key)?.varies;
        if (uniqueKeys.size <= 1) {
          expect(optVaries, `case ${t} ${d.key}`).toBeUndefined();
        } else {
          expect(optVaries, `case ${t} ${d.key}`).toBeDefined();
          // Compute exact expected axis and collapsed `(label, outcomeKey)` pairs from the per-slot reference.
          const byIp = new Map<string, typeof brute>();
          const byRow = new Map<string, typeof brute>();
          const ipOrder: string[] = [];
          const rowOrder: string[] = [];
          for (const b of brute) {
            const rKey = b.s.rangeOnly ? "without MAC" : (b.s.mac ?? "");
            const iKey = b.s.ipLabel ?? "";
            if (!byRow.has(rKey)) {
              byRow.set(rKey, []);
              rowOrder.push(rKey);
            }
            byRow.get(rKey)!.push(b);
            if (!byIp.has(iKey)) {
              byIp.set(iKey, []);
              ipOrder.push(iKey);
            }
            byIp.get(iKey)!.push(b);
          }
          const refVariesByMac = [...byIp.values()].some((col) => new Set(col.map((x) => x.k)).size > 1);
          const rangeOnlyEntries = byRow.get("without MAC") ?? [];
          const baseKeysByIp = new Map<string, Set<string>>();
          for (const b of brute) {
            if (b.s.rangeOnly) continue;
            const iKey = b.s.ipLabel ?? "";
            if (!baseKeysByIp.has(iKey)) baseKeysByIp.set(iKey, new Set());
            baseKeysByIp.get(iKey)!.add(b.k);
          }
          const sparseRangeOnlyDiff =
            rangeOnlyEntries.length > 0 &&
            rangeOnlyEntries.length < ipOrder.length &&
            rangeOnlyEntries.some((r) => !baseKeysByIp.get(r.s.ipLabel ?? "")?.has(r.k));
          const refVariesByIp =
            ipOrder.length > 1 &&
            ([...byRow.values()].some((row) => new Set(row.map((x) => x.k)).size > 1) || sparseRangeOnlyDiff);
          const expectedBy = refVariesByMac && refVariesByIp ? "mac_and_address" : refVariesByMac ? "mac" : "address";
          expect(optVaries!.by, `varies.by case ${t} ${d.key}`).toBe(expectedBy);

          let expectedPairs: [string | null, string][];
          if (expectedBy === "mac") {
            expectedPairs = rowOrder.map((rKey) => {
              const first = byRow.get(rKey)![0]!;
              return [first.s.rangeOnly ? "without MAC" : first.s.mac, first.k];
            });
          } else if (expectedBy === "address") {
            expectedPairs = ipOrder.map((iKey) => [iKey, byIp.get(iKey)![0]!.k]);
          } else {
            expectedPairs = brute.map((b) => [b.s.slotLabel, b.k]);
          }
          expect(
            optVaries!.outcomes.map((o) => [o.label, oKey(o.outcome)]),
            `varies pairs case ${t} ${d.key}`,
          ).toEqual(expectedPairs);
        }
      }

      const optDef = evaluateDefaultChange(curDef, nextDef, cl, devs, { profiles: profList, networks: usedNets });
      const slotTuple = (x: { mac?: string | null; ipLabel?: string | null; rangeOnly?: boolean; address: string | null; before: SelectionOutcome; after: SelectionOutcome }) => [
        x.mac ?? null,
        x.ipLabel ?? null,
        Boolean(x.rangeOnly),
        x.address,
        oKey(x.before),
        oKey(x.after),
      ];
      const expectedChangedKeys: string[] = [];
      const expectedUnknownKeys: string[] = [];
      const refByDevice = new Map<string, { refChanged: unknown[][]; refUnknown: unknown[][]; refRetained: unknown[][] }>();
      for (const d of devs) {
        const { slots } = deviceEvalSlots(d, compiled);
        const refChanged: unknown[][] = [];
        const refUnknown: unknown[][] = [];
        const refRetained: unknown[][] = [];
        for (const s of slots) {
          const before = evaluateAt(compiled, admissions, s.mac, s.ip, curDef, { allowUnconfiguredMac: s.allowUnconfiguredMac });
          const after = evaluateAt(compiled, admissions, s.mac, s.ip, nextDef, { allowUnconfiguredMac: s.allowUnconfiguredMac });
          const tuple = [s.mac, s.ipLabel, Boolean(s.rangeOnly), s.slotLabel, oKey(before), oKey(after)];
          if (before.source === "unknown" || after.source === "unknown") {
            if (curDef !== undefined && s.ip !== null) {
              const bf = evaluateAt(compiled, admissions, s.mac, s.ip, curDef, { skipUnknownExceptIndex: -1, allowUnconfiguredMac: s.allowUnconfiguredMac });
              const af = evaluateAt(compiled, admissions, s.mac, s.ip, nextDef, { skipUnknownExceptIndex: -1, allowUnconfiguredMac: s.allowUnconfiguredMac });
              if (bf.source !== "unknown" && af.source !== "unknown" && !outcomeChanged(bf, af)) {
                refRetained.push(tuple);
                continue;
              }
            }
            refUnknown.push(tuple);
          } else if (outcomeChanged(before, after)) {
            refChanged.push(tuple);
          } else {
            refRetained.push(tuple);
          }
        }
        if (refChanged.length > 0) expectedChangedKeys.push(d.key);
        else if (refUnknown.length > 0) expectedUnknownKeys.push(d.key);
        refByDevice.set(d.key, { refChanged, refUnknown, refRetained });
      }
      expect(optDef.changed.map((x) => x.device.key), `def changed keys case ${t}`).toEqual(expectedChangedKeys);
      expect(optDef.unknown.map((x) => x.device.key), `def unknown keys case ${t}`).toEqual(expectedUnknownKeys);
      for (const d of devs) {
        const { refChanged, refUnknown, refRetained } = refByDevice.get(d.key)!;
        const optCh = optDef.changed.find((x) => x.device.key === d.key);
        const optUnk = optDef.unknown.find((x) => x.device.key === d.key);
        expect((optCh?.addresses ?? []).map(slotTuple), `def changed case ${t} ${d.key}`).toEqual(refChanged);
        expect(
          (refChanged.length > 0 ? (optCh?.unknownAddresses ?? []) : (optUnk?.addresses ?? [])).map(slotTuple),
          `def unknown case ${t} ${d.key}`,
        ).toEqual(refUnknown);
        if (refChanged.length > 0 || refUnknown.length > 0) {
          const optEntry = refChanged.length > 0 ? optCh : optUnk;
          expect((optEntry?.retained ?? []).map(slotTuple), `def retained case ${t} ${d.key}`).toEqual(refRetained);
        }
      }
    }

    // 2) Heavy fleet correctness guard: 160 devices x 16 MACs x 32 IPv6 addresses under 100 nested IPv6 prefixes.
    const nestedClients = Array.from({ length: 100 }, (_, i) =>
      client(`nest-${i}`, { source_ips: [`2001:db8::/${128 - i}`], profile: "p-v6h", position: i }),
    );
    const heavyDevices = Array.from({ length: 160 }, (_, d) => {
      const macs = Array.from(
        { length: 16 },
        (_, m) =>
          `02:00:00:${(d >> 8).toString(16).padStart(2, "0")}:${(d & 255).toString(16).padStart(2, "0")}:${m.toString(16).padStart(2, "0")}`,
      );
      const addresses = Array.from({ length: 32 }, (_, a) => `2001:db8::${((d * 32 + a) & 0xffff).toString(16)}`);
      return device(`heavy-${d}`, {
        mac: macs[0],
        macs,
        addresses,
        configured: { profile: "p-all", reason: "default", client: null },
      });
    });
    const heavyLoaded = protectionMapFor(heavyDevices, nestedClients, profList, "p-all", netList);
    const heavyUnread = protectionMapFor(heavyDevices, nestedClients, profList, "p-all", undefined);
    const heavyDefLoaded = evaluateDefaultChange(null, "p-all", nestedClients, heavyDevices, { profiles: profList, networks: netList });
    const heavyDefUnread = evaluateDefaultChange(null, "p-all", nestedClients, heavyDevices, { profiles: profList, networks: undefined });
    expect(heavyLoaded.size).toBe(160);
    expect(heavyUnread.size).toBe(160);
    expect(heavyDefLoaded.changed).toHaveLength(160);
    expect(heavyDefUnread.unknown).toHaveLength(160);
  });

  it("includes feasible range-only owners in Identity while keeping single-owner when no range-only slot is feasible", () => {
    const macA = "02:aa:bb:cc:dd:a1";
    const earlier = client("earlier", { macs: [macA], profile: "kids", position: 0 });
    const tablet = client("tablet", { macs: [macA], source_ips: ["10.0.0.0/24"], profile: "default", position: 1 });
    const compiled = compileClients([earlier, tablet]);

    // Observed IP inside tablet's /24: MAC A is owned by earlier, while without-MAC query at 10.0.0.5 is named by tablet.
    const devObs = device("tablet", { mac: macA, macs: [macA], addresses: ["10.0.0.5"] });
    expect(resolveDeviceIdentityNaming(devObs, compiled)).toEqual({
      kind: "ambiguous",
      by: "mac",
      entries: [
        { entry: earlier, labels: [macA] },
        { entry: tablet, labels: ["without MAC"] },
      ],
    });

    // Addressless MAC+range with uncovered /24 also surfaces both owners.
    const devAddrless = device("tablet", { mac: macA, macs: [macA], addresses: [] });
    expect(resolveDeviceIdentityNaming(devAddrless, compiled)).toEqual({
      kind: "ambiguous",
      by: "mac",
      entries: [
        { entry: earlier, labels: [macA] },
        { entry: tablet, labels: ["without MAC"] },
      ],
    });

    // When a narrower /25 shadows 10.0.0.5, no range-only slot is feasible for tablet -> stays single owner (earlier).
    const narrow = client("narrow", { source_ips: ["10.0.0.0/25"], profile: null, position: 2 });
    const compiledShadowed = compileClients([earlier, tablet, narrow]);
    expect(resolveDeviceIdentityNaming(devObs, compiledShadowed)).toEqual({
      kind: "single",
      entry: earlier,
      matchedBy: "mac",
    });
  });

  it("applies configured override in computeProtectionVariation only when configuredInputs matches the evaluated slot", () => {
    const profList: ProfileDef[] = [
      { id: "p-net", admitted_sources: [{ network: "unread-net" }] },
      { id: "p-all", admitted_sources: [{ network: "everyone" }] },
    ];
    const lan = client("lan", { source_ips: ["10.0.0.0/24"], profile: "p-net", position: 0 });
    const other = client("other", { source_ips: ["10.1.0.0/24"], profile: "p-all", position: 1 });
    const compiled = compileClients([lan, other]);
    // Unread `/networks` (`networks: undefined`): `p-net` is locally unknown while `everyone` is known.
    const admissions = new CompiledAdmissions(compiled, { profiles: profList, networks: undefined });
    const dev = device("02:aa:bb:cc:dd:b1", { mac: "02:aa:bb:cc:dd:b1", macs: ["02:aa:bb:cc:dd:b1"], addresses: ["10.0.0.5", "10.1.0.5"] });
    const newerConfigured = { profile: "p-all", reason: "client_range" as const, client: "other" };

    // Without matching configuredInputs (e.g. separate /protection read with unknown last_ip), 10.0.0.5 stays unknown.
    const unmatched = computeProtectionVariation(dev, compiled, admissions, null, newerConfigured, null);
    expect(unmatched?.by).toBe("address");
    expect(unmatched?.outcomes.map((o) => [o.label, o.outcome.source, o.outcome.profileId])).toEqual([
      ["10.0.0.5", "unknown", null],
      ["10.1.0.5", "client", "p-all"],
    ]);

    // When configuredInputs proves core evaluated 10.0.0.5 with the same MAC, the override applies to that exact slot.
    const matched = computeProtectionVariation(dev, compiled, admissions, null, newerConfigured, {
      mac: "02:aa:bb:cc:dd:b1",
      ip: parseIp("10.0.0.5"),
    });
    expect(matched).toBeUndefined();
  });

  it("uses configured-mode admission for protectionFor primary fallback when device.configured is absent and last_ip is missing", () => {
    const netList: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "m2-only", name: "M2", entries: ["02:aa:bb:cc:dd:c2"], system: false },
    ];
    const profList: ProfileDef[] = [
      { id: "default", admitted_sources: [{ network: "everyone" }] },
      { id: "mac2-prof", admitted_sources: [{ network: "m2-only" }] },
    ];
    const c = client("tablet", { macs: ["02:aa:bb:cc:dd:c1", "02:aa:bb:cc:dd:c2"], profile: "mac2-prof", position: 0 });
    const addrless = device("tablet", { mac: "02:aa:bb:cc:dd:c1", macs: ["02:aa:bb:cc:dd:c1", "02:aa:bb:cc:dd:c2"], addresses: [] });

    // Primary slot (c1, ip=null) has no direct MAC admission -> configured-mode primary fallback is none (not `default`),
    // while prediction-mode variation still describes future queries (`c1 -> default`, `c2 -> mac2-prof`).
    const prot = protectionFor(addrless, [c], profList, "default", netList);
    expect(prot.source).toBe("none");
    expect(prot.profileId).toBeNull();
    expect(prot.varies?.by).toBe("mac");
    expect(prot.varies?.outcomes.map((o) => [o.label, o.outcome.source, o.outcome.profileId])).toEqual([
      ["02:aa:bb:cc:dd:c1", "default", "default"],
      ["02:aa:bb:cc:dd:c2", "client", "mac2-prof"],
    ]);
  });

  it("keeps the uncovered source-range constraint when probing newly claimed MACs on addressless range-only slots", () => {
    const macA = "02:aa:bb:cc:dd:d1";
    const macB = "02:aa:bb:cc:dd:d2";
    const netList: NetworkDef[] = [
      { id: "net-tablet", name: "TabletNet", entries: ["10.0.0.0/24"], system: false },
      { id: "net-disjoint", name: "DisjointNet", entries: ["192.0.2.0/24"], system: false },
      { id: "net-half", name: "HalfNet", entries: ["10.0.0.0/25"], system: false },
    ];
    const profList: ProfileDef[] = [
      { id: "p-tablet", admitted_sources: [{ network: "net-tablet" }] },
      { id: "p-disjoint", admitted_sources: [{ network: "net-disjoint" }] },
      { id: "p-half", admitted_sources: [{ network: "net-half" }] },
    ];
    const tablet = client("tablet", { macs: [macA], source_ips: ["10.0.0.0/24"], profile: "p-tablet", position: 0 });
    const devAddrless = device("tablet", { mac: macA, macs: [macA], addresses: [] });
    const ctx = { profiles: profList, networks: netList };

    // Disjoint profile Q (192.0.2.0/24) on a newly added MAC B cannot select Q inside tablet's 10.0.0.0/24 range-only slot.
    const draftDisjoint = client("other", { macs: [macB], profile: "p-disjoint", position: 1 });
    const impactDisjoint = evaluateClientDraft(draftDisjoint, undefined, [tablet], [devAddrless], null, ctx);
    expect(impactDisjoint.unknown).toHaveLength(1);
    const disjointSlot = impactDisjoint.unknown[0]!.addresses.find((a) => a.address === "without MAC");
    expect(disjointSlot?.outcome.source).toBe("client");
    expect(disjointSlot?.outcome.profileId).toBe("p-tablet");

    // Overlapping profile Q (10.0.0.0/25) on newly added MAC B CAN select Q inside 10.0.0.0/24 -> reports MAC uncertainty.
    const draftOverlap = client("other", { macs: [macB], profile: "p-half", position: 1 });
    const impactOverlap = evaluateClientDraft(draftOverlap, undefined, [tablet], [devAddrless], null, ctx);
    expect(impactOverlap.unknown).toHaveLength(1);
    const overlapSlot = impactOverlap.unknown[0]!.addresses.find((a) => a.address === "without MAC");
    expect(overlapSlot?.outcome.source).toBe("unknown");
    expect(overlapSlot?.outcome.unknownCause).toBe("mac");
    expect(overlapSlot?.outcome.unknownProfile).toBe("p-half");
  });

  it("records a naming loss in lost even when the draft still supplies the device's profile by range fallthrough", () => {
    const macA = "02:aa:bb:cc:dd:e1";
    const netList: NetworkDef[] = [{ id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true }];
    const profList: ProfileDef[] = [{ id: "p-a", admitted_sources: [{ network: "everyone" }] }];
    const clientA = client("client-a", { macs: [macA], source_ips: ["10.0.0.0/8"], profile: "p-a", position: 0 });
    const clientB = client("client-b", { source_ips: ["10.0.0.0/24"], profile: null, position: 1 });
    const dev = device("client-a", { mac: macA, macs: [macA], addresses: ["10.0.0.5"] });

    // Removing A's MAC hands naming to B (names-only /24) while A still supplies p-a via 10.0.0.0/8.
    const draft = { ...clientA, macs: [] };
    const impact = evaluateClientDraft(draft, clientA, [clientA, clientB], [dev], null, { profiles: profList, networks: netList });
    expect(impact.profileOnly).toHaveLength(1);
    expect(impact.profileOnly[0]!.addresses[0]).toMatchObject({
      namedBy: { name: "client-b" },
      outcome: { source: "client", profileId: "p-a", profileClient: { entry: { name: "client-a" } } },
    });
    expect(impact.lost).toHaveLength(1);
    expect(impact.lost[0]!.addresses[0]).toMatchObject({
      leftNaming: true,
      leftProfile: false,
      after: { naming: { entry: { name: "client-b" } }, profileId: "p-a" },
    });
  });

  it("includes configured MACs beyond the 16-MAC /devices cap for retained client-name rows while excluding IP-row MAC hints", () => {
    const macs20 = Array.from({ length: 20 }, (_, i) => `02:aa:bb:cc:ef:${i.toString(16).padStart(2, "0")}`);
    const mac17 = macs20[16]!;
    const netList: NetworkDef[] = [{ id: "m17", name: "M17", entries: [mac17], system: false }];
    const profList: ProfileDef[] = [{ id: "p-m17", admitted_sources: [{ network: "m17" }] }];
    const bigClient = client("big-client", { macs: macs20, profile: null, position: 0 });
    // Core's /devices row caps `macs` at 16 entries.
    const cappedRow = device("big-client", {
      mac: macs20[0],
      macs: macs20.slice(0, 16),
      addresses: ["10.0.0.5"],
      configured: { profile: null, reason: "none", client: null },
    });
    const compiled = compileClients([bigClient]);
    expect(deviceEvalSlots(cappedRow, compiled).knownMacs).toHaveLength(20);

    const defRes = evaluateDefaultChange(null, "p-m17", [bigClient], [cappedRow], { profiles: profList, networks: netList });
    expect(defRes.changed).toHaveLength(1);
    expect(defRes.changed[0]!.addresses).toHaveLength(1);
    expect(defRes.changed[0]!.addresses[0]).toMatchObject({ mac: mac17, after: { source: "default", profileId: "p-m17" } });

    // IP-keyed row carrying a hint MAC in `macs` (with `mac: null`) must NOT treat the hint as a known MAC.
    const ipHintRow = device("10.0.0.99", {
      mac: null,
      macs: [mac17],
      addresses: ["10.0.0.99"],
      configured: { profile: null, reason: "none", client: null },
    });
    expect(deviceEvalSlots(ipHintRow, compiled).knownMacs).toEqual([]);
    const hintDef = evaluateDefaultChange(null, "p-m17", [bigClient], [ipHintRow], { profiles: profList, networks: netList });
    expect(hintDef.changed).toEqual([]);
  });

  it("trims Rust Unicode White_Space (including U+0085, excluding U+FEFF) in parseRange while keeping parseRangeRaw untrimmed", () => {
    expect(parseRange("\u008510.0.0.5\u0085")).toMatchObject({ family: 4, prefixLen: 32 });
    expect(parseRange("\ufeff10.0.0.5")).toBeNull();
    expect(parseRangeRaw("\u008510.0.0.5")).toBeNull();
  });

  it("keeps an unresolved configured supplier separate from the naming owner in protectionOf", () => {
    const macA = "02:aa:bb:cc:dd:d1";
    const ownerA = client("owner-a", { macs: [macA], profile: null, position: 0 });
    const res = protectionOf(
      { profile: "kids", reason: "client_range", client: "deleted-range-b" },
      "owner-a",
      [ownerA],
      profiles,
      { entry: ownerA, matchedBy: "mac" },
    );
    expect(res.entry).toBeNull();
    expect(res.configuredClientName).toBe("deleted-range-b");
    expect(res.namingEntry).toEqual({ entry: ownerA, matchedBy: "mac" });
  });

  it("does not attach configured outcome to addresses[0] when device.addresses hits core's 32-address cap", () => {
    const profList: ProfileDef[] = [
      { id: "p-net", admitted_sources: [{ network: "custom-net" }] },
      { id: "p-all", admitted_sources: [{ network: "everyone" }] },
    ];
    const lan = client("lan", { source_ips: ["10.0.0.0/24"], profile: "p-net", position: 0 });
    const other = client("other", { source_ips: ["10.1.0.0/24"], profile: "p-all", position: 1 });
    const addrs32 = ["10.0.0.5", ...Array.from({ length: 31 }, (_, i) => `10.1.0.${i + 1}`)];
    const cappedDev = device("02:aa:bb:cc:dd:d2", {
      mac: "02:aa:bb:cc:dd:d2",
      macs: ["02:aa:bb:cc:dd:d2"],
      addresses: addrs32,
      configured: { profile: "p-all", reason: "client_range", client: "other" },
    });
    const prot = protectionFor(cappedDev, [lan, other], profList, null, undefined);
    expect(prot.varies?.outcomes.find((o) => o.label === "10.0.0.5")?.outcome.source).toBe("unknown");
  });

  it("includes newly added range-only paths in evaluateClientDraft when a MAC-only client adds a covering source range", () => {
    const macA = "02:aa:bb:cc:dd:d3";
    const netList: NetworkDef[] = [{ id: "only-a", name: "OnlyA", entries: [macA], system: false }];
    const profList: ProfileDef[] = [{ id: "p-mac-a", admitted_sources: [{ network: "only-a" }] }];
    const savedRadio = client("radio", { macs: [macA], source_ips: [], profile: "p-mac-a", position: 0 });
    const draftRadio = { ...savedRadio, source_ips: ["192.0.2.0/24"] };
    const radioDev = device("radio", {
      mac: macA,
      macs: [macA],
      addresses: ["192.0.2.10"],
      configured: { profile: "p-mac-a", reason: "client_mac", client: "radio" },
    });

    const impact = evaluateClientDraft(draftRadio, savedRadio, [savedRadio], [radioDev], null, {
      profiles: profList,
      networks: netList,
    });
    expect(impact.named).toHaveLength(1);
    const namedSlots = impact.named[0]?.addresses ?? [];
    expect(namedSlots.map((s) => [s.address, s.outcome.source, s.outcome.profileId])).toEqual([
      [macA, "client", "p-mac-a"],
      ["without MAC", "none", null],
    ]);

    // When a more specific /32 shadows 192.0.2.10 in the draft configuration, the range-only slot is not added.
    const narrow = client("narrow", { source_ips: ["192.0.2.10/32"], profile: null, position: 1 });
    const shadowedImpact = evaluateClientDraft(draftRadio, savedRadio, [savedRadio, narrow], [radioDev], null, {
      profiles: profList,
      networks: netList,
    });
    expect(shadowedImpact.named[0]?.addresses.map((s) => s.address)).toEqual(["192.0.2.10"]);
  });

  it("exposes subjectAffectedCount for a focus device outside the loaded inventory", () => {
    const profList: ProfileDef[] = [
      { id: "p-unread", admitted_sources: [{ network: "custom-net" }] },
      { id: "p-all", admitted_sources: [{ network: "everyone" }] },
      { id: "p-a", admitted_sources: [{ network: "everyone" }] },
      { id: "p-b", admitted_sources: [{ network: "everyone" }] },
    ];
    const narrowUnread = client("narrow", { source_ips: ["10.20.0.0/24"], profile: "p-unread", position: 0 });
    const broad = client("broad", { source_ips: ["10.20.0.0/16"], profile: "p-a", position: 1 });
    const focus = device("10.20.0.5", { addresses: ["10.20.0.5"] });

    const unreadRes = evaluateEntryChangeWithSubject(
      broad,
      { ...broad, profile: "p-b" },
      [narrowUnread, broad],
      [],
      null,
      { profiles: profList, networks: undefined },
      focus,
    );
    expect(unreadRes.changes).toHaveLength(0);
    expect(unreadRes.subjectAffectedCount).toBe(1);

    const narrowShadow = client("narrow", { source_ips: ["10.20.0.0/24"], profile: "p-all", position: 0 });
    const shadowedRes = evaluateEntryChangeWithSubject(
      broad,
      { ...broad, profile: "p-b" },
      [narrowShadow, broad],
      [],
      null,
      { profiles: profList, networks: undefined },
      focus,
    );
    expect(shadowedRes.subjectAffectedCount).toBe(0);
  });

  it("deduplicates addressless range-only slots by uncoveredRanges rather than null ipLabel", () => {
    const macA = "02:aa:bb:cc:dd:d4";
    const beforeRadio = client("radio", { macs: [macA], source_ips: ["192.0.2.0/24"], profile: "kids", position: 0 });
    const movedRadio = { ...beforeRadio, source_ips: ["198.51.100.0/24"] };
    const addrlessDev = device("radio", { mac: macA, macs: [macA], addresses: [] });

    const movedSlots = collectTransitionEvalSlots(addrlessDev, compileClients([beforeRadio]), compileClients([movedRadio]));
    const movedRangeOnly = movedSlots.filter((s) => s.rangeOnly);
    expect(movedRangeOnly).toHaveLength(2);
    expect(movedSlots).toHaveLength(3);
    expect(movedRangeOnly.map((s) => s.uncoveredRanges?.v4 ?? [])).toEqual([
      [{ lo: 0xc0000200, hi: 0xc00002ff }],
      [{ lo: 0xc6336400, hi: 0xc63364ff }],
    ]);

    const sameSlots = collectTransitionEvalSlots(addrlessDev, compileClients([beforeRadio]), compileClients([beforeRadio]));
    const sameRangeOnly = sameSlots.filter((s) => s.rangeOnly);
    expect(sameRangeOnly).toHaveLength(1);
    expect(sameSlots).toHaveLength(2);
    expect(sameRangeOnly[0]?.uncoveredRanges?.v4).toEqual([{ lo: 0xc0000200, hi: 0xc00002ff }]);
  });

  it("includes added after-side known-MAC slots in collectTransitionEvalSlots, evaluateClientDraft, and evaluateEntryChangeWithSubject", () => {
    const macA = "02:aa:bb:cc:dd:d5";
    const macB = "02:aa:bb:cc:dd:d6";
    const netList: NetworkDef[] = [{ id: "only-b", name: "OnlyB", entries: [macB], system: false }];
    const profList: ProfileDef[] = [{ id: "p-b", admitted_sources: [{ network: "only-b" }] }];
    const savedRadio = client("radio", { macs: [macA], source_ips: [], profile: "p-b", position: 0 });
    const draftRadio = { ...savedRadio, macs: [macB] };
    const radioDev = device("radio", {
      mac: macA,
      macs: [macA],
      addresses: ["10.21.0.5"],
      configured: { profile: null, reason: "none", client: null },
    });

    const slots = collectTransitionEvalSlots(radioDev, compileClients([savedRadio]), compileClients([draftRadio]));
    expect(slots.map((s) => s.slotLabel)).toEqual([macA, macB]);

    const impact = evaluateClientDraft(draftRadio, savedRadio, [savedRadio], [radioDev], null, {
      profiles: profList,
      networks: netList,
    });
    expect(impact.lost.map((x) => x.addresses.map((a) => a.address))).toEqual([[macA]]);
    expect(impact.named.map((x) => x.addresses.map((a) => [a.address, a.outcome.source, a.outcome.profileId]))).toEqual([
      [[macB, "client", "p-b"]],
    ]);

    const entryEval = evaluateEntryChangeWithSubject(
      savedRadio,
      draftRadio,
      [savedRadio],
      [radioDev],
      null,
      { profiles: profList, networks: netList },
      radioDev,
    );
    expect(entryEval.changes).toHaveLength(1);
    expect(entryEval.changes[0]?.addresses.map((a) => [a.address, a.before.source, a.after.source, a.after.profileId])).toEqual([
      [macB, "none", "client", "p-b"],
    ]);
    expect(entryEval.subject?.map((a) => [a.address, a.before.source, a.after.source, a.after.profileId])).toEqual([
      [macA, "none", "none", null],
      [macB, "none", "client", "p-b"],
    ]);
  });

  it("evaluates an augmented subjectDevice instead of the matching fleet row in evaluateEntryChangeWithSubject", () => {
    const office = client("office", { macs: [], source_ips: ["192.168.96.0/24"], profile: "default", position: 0 });
    const fleetRow = device("02:aa:bb:cc:dd:d7", {
      mac: "02:aa:bb:cc:dd:d7",
      macs: ["02:aa:bb:cc:dd:d7"],
      addresses: ["10.96.0.5"],
      configured: { profile: null, reason: "none", client: null },
    });
    const augmentedSubject = { ...fleetRow, addresses: ["192.168.96.9", ...fleetRow.addresses] };
    const ev = evaluateEntryChangeWithSubject(
      office,
      { ...office, profile: "p1" },
      [office],
      [fleetRow],
      null,
      { profiles: [{ id: "default" }, { id: "p1" }], networks: [] },
      augmentedSubject,
    );
    expect(ev.subjectAffectedCount).toBe(1);
    expect(ev.subject?.map((s) => [s.address, s.before.profileId, s.after.profileId])).toEqual([
      ["10.96.0.5", null, null],
      ["192.168.96.9", "default", "p1"],
    ]);
  });

  it("never overwrites a range-named device's unrecorded-MAC grid row with Core's no-MAC refusal", () => {
    const unconfMac = "02:aa:bb:cc:dd:d8";
    const netList: NetworkDef[] = [
      { id: "everyone", name: "Everyone", entries: ["0.0.0.0/0", "::/0"], system: true },
      { id: "vip-mac-net", name: "VipMac", entries: [unconfMac], system: false },
    ];
    const profList: ProfileDef[] = [
      { id: "default", admitted_sources: [{ network: "everyone" }] },
      { id: "vip-mac", admitted_sources: [{ network: "vip-mac-net" }] },
    ];
    const rangeVip = client("office-vip", { macs: [], source_ips: ["10.98.3.0/24"], profile: "vip-mac", position: 0 });
    const rangeLan = client("office-lan", { macs: [], source_ips: ["10.98.4.0/24"], profile: "default", position: 1 });
    const compiled = compileClients([rangeVip, rangeLan]);
    const admissions = new CompiledAdmissions(compiled, { profiles: profList, networks: netList });

    // Two addresses in `office-vip` (both unknownCause: "mac") must stay unresolved (variation undefined),
    // not flip 10.98.3.5 to refused because Core evaluated without a MAC.
    const sameRangeDev = device("office-vip", {
      mac: null,
      macs: [],
      addresses: ["10.98.3.5", "10.98.3.6"],
      configured: { profile: null, reason: "none", client: null },
    });
    const sameRangeVar = computeProtectionVariation(
      sameRangeDev,
      compiled,
      admissions,
      null,
      { profile: null, reason: "none", client: null },
      { mac: null, ip: parseIp("10.98.3.5") },
    );
    expect(sameRangeVar).toBeUndefined();

    // Mixed addresses (one MAC-dependent, one IP-admitted) must keep 10.98.3.5 unknown (mac), not refused.
    const mixedDev = device("office-vip", {
      mac: null,
      macs: [],
      addresses: ["10.98.3.5", "10.98.4.5"],
      configured: { profile: null, reason: "none", client: null },
    });
    const mixedVar = computeProtectionVariation(
      mixedDev,
      compiled,
      admissions,
      null,
      { profile: null, reason: "none", client: null },
      { mac: null, ip: parseIp("10.98.3.5") },
    );
    expect(mixedVar?.outcomes.map((o) => [o.label, o.outcome.source, o.outcome.unknownCause, o.outcome.profileId])).toEqual([
      ["10.98.3.5", "unknown", "mac", null],
      ["10.98.4.5", "client", undefined, "default"],
    ]);
  });
});
