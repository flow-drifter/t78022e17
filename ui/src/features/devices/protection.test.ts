import { describe, expect, it } from "vitest";
import type { ClientDef, ProfileDef, SeenDevice } from "@/api/types";
import { clientEntryFor, devicesChangedLine, devicesUsingProfile, impactLine, inRange, protectionFor } from "./protection";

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
});

describe("the client entry that names a device", () => {
  const clients = [client("lan", { source_ips: ["192.168.1.0/24"] }), client("tablet", { macs: ["02:AA:BB:CC:DD:01"] }), client("guests", { source_ips: ["192.168.1.0/24", "10.0.0.0/8"] })];

  it("is found by MAC before any source range, however the MAC is written", () => {
    const tablet = device("02:aa:bb:cc:dd:01", { mac: "02-aa-bb-cc-dd-01", addresses: ["192.168.1.20"] });
    expect(clientEntryFor(tablet, clients)).toMatchObject({ entry: { name: "tablet" }, matchedBy: "mac" });
    // A device known only by its key, which is its MAC.
    expect(clientEntryFor(device("02:aa:bb:cc:dd:01"), clients)).toMatchObject({ entry: { name: "tablet" }, matchedBy: "mac" });
  });

  it("is otherwise the first entry in the list's order whose range contains one of its addresses", () => {
    expect(clientEntryFor(device("192.168.1.30", { addresses: ["192.168.1.30"] }), clients)).toMatchObject({ entry: { name: "lan" }, matchedBy: "source_range" });
    expect(clientEntryFor(device("10.1.2.3", { addresses: ["10.1.2.3"] }), clients)).toMatchObject({ entry: { name: "guests" }, matchedBy: "source_range" });
    expect(clientEntryFor(device("192.0.2.11", { addresses: ["192.0.2.11"] }), clients)).toBeNull();
  });
});

describe("protection", () => {
  const clients = [client("tablet", { macs: ["02:aa:bb:cc:dd:01"], profile: "kids" }), client("printer", { source_ips: ["192.168.1.9"] })];

  it("is the entry's profile, else the default, else none", () => {
    const tablet = protectionFor(device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", client: "tablet" }), clients, profiles, "default");
    expect(tablet).toMatchObject({ profileId: "kids", source: "client", matchedBy: "mac", profile: { id: "kids" }, agrees: true });
    // An entry that names a device without assigning a profile leaves it on the default.
    const printer = protectionFor(device("192.168.1.9", { addresses: ["192.168.1.9"] }), clients, profiles, "default");
    expect(printer).toMatchObject({ profileId: "default", source: "default", entry: { name: "printer" }, matchedBy: "source_range" });
    const other = protectionFor(device("192.0.2.11", { addresses: ["192.0.2.11"] }), clients, profiles, null);
    expect(other).toMatchObject({ profileId: null, source: "none", entry: null, profile: null, agrees: true });
  });

  it("comes from the configuration as it is now; what the log last called the device is kept as evidence", () => {
    // The log still names the entry "tablet" for a device whose MAC was since taken out of it.
    const d = device("02:aa:bb:cc:dd:02", { mac: "02:aa:bb:cc:dd:02", client: "tablet" });
    const p = protectionFor(d, clients, profiles, "default");
    expect(p).toMatchObject({ entry: null, profileId: "default", source: "default", loggedClient: "tablet", agrees: false });
    // And the other way round: an entry added after the device's last query.
    const fresh = protectionFor(device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01" }), clients, profiles, "default");
    expect(fresh).toMatchObject({ entry: { name: "tablet" }, profileId: "kids", loggedClient: null, agrees: false });
  });

  it("counts the devices a profile reaches by core's answer", () => {
    const devices = [
      device("02:aa:bb:cc:dd:01", { mac: "02:aa:bb:cc:dd:01", client: "tablet" }),
      device("02:aa:bb:cc:dd:02", { mac: "02:aa:bb:cc:dd:02", client: "tablet" }),
      device("192.168.1.9", { addresses: ["192.168.1.9"] }),
    ];
    // Who gets a profile is core's `configured` (A-4), never worked out again here.
    const got = devices.map((d, i) => ({ ...d, configured: { profile: i === 0 ? "kids" : "default", reason: i === 0 ? "client_mac" : "default" } }));
    expect(devicesUsingProfile("kids", got).map((d) => d.key)).toEqual(["02:aa:bb:cc:dd:01"]);
    expect(devicesUsingProfile("default", got).map((d) => d.key)).toEqual(["02:aa:bb:cc:dd:02", "192.168.1.9"]);
    expect(devicesUsingProfile("default", devices)).toEqual([]);
  });

  it("says which seen devices a proposed change moves, as core lists them", () => {
    const items = [
      { key: "192.168.1.50", before: { profile: "p1", reason: "client_range", client: "lan" }, after: { profile: "p2", reason: "client_range", client: "office" } },
      { key: "tablet", before: { profile: "p1", reason: "client_mac", client: "tablet" }, after: { profile: "default", reason: "default", client: null } },
    ];
    const label = (k: string) => (k === "tablet" ? "Tablet" : k);
    expect(devicesChangedLine({ items, window_s: 259_200, complete: true }, label)).toBe(
      "2 seen devices change protection: 192.168.1.50 from profile p1 (client entry lan) to profile p2 (client entry office); Tablet from profile p1 (client entry tablet) to the default profile (default).",
    );
    expect(devicesChangedLine({ items: items.slice(1), window_s: 259_200, complete: false }, label, "tablet")).toBe("No other device among those read from the last 3 days changes protection; not every seen device was read.");
  });

  it("tells a preview not read yet from one that changes nothing that selects a profile", () => {
    const answer = (devices_changed: unknown) => ({ data: { accepted: true, refusal: null, issues: [], affected: { profiles: [], clients: [], devices_seen: null, devices_changed, edges: [], builds: [] }, feeds_added: [], feeds_deleted: [], notes: [] } as never, error: null });
    expect(impactLine({ error: null }, (k) => k)).toBe("Which seen devices this changes is not known yet.");
    expect(impactLine(answer(null), (k) => k)).toBe("It changes no device's protection.");
  });
});
