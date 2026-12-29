// Which temporary allows count for a client, and what the page says of its gateway's inventory.
import { describe, expect, it } from "vitest";
import type { AllowGrant, SeenDevice, TempAllowView, UnifiClientView, UnifiEdgeStatus } from "@/api/types";
import {
  buildClientInspectorNotices,
  combineClients,
  DEFAULT_CLIENT_FILTERS,
  describeClientEffective,
  matchesClientFilters,
  matchesDeviceAllows,
  matchesDeviceGrant,
  type ClientRowContext,
  type CombinedClientRow,
} from "./client-model";

const MAC = "02:00:00:00:00:0a";

describe("temporary allows of a client", () => {
  it("count by device, and by address only where the address is the client's now", () => {
    const row = (over: object) =>
      ({ edge: "e1", mac: MAC, currentIps: ["192.0.2.1"], observedIps: ["192.0.2.1", "192.0.2.2"], ...over }) as unknown as CombinedClientRow;
    const known = row({ client: { id: "c1" } });
    const allow = (over: object) => ({ edge: "e1", source_addr: "192.0.2.1", ...over });
    for (const [who, r, over, matches] of [
      ["its MAC", known, { device: MAC.toUpperCase() }, true],
      ["its controller id", known, { device_id: "c1" }, true],
      ["another device that has its address", known, { device: "02:00:00:00:00:02" }, false],
      ["another id", known, { device_id: "c2" }, false],
      ["another gateway", known, { edge: "e2", device: MAC }, false],
      ["its address", known, {}, true],
      ["an address it had", known, { source_addr: "192.0.2.2" }, false],
    ] as const) {
      expect(matchesDeviceAllows(r, allow(over) as unknown as TempAllowView), who).toBe(matches);
      expect(matchesDeviceGrant(r, allow(over) as unknown as AllowGrant), who).toBe(matches);
    }
  });
});

describe("a client whose assignment Core didn't report", () => {
  it("isn't taken for one that is refused", () => {
    const effective = describeClientEffective({ edge: "e1", effective: [] } as unknown as UnifiClientView, [], true);
    expect(effective.tableText).toBe("Unavailable");
    const ctx = { row: {}, connection: {}, allows: {}, effective } as unknown as ClientRowContext;
    const matches = (over: object) => matchesClientFilters({ ...ctx, ...over }, { ...DEFAULT_CLIENT_FILTERS, profile: "__unassigned__" });
    expect(matches({})).toBe(false);
    expect(matches({ effective: { ...effective, hasEffective: true } })).toBe(true);
  });
});

describe("what the page says of a gateway's inventory", () => {
  it("names each problem once", () => {
    const keys = (over: object, online = true) =>
      buildClientInspectorNotices(
        { ready: true, state: "active", site: { freshness: "fresh" }, ...over } as unknown as UnifiEdgeStatus,
        online,
        [],
      ).map((n) => n.key);
    expect(keys({})).toEqual([]);
    expect(keys({}, false)).toEqual(["edge-offline"]);
    expect(buildClientInspectorNotices(undefined, true, [])).toEqual([]);
    for (const freshness of ["stale", "expired", "missing"]) {
      // The old reading is why writes are paused.
      expect(keys({ ready: false, site: { freshness } })).toEqual([`snapshot-${freshness}`]);
    }
    for (const state of ["pending", "expired", "missing"]) expect(keys({ state })).toEqual([`assignment-${state}`]);
    expect(keys({ state: "missing", site: { freshness: "missing" } })).toEqual(["snapshot-missing"]);
    expect(keys({ ready: false })).toEqual(["controller-unready"]);
  });
});

describe("what the query log adds to the clients UniFi lists", () => {
  it("is found by MAC or UniFi ID on the same gateway, and never adds a client", () => {
    const client = (edge: string, id: string, mac: string | null) => ({ edge, id, mac, ips: ["192.0.2.1"] }) as unknown as UnifiClientView;
    const seen = (over: object) => ({ edge: "e1", key: "k", addresses: ["192.0.2.1", "192.0.2.9"], macs: [], queries: 1, blocked: 0, ...over }) as unknown as SeenDevice;
    const rows = combineClients(
      [client("e1", "c1", MAC), client("e1", "c2", null), client("e2", "c1", "02:00:00:00:00:0b")],
      [
        seen({ mac: MAC.toUpperCase(), queries: 5 }),
        seen({ id: "c2", queries: 6 }),
        // The address of a listed client says nothing about which device this is.
        seen({ key: "192.0.2.1", queries: 7 }),
        seen({ mac: "02:00:00:00:00:0c", queries: 8 }),
      ],
    );
    expect(rows.map((r) => [r.edge, r.key, r.seen?.queries])).toEqual([
      ["e1", "c1", 5],
      ["e1", "c2", 6],
      ["e2", "c1", undefined],
    ]);
    expect(rows[0]).toMatchObject({ currentIps: ["192.0.2.1"], observedIps: ["192.0.2.1", "192.0.2.9"], ips: ["192.0.2.1", "192.0.2.9"] });
  });
});
