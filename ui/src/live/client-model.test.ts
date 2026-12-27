// Which temporary allows count for a client, and what the page says of its gateway's inventory.
import { describe, expect, it } from "vitest";
import type { AllowGrant, TempAllowView, UnifiEdgeStatus } from "@/api/types";
import {
  buildClientInspectorNotices,
  computeClientActiveSummary,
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
    const seen = row({ seen: { id: "c1" } });
    const addressOnly = row({ mac: null, seen: {} });
    const allow = (over: object) => ({ edge: "e1", source_addr: "192.0.2.1", ...over });
    for (const [who, r, over, matches] of [
      ["its MAC", known, { device: MAC.toUpperCase() }, true],
      ["its controller id", known, { device_id: "c1" }, true],
      ["the id it was seen with", seen, { device_id: "c1" }, true],
      ["another device that has its address", known, { device: "02:00:00:00:00:02" }, false],
      ["another id", known, { device_id: "c2" }, false],
      ["another gateway", known, { edge: "e2", device: MAC }, false],
      ["its address", known, {}, true],
      ["an address it had", known, { source_addr: "192.0.2.2" }, false],
      ["an address, for a device known by its MAC alone", seen, {}, false],
      ["the address it is known by", addressOnly, { source_addr: "192.0.2.2" }, true],
      ["another address", addressOnly, { source_addr: "192.0.2.3" }, false],
    ] as const) {
      expect(matchesDeviceAllows(r, allow(over) as unknown as TempAllowView), who).toBe(matches);
      expect(matchesDeviceGrant(r, allow(over) as unknown as AllowGrant), who).toBe(matches);
    }
  });
});

describe("a client Picket doesn't list", () => {
  it("isn't taken for one that is refused", () => {
    const effective = describeClientEffective(undefined, [], true);
    expect(effective.tableText).toBe("Not listed by Picket");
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
      ).map((n) => n.key);
    expect(keys({})).toEqual([]);
    expect(keys({}, false)).toEqual(["edge-offline"]);
    expect(buildClientInspectorNotices(undefined, true)).toEqual([]);
    for (const freshness of ["stale", "expired", "missing"]) {
      // The old reading is why writes are paused.
      expect(keys({ ready: false, site: { freshness } })).toEqual([`snapshot-${freshness}`]);
    }
    for (const state of ["pending", "expired", "missing"]) expect(keys({ state })).toEqual([`assignment-${state}`]);
    expect(keys({ state: "missing", site: { freshness: "missing" } })).toEqual(["snapshot-missing"]);
    expect(keys({ ready: false })).toEqual(["controller-unready"]);
  });
});

describe("the count of active clients", () => {
  it("says when it can be higher", () => {
    const row = (queries?: number) => ({ seen: queries === undefined ? undefined : { queries } }) as unknown as CombinedClientRow;
    const all = [row(3), row(1), row(0), row()];
    const count = (over: object) =>
      computeClientActiveSummary({
        allRows: all,
        visibleRows: all.slice(1),
        isFiltered: false,
        firstPageTotal: undefined,
        scanComplete: true,
        hasNextPage: false,
        inventoryComplete: true,
        ...over,
      });
    for (const [over, activeCount, atLeast] of [
      [{}, 2, false],
      [{ firstPageTotal: 7 }, 7, false],
      [{ firstPageTotal: 7, hasNextPage: true }, 7, false],
      [{ hasNextPage: true }, 2, true],
      [{ scanComplete: false }, 2, true],
      [{ isFiltered: true, firstPageTotal: 7 }, 1, false],
      [{ isFiltered: true, hasNextPage: true, firstPageTotal: 7 }, 1, true],
      [{ isFiltered: true, scanComplete: false }, 1, true],
    ] as const) {
      expect(count(over), JSON.stringify(over)).toEqual({ activeCount, activeBound: { atLeast, approximate: false } });
    }
    expect(count({ inventoryComplete: false }).activeBound.approximate).toBe(true);
  });
});
