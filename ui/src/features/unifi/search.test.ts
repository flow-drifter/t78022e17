import { describe, expect, it } from "vitest";
import { inventoryKey, parseInventorySearch } from "./search";

describe("UniFi inventory links", () => {
  it("separates sites, edges and object types even when IDs contain separators", () => {
    const keys = [
      inventoryKey("a/b", "c", "network", "d"),
      inventoryKey("a", "b/c", "network", "d"),
      inventoryKey("a", "b/c", "device_tag", "d"),
      inventoryKey("a", "b%2Fc", "device_tag", "d"),
    ];
    expect(new Set(keys).size).toBe(4);
    for (const record of keys) {
      const query = new URLSearchParams({ edge: "all", record });
      expect(parseInventorySearch(Object.fromEntries(new URLSearchParams(query.toString())))).toEqual({ edge: undefined, record });
    }
  });

  it("ignores malformed and oversized URL values", () => {
    expect(parseInventorySearch({ edge: [], record: {} })).toEqual({ edge: undefined, record: undefined });
    expect(parseInventorySearch({ edge: "a".repeat(129), record: "r".repeat(2049) })).toEqual({ edge: undefined, record: undefined });
  });
});
