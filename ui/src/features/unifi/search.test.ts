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
  });

  it("ignores malformed and oversized URL values", () => {
    expect(parseInventorySearch({ edge: [], q: {} })).toEqual({ edge: undefined, q: undefined });
    expect(parseInventorySearch({ edge: "a".repeat(129), q: "q".repeat(129) })).toEqual({ edge: undefined, q: undefined });
  });
});
