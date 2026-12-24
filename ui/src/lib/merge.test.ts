import { describe, expect, it } from "vitest";
import { deepEqual, merge3 } from "./merge";

describe("merge3 prototype safety", () => {
  it("preserves an own __proto__ JSON key without altering the result prototype", () => {
    const base = { a: 1, b: 2 };
    const mine = { a: 1, b: 3, ["__proto__"]: { polluted: true } };
    const theirs = { a: 4, b: 2 };

    const merged = merge3(base, mine, theirs);
    expect(Object.getPrototypeOf(merged)).toBe(Object.prototype);
    expect(Object.hasOwn(merged, "__proto__")).toBe(true);
    expect(Object.getOwnPropertyDescriptor(merged, "__proto__")?.value).toEqual({ polluted: true });
    expect("polluted" in merged).toBe(false);
    expect("polluted" in {}).toBe(false);
    expect(merged.a).toBe(4);
    expect(merged.b).toBe(3);
  });

  it("compares only own properties in deepEqual", () => {
    const withOwn = { toString: "custom" };
    const empty: Record<string, unknown> = {};
    expect(deepEqual(withOwn, empty)).toBe(false);
    expect(deepEqual(empty, withOwn)).toBe(false);
  });
});
