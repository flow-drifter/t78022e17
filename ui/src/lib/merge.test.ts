import { describe, expect, it } from "vitest";
import { deepEqual, merge3, mergeKeepingMine } from "./merge";

describe("merge3 / mergeKeepingMine prototype safety", () => {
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

  it("ignores dangerous prototype segments in coupled-field paths", () => {
    const base = { a: 1, b: 1, ["__proto__"]: { polluted: "base" } };
    const mine = { a: 2, b: 1, ["__proto__"]: { polluted: "base" } };
    const theirs = { a: 1, b: 2, ["__proto__"]: { polluted: "theirs" } };
    const pollutedGroup = [["__proto__.polluted", "a"]];
    const res = mergeKeepingMine(base, mine, theirs, pollutedGroup);
    expect("polluted" in {}).toBe(false);
    expect(Object.getPrototypeOf(res.value)).toBe(Object.prototype);
    // Both sides changed the coupled group (mine changed `a`, theirs changed `__proto__.polluted`),
    // so `setAt` is invoked for `__proto__.polluted` and must leave the merged own value untouched.
    expect(Object.getOwnPropertyDescriptor(res.value, "__proto__")?.value).toEqual({ polluted: "theirs" });
    expect(res.value.a).toBe(2);
    expect(res.value.b).toBe(2);
  });
});
