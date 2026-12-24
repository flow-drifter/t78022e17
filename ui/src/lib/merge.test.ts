import { describe, expect, it } from "vitest";
import { deepEqual, merge3, merge3Together } from "./merge";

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

describe("merge3Together", () => {
  const base = { name: "Q", key: "K1", secret: "S1" };
  const over = (mine: object, theirs: object) => merge3Together(base, { ...base, ...mine }, { ...base, ...theirs }, ["key", "secret"]);
  it("takes the fields that belong together from one side, and the rest one by one", () => {
    expect(over({ name: "Mine" }, { key: "K3", secret: "S3" })).toEqual({ name: "Mine", key: "K3", secret: "S3" });
    expect(over({ key: "K2" }, { name: "Theirs", key: "K3", secret: "S3" })).toEqual({ name: "Theirs", key: "K2", secret: "S1" });
  });
});
