import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { TEXT_SIZES, cn } from "./utils";

const css = readFileSync(path.resolve(__dirname, "../index.css"), "utf8");

describe("cn with the type scale", () => {
  it("keeps a type-scale size beside a text colour", () => {
    for (const size of TEXT_SIZES) expect(cn(`text-${size}`, "text-muted-foreground")).toBe(`text-${size} text-muted-foreground`);
  });

  it("lets a later size replace an earlier one, and a later colour an earlier colour", () => {
    expect(cn("text-body", "text-small")).toBe("text-small");
    expect(cn("text-sm", "text-body")).toBe("text-body");
    expect(cn("text-foreground text-small", "text-muted-foreground")).toBe("text-small text-muted-foreground");
  });

  it("knows exactly the sizes the stylesheet defines", () => {
    const defined = [...css.matchAll(/--text-([a-z]+):/g)].map((m) => m[1]).sort();
    expect(defined).toEqual([...TEXT_SIZES].sort());
  });

  it("has no size named like a colour, which would set both at once", () => {
    const colours = new Set([...css.matchAll(/--color-([a-z0-9-]+):/g)].map((m) => m[1]));
    for (const size of TEXT_SIZES) expect(colours.has(size), `text-${size} is also a colour`).toBe(false);
  });
});
