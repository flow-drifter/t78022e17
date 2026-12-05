import { describe, expect, it } from "vitest";
import { refWords } from "./model";

describe("refWords", () => {
  it("names a network by its id where the id is an object member's name (CodeRabbit)", () => {
    expect(refWords({ network: "constructor" })).toBe("constructor");
    expect(refWords({ network: "everyone" })).toBe("Everyone");
  });
});
