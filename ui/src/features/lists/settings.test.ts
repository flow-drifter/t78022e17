// A setting's value in words (`sayValue`), as the provenance line and the change notes show it.
import { describe, expect, it } from "vitest";
import { sayValue } from "./settings";

describe("a setting's value in words", () => {
  it("shows a percent with two decimals, or the control's word for none", () => {
    const percent = { control: { kind: "percent" as const, none: "never rejected for a drop" } };
    expect(sayValue(percent, 0.125)).toBe("12.50 %");
    expect(sayValue(percent, 1)).toBe("100.00 %");
    expect(sayValue(percent, 0)).toBe("0.00 %");
    expect(sayValue(percent, null)).toBe("never rejected for a drop");
    expect(sayValue({ control: { kind: "percent" as const } }, undefined)).toBe("none");
  });
});
