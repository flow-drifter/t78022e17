import { describe, expect, it } from "vitest";
import { splitEntry, splitRecord, splitRule, withComment } from "./rule-comment";

describe("the comment at the end of a rule's line", () => {
  it.each([
    ["@@||github.com^  # False positive", "@@||github.com^", "False positive"],
    ["||github.com^\t#x # y", "||github.com^", "x # y"],
    ["203.0.113.0/24 # range", "203.0.113.0/24", "range"],
    ["||github.com^  # see a##b", "||github.com^", "see a##b"],
    [String.raw`@@/^ad #\d/ # allowed`, String.raw`@@/^ad #\d/`, "allowed"],
    [String.raw`/^ad[s/]\.x #\d/ # pattern`, String.raw`/^ad[s/]\.x #\d/`, "pattern"],
  ])("is split off %s", (line, rule, comment) => {
    expect(splitRule(line)).toEqual({ rule, comment });
  });

  it.each(["||github.com^", "||github.com^#x", "example.org##.ad #top", "a.example, b.example##.ad #top", String.raw`/ad #\d/`])(
    "isn't read into %s",
    (line) => {
      expect(splitRule(line)).toEqual({ rule: line, comment: "" });
    },
  );

  it.each([
    ["ads.example ; note", "ads.example", "note"],
    ["192.0.2.1\t!note # x", "192.0.2.1", "note # x"],
    ["||ads.example^ !-- not sure", "||ads.example^", "not sure"],
    ["||ads.example^ # note", "||ads.example^", "note"],
    ["ads.example ;", "ads.example", ""],
  ])("of an entry is what Core leaves out: %s", (raw, rule, comment) => {
    expect(splitEntry({ raw, rule })).toEqual({ rule, comment });
  });

  it("of an entry isn't looked for here", () => {
    expect(splitEntry({ raw: "##.a ; b" })).toEqual({ rule: "##.a ; b", comment: "" });
  });

  it("isn't looked for in a signature or a warning list", () => {
    const text = 'alert dns any any -> any any (content:"a # b"; sid:1;)';
    expect(splitRecord(text, "suricata")).toEqual({ rule: text, comment: "" });
    expect(splitRecord("a # b", "hosts")).toEqual({ rule: "a", comment: "b" });
  });

  it("is saved trimmed and on the rule's line, and left out when empty", () => {
    expect(withComment("||a.example^", " broke\nthe shop ")).toBe("||a.example^  # broke the shop");
    expect(withComment("||a.example^", "  ")).toBe("||a.example^");
  });
});
