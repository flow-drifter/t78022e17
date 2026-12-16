import { describe, expect, it } from "vitest";
import { displayValue, escapeControl, escapeControlKeepLines, prettyJson, hostOf } from "./text";

describe("escapeControl (core.md §12: control characters shown escaped)", () => {
  it("escapes C0, DEL, C1 and bidi/zero-width characters", () => {
    expect(escapeControl("a\u0000b\u0007c\u007fd\u0085")).toBe("a\\x00b\\x07c\\x7fd\\x85");
    expect(escapeControl("evil\u202etxt.exe")).toBe("evil\\u{202e}txt.exe");
    expect(escapeControl("zero\u200bwidth")).toBe("zero\\u{200b}width");
    expect(escapeControl("tab\tnew\nline\r")).toBe("tab\\tnew\\nline\\r");
  });
  it("leaves ordinary text, quotes, backslashes and markup alone (React escapes markup)", () => {
    expect(escapeControl('<img src=x onerror=alert(1)> "q" \\ ü 日本')).toBe('<img src=x onerror=alert(1)> "q" \\ ü 日本');
  });
  it("keeps line breaks where asked", () => {
    expect(escapeControlKeepLines("a\u0001\nb")).toBe("a\\x01\nb");
  });
  it("renders JSON values escaped", () => {
    expect(displayValue({ a: "\u202e" })).toBe('{"a":"\\u{202e}"}');
    expect(prettyJson({ a: 1 })).toBe('{\n  "a": 1\n}');
  });
});

it("names the host of an address, never the credentials in it", () => {
  expect(hostOf("https://user:pa@ss@api.example.com:8443/v1?q={name}")).toBe("api.example.com:8443");
  expect(hostOf("https://{zone}.example.com/x")).toBe("{zone}.example.com");
  expect(hostOf("not an address")).toBe("not an address");
});
