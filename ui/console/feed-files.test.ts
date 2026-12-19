import { describe, expect, it } from "vitest";
import {
  appendSource,
  importedSource,
  parseList,
  ruleValue,
  sourceRows,
  writeSource,
} from "./feed-files";

describe("console feed-files parsing and source preservation", () => {
  it("strips inline comments in ruleValue while preserving source lines on round-trip", () => {
    const raw = "\ufeff# Header comment\n0.0.0.0   Ads.Example.COM   # tracker\n127.0.0.1\tmetrics.example.net\n";
    const parsed = sourceRows(raw, "hosts");
    expect(parsed.header).toBe("\ufeff");
    expect(parsed.rows).toHaveLength(3);
    expect(parsed.rows[0]?.comment).toBe(true);
    expect(ruleValue(parsed.rows[1]?.text ?? "", "hosts")).toBe("0.0.0.0   Ads.Example.COM");
    expect(ruleValue(parsed.rows[2]?.text ?? "", "hosts")).toBe("127.0.0.1\tmetrics.example.net");
    expect(writeSource(parsed.rows, "hosts", parsed)).toBe(raw);
    expect(parseList(raw, "hosts")).toEqual([
      { text: "0.0.0.0   Ads.Example.COM", name: "ads.example.com", does: "block" },
      { text: "127.0.0.1\tmetrics.example.net", name: "metrics.example.net", does: "block" },
    ]);
  });

  it("handles long whitespace runs with and without inline comments in linear time", () => {
    const spaces = " ".repeat(50_000);
    const hostsWithComment = `0.0.0.0${spaces}tracker.example.org${spaces}# inline note`;
    const hostsNoComment = `0.0.0.0${spaces}tracker.example.org${spaces}`;
    const plainWithComment = `tracker.example.org${spaces}# note`;
    const plainNoComment = `tracker.example.org${spaces}`;

    const start = performance.now();
    expect(ruleValue(hostsWithComment, "hosts")).toBe(`0.0.0.0${spaces}tracker.example.org`);
    expect(ruleValue(hostsNoComment, "hosts")).toBe(hostsNoComment);
    expect(ruleValue(plainWithComment, "plain")).toBe("tracker.example.org");
    expect(ruleValue(plainNoComment, "plain")).toBe(plainNoComment);
    expect(parseList(hostsWithComment, "hosts")).toEqual([
      { text: `0.0.0.0${spaces}tracker.example.org`, name: "tracker.example.org", does: "block" },
    ]);
    expect(parseList(hostsNoComment, "hosts")).toEqual([
      { text: `0.0.0.0${spaces}tracker.example.org`, name: "tracker.example.org", does: "block" },
    ]);
    expect(parseList(plainWithComment, "plain")).toEqual([
      { text: "tracker.example.org", name: "tracker.example.org", does: "block" },
    ]);
    expect(parseList(plainNoComment, "plain")).toEqual([
      { text: "tracker.example.org", name: "tracker.example.org", does: "block" },
    ]);
    expect(performance.now() - start).toBeLessThan(1000);
  });

  it("parses adblock, suricata and MISP warning lists and rejects malformed lines", () => {
    expect(parseList("||ads.example.com^", "adblock")).toEqual([
      { text: "||ads.example.com^", name: "ads.example.com", does: "block", cname: undefined },
    ]);
    expect(parseList("@@||safe.example.com^", "adblock")).toEqual([
      { text: "@@||safe.example.com^", name: "safe.example.com", does: "allow", cname: undefined },
    ]);
    expect(
      parseList('alert dns any any -> any any (dns.query; content:"bad.example"; endswith; sid:1;)', "suricata"),
    ).toEqual([
      {
        text: 'alert dns any any -> any any (dns.query; content:"bad.example"; endswith; sid:1;)',
        name: "bad.example",
        does: "block",
      },
    ]);
    expect(() => parseList("not a valid hosts line with spaces", "hosts")).toThrow(/Unsupported hosts rule/);
    const misp = JSON.stringify({
      name: "Test warning list",
      type: "hostname",
      list: ["Example.NET"],
    });
    expect(parseList(misp, "misp-warninglist")).toEqual([
      { text: "Example.NET", name: "example.net", does: "block", mispType: "hostname" },
    ]);
  });

  it("appends source lines and strips export headers without touching plain source", () => {
    expect(appendSource("a.example\n", "b.example\n")).toBe("a.example\nb.example\n");
    expect(appendSource("a.example", "b.example")).toBe("a.example\nb.example");
    expect(importedSource("a.example\n", "plain")).toBe("a.example\n");
    const jsonExport = JSON.stringify({
      picket_feed_export: 1,
      format: "plain",
      entries: [{ raw: "a.example" }],
    });
    expect(importedSource(jsonExport, "plain")).toBeUndefined();
  });
});
