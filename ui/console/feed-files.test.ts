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

  it("takes the comment lines Core gives, and writes an edited // comment with the format's own marker", () => {
    const raw = "// my notes\nads.example.com\n//t100.ru^$third-party\n  //tracker.example.com\n";
    const parsed = sourceRows(raw, "plain", [1, 4]);
    expect(parsed.rows.map((r) => [r.comment, r.text])).toEqual([
      [true, "my notes"],
      [false, "ads.example.com"],
      [false, "//t100.ru^$third-party"],
      [true, "tracker.example.com"],
    ]);
    expect(writeSource(parsed.rows, "plain", parsed)).toBe(raw);
    const edited = parsed.rows.map((r, i) => (i === 0 ? { ...r, text: "t100.ru^$third-party" } : i === 3 ? { ...r, comment: false } : r));
    expect(writeSource(edited, "plain", parsed)).toBe(
      "# t100.ru^$third-party\nads.example.com\n//t100.ru^$third-party\n  tracker.example.com\n",
    );
    const note = sourceRows("#note\n", "adblock");
    expect(writeSource(note.rows.map((r) => ({ ...r, text: "@#.ad" })), "adblock", note)).toBe("! @#.ad\n");
    // Nor does an edit make a directive of a comment, which would switch off the browser rules after it.
    const off = sourceRows("//#if false\n! note\n!#endif\n", "adblock", [1, 2, 3]);
    expect(writeSource(off.rows, "adblock", off)).toBe("//#if false\n! note\n!#endif\n");
    expect(writeSource(off.rows.map((r) => ({ ...r, text: "#if enabled" })), "adblock", off)).toBe(
      "# #if enabled\n# #if enabled\n# #if enabled\n",
    );
    // Before Core has read a file, a // line is not taken for a comment.
    expect(sourceRows(raw, "plain").rows.map((r) => r.comment)).toEqual([false, false, false, false]);
  });

  it("handles valid inline comments, tabs, missing markers, and long malformed lines in linear time", () => {
    // Valid comments with spaces, tabs, NBSP, and end-of-line markers.
    expect(ruleValue("0.0.0.0 example.org # hosts note", "hosts")).toBe("0.0.0.0 example.org");
    expect(ruleValue("0.0.0.0\texample.org\t# tab hosts note", "hosts")).toBe("0.0.0.0\texample.org");
    expect(ruleValue("0.0.0.0 example.org #", "hosts")).toBe("0.0.0.0 example.org");
    expect(ruleValue("0.0.0.0\u00a0example.org\u00a0# nbsp hosts note", "hosts")).toBe("0.0.0.0\u00a0example.org");
    expect(ruleValue("example.org # hash note", "plain")).toBe("example.org");
    expect(ruleValue("example.org #", "plain")).toBe("example.org");
    expect(ruleValue("example.org\t! bang note", "plain")).toBe("example.org");
    expect(ruleValue("example.org\t; semi note", "plain")).toBe("example.org");
    expect(ruleValue("example.org\u00a0# nbsp plain note", "plain")).toBe("example.org");

    // Missing, non-format, or glued comment markers stay intact.
    expect(ruleValue("0.0.0.0 example.org", "hosts")).toBe("0.0.0.0 example.org");
    expect(ruleValue("0.0.0.0 example.org ! not a hosts comment", "hosts")).toBe(
      "0.0.0.0 example.org ! not a hosts comment",
    );
    expect(ruleValue("0.0.0.0 example.org ; not a hosts comment", "hosts")).toBe(
      "0.0.0.0 example.org ; not a hosts comment",
    );
    expect(ruleValue("example.org#notcomment", "plain")).toBe("example.org#notcomment");
    expect(ruleValue("example.org!notcomment", "plain")).toBe("example.org!notcomment");
    expect(ruleValue("example.org;notcomment", "plain")).toBe("example.org;notcomment");

    expect(
      parseList("0.0.0.0\talpha.example\t# comment\n127.0.0.1   beta.example   # note", "hosts").map((r) => r.name),
    ).toEqual(["alpha.example", "beta.example"]);
    expect(
      parseList("one.example\t# hash\ntwo.example\t! bang\nthree.example\t; semi", "plain").map((r) => r.name),
    ).toEqual(["one.example", "two.example", "three.example"]);
    expect(() => parseList("0.0.0.0 example.org ! not a hosts comment", "hosts")).toThrow(/Unsupported hosts rule/);
    expect(() => parseList("example.org#notcomment", "plain")).toThrow(/Unsupported plain rule/);

    const spaces = " ".repeat(50_000);
    const tabs = "\t".repeat(50_000);
    const hostsWithComment = `0.0.0.0${spaces}tracker.example.org${spaces}# inline note`;
    const hostsNoComment = `0.0.0.0${spaces}tracker.example.org${spaces}`;
    const hostsMalformed = `0.0.0.0${spaces}tracker.example.org${spaces}extra`;
    const hostsTabMalformed = `0.0.0.0${tabs}tracker.example.org${tabs}! not-hosts-comment`;
    const plainWithComment = `tracker.example.org${spaces}# note`;
    const plainNoComment = `tracker.example.org${spaces}`;
    const plainMalformed = `tracker.example.org${spaces}extra`;
    const plainTabMalformed = `tracker.example.org${tabs}extra`;

    const start = performance.now();
    expect(ruleValue(hostsWithComment, "hosts")).toBe(`0.0.0.0${spaces}tracker.example.org`);
    expect(ruleValue(hostsNoComment, "hosts")).toBe(hostsNoComment);
    expect(ruleValue(hostsMalformed, "hosts")).toBe(hostsMalformed);
    expect(ruleValue(hostsTabMalformed, "hosts")).toBe(hostsTabMalformed);
    expect(ruleValue(plainWithComment, "plain")).toBe("tracker.example.org");
    expect(ruleValue(plainNoComment, "plain")).toBe(plainNoComment);
    expect(ruleValue(plainMalformed, "plain")).toBe(plainMalformed);
    expect(ruleValue(plainTabMalformed, "plain")).toBe(plainTabMalformed);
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
    expect(() => parseList(hostsMalformed, "hosts")).toThrow(/Unsupported hosts rule/);
    expect(() => parseList(hostsTabMalformed, "hosts")).toThrow(/Unsupported hosts rule/);
    expect(() => parseList(plainMalformed, "plain")).toThrow(/Unsupported plain rule/);
    expect(() => parseList(plainTabMalformed, "plain")).toThrow(/Unsupported plain rule/);
    expect(performance.now() - start).toBeLessThan(3000);
  });

  it("handles leading UTF-8 BOM consistently for Picket JSON and MISP imports while preserving line-oriented formatting", () => {
    const plainJsonExport =
      "\ufeff" +
      JSON.stringify({
        picket_feed_export: 1,
        feed: { format: "plain", format_options: { domains_as: "subdomains" } },
        entries: [{ raw: "Tracker.Example.ORG" }],
      });
    expect(
      parseList(plainJsonExport, "plain", { format: "plain", format_options: { domains_as: "subdomains" } }, true),
    ).toEqual([{ text: "Tracker.Example.ORG", name: "tracker.example.org", does: "block" }]);
    expect(importedSource(plainJsonExport, "plain")).toBeUndefined();

    const mispList =
      "\ufeff" +
      JSON.stringify({
        name: "BOM warning list",
        type: "hostname",
        list: ["Safe.Example.NET"],
      });
    expect(parseList(mispList, "misp-warninglist")).toEqual([
      { text: "Safe.Example.NET", name: "safe.example.net", does: "block", mispType: "hostname" },
    ]);
    expect(importedSource(mispList, "misp-warninglist")).toBeUndefined();

    const mispExport =
      "\ufeff" +
      JSON.stringify({
        name: "BOM MISP export",
        type: "cidr",
        picket_feed: { format: "misp-warninglist", format_options: {}, misp_type: "cidr" },
        list: ["192.0.2.0/24"],
      });
    expect(parseList(mispExport, "misp-warninglist")).toEqual([
      { text: "192.0.2.0/24", name: "", does: "block", recordKind: "ip", mispType: "cidr" },
    ]);

    const mispJsonExport =
      "\ufeff" +
      JSON.stringify({
        picket_feed_export: 1,
        feed: { format: "misp-warninglist", format_options: {}, misp_type: "hostname" },
        entries: [{ raw: "Exported.Example.ORG" }],
      });
    expect(parseList(mispJsonExport, "misp-warninglist")).toEqual([
      { text: "Exported.Example.ORG", name: "exported.example.org", does: "block", mispType: "hostname" },
    ]);

    const rawLineList = "\ufeff# Leading comment\r\n  alpha.example   # note\r\n\r\n  beta.example\r\n";
    expect(parseList(rawLineList, "plain").map((r) => r.name)).toEqual(["alpha.example", "beta.example"]);
    expect(importedSource(rawLineList, "plain")).toBe(rawLineList);
    const parsedRows = sourceRows(rawLineList, "plain");
    expect(writeSource(parsedRows.rows, "plain", parsedRows)).toBe(rawLineList);

    const bomFileExport = [
      "\ufeff! picket-feed-export: 1",
      "! feed: f1",
      "! name: Plain",
      "! format: plain",
      '! format_options: {"domains_as":"subdomains"}',
      "! category: mixed",
      "",
      "  alpha.example  # keep indentation",
      "",
    ].join("\r\n");
    expect(
      parseList(bomFileExport, "plain", { format: "plain", format_options: { domains_as: "subdomains" } }, true).map(
        (r) => r.name,
      ),
    ).toEqual(["alpha.example"]);
    expect(importedSource(bomFileExport, "plain")).toBe("\ufeff  alpha.example  # keep indentation\r\n");

    const emptyBomFileExport = [
      "\ufeff! picket-feed-export: 1",
      "! feed: f1",
      "! name: Plain",
      "! format: plain",
      "! format_options: {}",
      "! category: mixed",
      "",
      "",
    ].join("\r\n");
    expect(() => parseList(emptyBomFileExport, "plain", undefined, true)).toThrow(/at least one rule/);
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
