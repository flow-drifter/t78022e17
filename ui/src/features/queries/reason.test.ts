import { describe, expect, it } from "vitest";
import { reasonWords, stageText } from "./reason";
import { addressKey, filterCount, logFilters, parseQueriesSearch } from "./search";

// A record's reason in words (DESIGN §6.11) and the Queries page's URL state (§5).

describe("why a query got its decision", () => {
  it("names the bundle and the entry, and says whether it blocked, allowed or rewrote", () => {
    const block = reasonWords("block", { step: 3, bundle: "b1", key: "ads.example" }, "kids");
    expect(block.short).toBe("Block bundle");
    expect(block.subject).toEqual({ kind: "bundle", id: "b1" });
    expect(block.sentence).toBe("The block bundle b1 matched on the entry ads.example, and the profile kids uses that bundle, so the query was blocked.");
    expect(reasonWords("allow", { step: 2, bundle: "ok" }).sentence).toBe("The allow bundle ok matched, so the query was answered even if a block bundle lists the name.");
    expect(reasonWords("rewrite", { bundle: "b1" }).short).toBe("Rewrite rule");
  });

  it("says an exception rule passed the name over its own bundle only, not that an allow bundle matched", () => {
    // Step 3 with an answer: an exception inside a block bundle (edge dns/filter.rs `ladder`).
    const r = reasonWords("allow", { step: 3, bundle: "b1", key: "ads.example" }, "kids");
    expect(r.short).toBe("Exception rule");
    expect(r.subject).toEqual({ kind: "bundle", id: "b1" });
    expect(r.sentence).toBe("An exception rule in the block bundle b1 matched on the entry ads.example, which passes the name over that bundle only. No other block bundle of the profile kids blocked it, so the query was answered.");
    expect(reasonWords("allow", { step: 2, bundle: "b1" }).short).toBe("Allow bundle");
  });

  it("says when the match was not on the name asked for, with what matched", () => {
    const r = reasonWords("block", { bundle: "b1", stage: "cname", value: "tracker.example" });
    expect(r.sentence).toContain("It matched a name the answer pointed to (CNAME) (tracker.example), not the name asked for.");
    expect(reasonWords("block", { bundle: "b1", stage: "query" }).sentence).not.toContain("not the name asked for");
    expect(reasonWords("block", { bundle: "b1", cold: true }).sentence).toContain("on-disk part");
  });

  it("names a lookup provider, a temporary allow, a forward zone and a name the edge answers", () => {
    expect(reasonWords("block", { kind: "lookup", provider: "lp1" })).toMatchObject({ short: "Lookup provider", subject: { kind: "provider", id: "lp1" } });
    expect(reasonWords("allow", { kind: "temp_allow", allow_id: "a-7" })).toMatchObject({ short: "Temporary allow", subject: { kind: "allow", id: "a-7" } });
    expect(reasonWords("allow", { kind: "forward" }).short).toBe("Forward zone");
    expect(reasonWords("allow", { kind: "local" }).short).toBe("Answered by the edge");
  });

  it("says what is known when no reason was reported, and never invents a rule", () => {
    expect(reasonWords("allow", null).short).toBe("No rule matched");
    expect(reasonWords("allow", { step: 6 }, "kids").sentence).toBe("No rule of the bundles the profile kids uses matched, so the query was answered normally.");
    expect(reasonWords("refused", undefined).short).toBe("Not admitted");
    expect(reasonWords("servfail", null).short).toBe("No answer");
    expect(reasonWords("block", null).short).toBe("Not reported");
    expect(reasonWords("block", {}).short).toBe("Not reported");
    expect(reasonWords("block", "text").short).toBe("Not reported");
  });

  it("puts every stage in words, also one it does not know", () => {
    expect(stageText("answer_ip")).toBe("an address in the answer");
    expect(stageText("svcb")).toBe("a target in the answer (SVCB/HTTPS)");
    expect(stageText("new_stage")).toBe("the new stage stage");
    expect(stageText(undefined)).toBe("the query");
  });
});

describe("the page's state in the URL", () => {
  it("reads the range, the scope, the filters and the open record", () => {
    const s = parseQueriesSearch({ range: "6h", tz: "utc", edge: "e-1", device: "tablet", name: "ads.example", match: "exact", decision: "block", profile: "kids", bundle: "b1", record: "e-1:42" });
    expect(s).toMatchObject({ range: "6h", tz: "utc", edge: "e-1", device: "tablet", name: "ads.example", match: "exact", decision: "block", profile: "kids", bundle: "b1", record: "e-1:42" });
    expect(filterCount(s)).toBe(6);
  });

  it("reads the old query log's names for the same things, and drops what is no value", () => {
    const s = parseQueriesSearch({ window: "72h", qname: "ads.example", match: "glob", device: 7, name: "" });
    expect(s).toMatchObject({ range: "72h", name: "ads.example", device: "7" });
    expect(parseQueriesSearch({ client: "192.168.1.20", source_addr: "192.168.1.20" }).source).toBeUndefined();
    expect(s.match).toBeUndefined();
    expect(parseQueriesSearch({ name: "x".repeat(2000) }).name).toBeUndefined();
    // The range and the zone are not filters.
    expect(filterCount(parseQueriesSearch({ range: "1h", tz: "utc" }))).toBe(0);
  });

  it("sends the filters under core's names, and a name as a suffix unless the URL says otherwise", () => {
    expect(logFilters(parseQueriesSearch({ source: "192.168.1.20", name: "ads.example", device: "tablet" }))).toMatchObject({ source_addr: "192.168.1.20", qname: "ads.example", match: "suffix", device: "tablet" });
    expect(logFilters(parseQueriesSearch({ name: "ads.example", match: "substring" })).match).toBe("substring");
    expect(logFilters(parseQueriesSearch({})).match).toBeUndefined();
  });

  it("sends a device by its key, an address key included, and a source address as the source (A-60)", () => {
    for (const address of ["192.168.1.20", "2001:db8::20"]) {
      const f = logFilters(parseQueriesSearch({ device: address }));
      expect(f.device).toBe(address);
      expect(f.source_addr).toBeUndefined();
      expect(addressKey(address)).toBe(address);
    }
    expect(logFilters(parseQueriesSearch({ device: "02:aa:bb:cc:dd:01" }))).toMatchObject({ device: "02:aa:bb:cc:dd:01", source_addr: undefined });
    expect(logFilters(parseQueriesSearch({ device: "tablet" }))).toMatchObject({ device: "tablet", source_addr: undefined });
    // Both are sent as they are: core answers what matches both.
    expect(logFilters(parseQueriesSearch({ device: "192.168.1.20", source: "192.168.1.99" }))).toMatchObject({ device: "192.168.1.20", source_addr: "192.168.1.99" });
    expect(addressKey(undefined)).toBeNull();
  });
});
