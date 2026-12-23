// The formats the UI offers are core's (`FeedFormat`), a download module's feeds take only the
// formats it writes (#194), and two settings read a file alike by their effective options (#195).
import { describe, expect, it } from "vitest";
import doc from "@/api/openapi.json";
import fixtures from "@/test/fixtures/core.json";
import type { ModuleInfo } from "@/api/types";
import { FEED_FORMATS, LINE_FORMATS, defaultFeed, defaultFormat, allRulesOf, effectiveOptions, formatRefusal, formatsNote, moduleFormats, readsAlike } from "./feed-formats";
import { FEED_FORMAT } from "./terms";

const modules = fixtures["/download-modules"] as unknown as ModuleInfo[];
const module = (id: string) => modules.find((m) => m.id === id)!;

describe("feed formats", () => {
  it("lists exactly core's formats, each with its words", () => {
    const core = (doc as unknown as { components: { schemas: { FeedFormat: { enum: string[] } } } }).components.schemas.FeedFormat.enum;
    expect([...FEED_FORMATS].sort()).toEqual([...core].sort());
    expect(Object.keys(FEED_FORMAT).sort()).toEqual([...core].sort());
    for (const f of LINE_FORMATS) expect(core).toContain(f);
  });

  it("offers a module's feeds only the formats it writes, and every format while the module is not known", () => {
    expect(moduleFormats(module("alphamountain_threat_1000"))).toEqual(["plain"]);
    expect(moduleFormats(module("emerging_threats"))).toEqual(["plain", "suricata"]);
    expect(moduleFormats(module("misp"))).toEqual(["plain"]);
    expect(moduleFormats(module("github"))).toEqual([...FEED_FORMATS]);
    expect(moduleFormats(undefined)).toEqual([...FEED_FORMATS]);
    // A core that does not say (older): every format, and core checks the save.
    expect(moduleFormats({ id: "http" })).toEqual([...FEED_FORMATS]);
    // In the order they are offered, whatever order core lists them in.
    expect(moduleFormats({ id: "x", formats: ["plain", "adblock"] })).toEqual(["adblock", "plain"]);
  });

  it("starts a file's feed from the module's default feed, else adblock", () => {
    expect(defaultFeed(module("alphamountain_threat_1000"))).toEqual({ format: "plain" });
    expect(defaultFeed(module("emerging_threats"))).toEqual({ format: "suricata" });
    expect(defaultFeed(module("misp"))).toEqual({ format: "plain" });
    expect(defaultFeed(module("github"))).toEqual({ format: "adblock" });
    expect(defaultFeed(undefined)).toEqual({ format: "adblock" });
    expect(defaultFeed({ id: "old", default_feed: null })).toEqual({ format: "adblock" });
    // A copy: editing a new entry never changes what the next one starts with.
    const m = module("http");
    expect(defaultFeed(m)).not.toBe(m.default_feed);
  });

  it("starts the picker on the default feed's format when the module writes it, else on the first it writes", () => {
    expect(defaultFormat(module("alphamountain_threat_1000"))).toBe("plain");
    expect(defaultFormat(module("emerging_threats"))).toBe("suricata");
    expect(defaultFormat(module("github"))).toBe("adblock");
    expect(defaultFormat({ id: "x", formats: ["hosts", "plain"], default_feed: { format: "adblock" } })).toBe("hosts");
    expect(defaultFormat({ id: "x", formats: ["hosts", "plain"], default_feed: { format: "plain" } })).toBe("plain");
    expect(defaultFormat(undefined)).toBe("adblock");
  });

  it("says why fewer formats are offered, in the module's name, and nothing for a module that writes all", () => {
    expect(formatsNote(module("alphamountain_threat_1000"))).toBe("alphamountain_threat_1000 writes plain files, so its feeds read them as that.");
    expect(formatsNote(module("emerging_threats"))).toBe("emerging_threats writes plain or suricata files, so its feeds read them as one of those.");
    expect(formatsNote({ id: "x", formats: ["hosts", "plain"] })).toBe("x writes hosts or plain files, so its feeds read them as one of those.");
    expect(formatsNote(module("github"))).toBeNull();
    expect(formatsNote(module("http"))).toBeNull();
    expect(formatsNote(undefined)).toBeNull();
  });

  it("knows the save core would refuse, in core's words", () => {
    expect(formatRefusal(module("alphamountain_threat_1000"), "adblock")).toBe("a alphamountain_threat_1000 feed's format must be plain");
    expect(formatRefusal(module("emerging_threats"), "adblock")).toBe("a emerging_threats feed's format must be plain or suricata");
    expect(formatRefusal(module("emerging_threats"), "suricata")).toBeNull();
    expect(formatRefusal(module("emerging_threats"), "plain")).toBeNull();
    expect(formatRefusal({ id: "x", formats: ["hosts", "plain"] }, "adblock")).toBe("a x feed's format must be hosts or plain");
    expect(formatRefusal(module("alphamountain_threat_1000"), "plain")).toBeNull();
    expect(formatRefusal(module("github"), "hosts")).toBeNull();
    // No format given takes the module's default; an unknown module is core's to check.
    expect(formatRefusal(module("alphamountain_threat_1000"), undefined)).toBeNull();
    expect(formatRefusal(undefined, "adblock")).toBeNull();
  });

  it("reads an omitted option as its default, and gives a format only the options it has", () => {
    expect(effectiveOptions({ format: "plain" })).toEqual({ domains_as: "exact", bare_ips: "keep", literal_punycode: false });
    expect(effectiveOptions({ format: "plain", format_options: { domains_as: null } })).toEqual({ domains_as: "exact", bare_ips: "keep", literal_punycode: false });
    expect(effectiveOptions({ format: "adblock", format_options: { domains_as: "subdomains", bare_ips: "ignore" } })).toEqual({ domains_as: "subdomains", bare_ips: "ignore", literal_punycode: false, all_as_dns: false, important_all_as_dns: false });
    expect(effectiveOptions({ format: "hosts", format_options: { bare_ips: "ignore" } })).toEqual({ domains_as: "exact", literal_punycode: false });
    expect(effectiveOptions({ format: "suricata", format_options: { domains_as: "subdomains" } })).toEqual({});
    expect(readsAlike({ format: "plain" }, { format: "plain", format_options: { domains_as: "exact", bare_ips: "keep" } })).toBe(true);
    expect(readsAlike({ format: "plain", format_options: { domains_as: "exact" } }, { format: "plain", format_options: { domains_as: "subdomains" } })).toBe(false);
    expect(readsAlike({ format: "adblock" }, { format: "adblock", format_options: { bare_ips: "ignore" } })).toBe(false);
    expect(readsAlike({ format: "hosts", format_options: { bare_ips: "ignore" } }, { format: "hosts" })).toBe(true);
    expect(readsAlike({ format: "hosts" }, { format: "plain" })).toBe(false);
    expect(readsAlike({ format: "adblock" }, { format: "adblock", format_options: { literal_punycode: false, all_as_dns: false } })).toBe(true);
    expect(readsAlike({ format: "adblock" }, { format: "adblock", format_options: { all_as_dns: true } })).toBe(false);
    expect(readsAlike({ format: "adblock" }, { format: "adblock", format_options: { important_all_as_dns: true } })).toBe(false);
    expect(readsAlike({ format: "hosts" }, { format: "hosts", format_options: { literal_punycode: true } })).toBe(false);
    expect(readsAlike({ format: "plain" }, { format: "plain", format_options: { all_as_dns: true } })).toBe(true);
    expect(readsAlike({}, { format: "adblock" })).toBe(true);
  });

  it("counts an $important,all exception with the option that turns it on, and once for both", () => {
    const all = { names: 2, important: 3, important_exceptions: 1, samples: ["a.example"], important_samples: ["b.example"], important_exception_samples: ["e.example"] };
    const counts = (all_as_dns: boolean, important_all_as_dns: boolean) =>
      (["all_as_dns", "important_all_as_dns"] as const).map((o) => allRulesOf(all, o, { all_as_dns, important_all_as_dns }).count);
    expect(counts(true, false)).toEqual([3, 3]);
    expect(counts(false, true)).toEqual([2, 4]);
    expect(counts(true, true)).toEqual([2, 4]);
    // Either would turn it on.
    expect(counts(false, false)).toEqual([3, 4]);
    expect(allRulesOf(all, "all_as_dns", { all_as_dns: true })).toEqual({ count: 3, samples: ["a.example", "e.example"] });
    expect(allRulesOf({}, "all_as_dns", {})).toEqual({ count: 0, samples: [] });
  });
});
