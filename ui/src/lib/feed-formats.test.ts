// The formats the UI offers are core's (`FeedFormat`), a download module's feeds take only the
// formats it writes (#194), and an option left out reads as its default (#195).
import { describe, expect, it } from "vitest";
import doc from "@/api/openapi.json";
import fixtures from "@/test/fixtures/core.json";
import type { ModuleInfo } from "@/api/types";
import { FEED_FORMATS, allRulesOf, effectiveOptions, formatsNote, moduleFormats } from "./feed-formats";
import { FEED_FORMAT } from "./terms";

const modules = fixtures["/download-modules"] as unknown as ModuleInfo[];
const module = (id: string) => modules.find((m) => m.id === id)!;

describe("feed formats", () => {
  it("lists exactly core's formats, each with its words", () => {
    const core = (doc as unknown as { components: { schemas: { FeedFormat: { enum: string[] } } } }).components.schemas.FeedFormat.enum;
    expect([...FEED_FORMATS].sort()).toEqual([...core].sort());
    expect(Object.keys(FEED_FORMAT).sort()).toEqual([...core].sort());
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

  it("says why fewer formats are offered, in the module's name, and nothing for a module that writes all", () => {
    expect(formatsNote(module("alphamountain_threat_1000"))).toBe("alphamountain_threat_1000 writes plain files, so its feeds read them as that.");
    expect(formatsNote(module("emerging_threats"))).toBe("emerging_threats writes plain or suricata files, so its feeds read them as one of those.");
    expect(formatsNote({ id: "x", formats: ["hosts", "plain"] })).toBe("x writes hosts or plain files, so its feeds read them as one of those.");
    // A plugin names itself.
    expect(formatsNote({ id: "x", name: "Lists\u202e", formats: ["plain"] })).toBe("Lists\\u{202e} writes plain files, so its feeds read them as that.");
    expect(formatsNote(module("github"))).toBeNull();
    expect(formatsNote(module("http"))).toBeNull();
    expect(formatsNote(undefined)).toBeNull();
  });

  it("reads an omitted option as its default, and gives a format only the options it has", () => {
    expect(effectiveOptions({ format: "plain" })).toEqual({ domains_as: "exact", bare_ips: "keep", literal_punycode: false });
    expect(effectiveOptions({ format: "plain", format_options: { domains_as: null } })).toEqual({ domains_as: "exact", bare_ips: "keep", literal_punycode: false });
    expect(effectiveOptions({ format: "adblock", format_options: { domains_as: "subdomains", bare_ips: "ignore" } })).toEqual({ domains_as: "subdomains", bare_ips: "ignore", literal_punycode: false, all_as_dns: false, important_all_as_dns: false });
    expect(effectiveOptions({ format: "hosts", format_options: { bare_ips: "ignore" } })).toEqual({ domains_as: "exact", literal_punycode: false });
    expect(effectiveOptions({ format: "suricata", format_options: { domains_as: "subdomains" } })).toEqual({});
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
