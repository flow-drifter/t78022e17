import { describe, expect, it } from "vitest";
import { nextRuns, parseCron } from "./cron";
import { formatBytes, formatSeconds, timeOrder } from "./format";
import { ruleFor, ruleSafe } from "@/features/bundles/rule";
import { importBody, inspectFile, inspectImport, textWithoutBom, topLevelKeys, withoutBom } from "./import-file";
import { dohUrl, dotName, encryptedDns } from "@/features/network/edge-dns";

describe("cron (self-test schedules)", () => {
  it("reads 5-field expressions and gives the next runs in UTC", () => {
    expect(parseCron("0 * * * *")).not.toBeNull();
    expect(parseCron("61 * * * *")).toBeNull();
    expect(parseCron("bad")).toBeNull();
    const runs = nextRuns("0 * * * *", 2, new Date("2026-11-23T10:15:00Z"))!;
    expect(runs.map((d) => d.toISOString())).toEqual(["2026-11-23T11:00:00.000Z", "2026-11-23T12:00:00.000Z"]);
    expect(nextRuns("30 6 * * mon", 1, new Date("2026-11-23T10:00:00Z"))![0]!.toISOString()).toBe("2026-11-30T06:30:00.000Z");
  });

  it.each(["*/15/2", "*/15/", "1-9-10", "1-9-", "0,1-9-10/2"])("rejects extra components in %s", (minute) => {
    expect(parseCron(minute + " * * * *")).toBeNull();
    expect(nextRuns(minute + " * * * *")).toBeNull();
  });

  it("keeps valid steps and ranges", () => {
    expect([...parseCron("*/15 * * * *")!.minute]).toEqual([0, 15, 30, 45]);
    expect([...parseCron("1-9/2 * * * mon-fri")!.minute]).toEqual([1, 3, 5, 7, 9]);
  });

  it("rejects Object.prototype property names in macros and named fields", () => {
    for (const bad of ["constructor", "toString", "__proto__", "@constructor", "@toString", "@__proto__", "0 0 1 constructor *", "0 0 * * toString", "0 0 * * __proto__"]) {
      expect(parseCron(bad), bad).toBeNull();
      expect(nextRuns(bad, 1, new Date("2026-11-23T10:00:00Z")), bad).toBeNull();
    }
  });
});

describe("formatting", () => {
  it("orders times within one millisecond, however many digits they have", () => {
    expect(timeOrder("2026-12-24T10:00:00.1234Z", "2026-12-24T10:00:00.12345Z")).toBeLessThan(0);
    expect(timeOrder("2026-12-24T10:00:00.123450Z", "2026-12-24T10:00:00.12345Z")).toBe(0);
    expect(timeOrder(null, "2026-12-24T10:00:00Z")).toBeLessThan(0);
  });
  it("formats sizes and spans", () => {
    expect(formatBytes(1536)).toBe("1.5 KiB");
    expect(formatSeconds(7200)).toBe("2.0 h");
  });
});

describe("one-click rules", () => {
  it("refuses names that could turn into another rule", () => {
    expect(ruleSafe("ads.example.com")).toBe(true);
    expect(ruleSafe("evil.com$dnsrewrite=1.2.3.4")).toBe(false);
    expect(ruleSafe("a^|b")).toBe(false);
    expect(ruleSafe("two words")).toBe(false);
    expect(ruleFor("allow", "Ads.Example.")).toBe("@@||ads.example^");
    expect(ruleFor("block", "ads.example")).toBe("||ads.example^");
  });
});

describe("feed imports (api.md §7, feeds.md §4)", () => {
  // A chosen file comes with what its head showed (as the dialog's inspectFile gives it).
  const body = async (text: string, file = false) => {
    const f = file ? new File([text], "x", { type: "text/x-anything" }) : null;
    const b = (await importBody({ file: f, text: f ? "" : text, info: f ? await inspectFile(f) : null })).body;
    return { type: b.type, text: await b.text() };
  };

  it("sends a JSON export as JSON and anything else, a MISP list included, as the file itself", async () => {
    const exp = JSON.stringify({ picket_feed_export: 1, feed: { id: "x" }, entries: [] });
    expect(await body(exp)).toEqual({ type: "application/json", text: exp });
    expect(await body(exp, true)).toEqual({ type: "application/json", text: exp });
    expect(await body("ads.example\n")).toEqual({ type: "text/plain;charset=utf-8", text: "ads.example\n" });
    expect(await body('{"name": "misp list"}')).toEqual({ type: "text/plain;charset=utf-8", text: '{"name": "misp list"}' });
    expect(await body('{"name": "misp list"}', true)).toEqual({ type: "application/octet-stream", text: '{"name": "misp list"}' });
  });

  it("sends a chosen file as it is: no copy, no escaping", async () => {
    const text = 'a "quoted" \\ line\twith tab\n\u0001ctl é 😀\n'.repeat(5000);
    expect(await body(text, true)).toEqual({ type: "application/octet-stream", text });
  });

  it("recognises an import that starts with a byte order mark, and sends JSON and pasted text without it", async () => {
    const mark = "\uFEFF";
    const json = JSON.stringify({ picket_feed_export: 1, feed: { id: "x", format: "hosts" }, entries: [] });
    const misp = JSON.stringify({ name: "n", type: "hostname", list: ["a.example"] });
    const header = "! picket-feed-export: 1\n! feed: sec-a\n! format: adblock\n||x^\n";
    for (const [text, kind] of [[json, "json-export"], [misp, "misp-list"], [header, "file-export"], ["ads.example\n", "list"]] as const) {
      expect(inspectImport(mark + text)).toEqual(inspectImport(text));
      expect(inspectImport(mark + text).kind).toBe(kind);
      expect(textWithoutBom(mark + text)).toBe(text);
      expect(textWithoutBom(text)).toBe(text);
    }
    // `Blob.text()` drops the mark, so the bytes are compared: Core refuses JSON that starts with it.
    const bytes = async (blob: Blob) => [...new Uint8Array(await blob.arrayBuffer())];
    const plain = async (text: string) => bytes(new Blob([text]));
    const file = new File([mark + json], "x");
    expect(await bytes(await withoutBom(file))).toEqual(await plain(json));
    expect(await bytes(await withoutBom(new Blob([json])))).toEqual(await plain(json));
    const sent = async (src: Parameters<typeof importBody>[0]) => bytes((await importBody(src)).body);
    expect(await sent({ file, text: "", info: await inspectFile(file) })).toEqual(await plain(json));
    for (const text of [json, misp, header]) {
      expect(await sent({ file: null, text: mark + text, info: null })).toEqual(await plain(text));
    }
  });

  it("tells exports from plain lists by their head", () => {
    expect(inspectImport('{"picket_feed_export":1,"exported_at":"t","feed":{"id":"f","format":"hosts","category":"security"},"entries":[{"raw":"x"').declared).toMatchObject({ id: "f", format: "hosts", category: "security" });
    const header = "! picket-feed-export: 1\n! feed: sec-a\n! name: Sec A\n! format: adblock\n! format_options: {}\n! category: security\n! picket-first-seen: 2026-11-23\n||x^\n";
    expect(inspectImport(header)).toMatchObject({ kind: "file-export", declared: { id: "sec-a", name: "Sec A", format: "adblock", category: "security" } });
    expect(inspectImport("# picket-feed-export: 1\n# format: hosts\n0.0.0.0 x\n").declared).toMatchObject({ format: "hosts" });
    expect(inspectImport("! Title: some list\n||x^\n")).toMatchObject({ kind: "list", declared: null });
    expect(inspectImport('{"name":"n","type":"string","picket_feed":{"id":"w","category":"mixed"},"list":["a","b"')).toMatchObject({
      kind: "misp-export",
      declared: { id: "w", format: "misp-warninglist", category: "mixed" },
    });
    expect(inspectImport('{"description":"d","list":["a.example",').kind).toBe("misp-list");
    expect(inspectImport("ads.example\n").kind).toBe("list");
    expect(topLevelKeys('{"a":"x\\"y","b":{"c":[1,"}"]},"d":[')?.keys).toEqual(["a", "b", "d"]);
  });

  it("extracts declared settings past the 256 KiB preview for late MISP metadata, large JSON exports, and mixed-format headers (#1297)", async () => {
    const padList = Array.from({ length: 12000 }, (_, i) => `item-${String(i).padStart(5, "0")}.example.com`);
    const lateMisp = JSON.stringify({
      name: "Late MISP",
      type: "hostname",
      list: padList,
      picket_feed: { id: "late-misp", name: "Late MISP", format: "misp-warninglist", category: "security" },
    });
    expect(lateMisp.length).toBeGreaterThan(256 * 1024);
    const mispFile = new File([lateMisp], "late-misp.json", { type: "application/json" });
    const mispInfo = await inspectFile(mispFile);
    expect(mispInfo.partial).toBe(true);
    const settledMisp = await importBody({ file: mispFile, text: "", info: mispInfo });
    expect(settledMisp.kind).toBe("misp-export");
    expect(settledMisp.declared).toMatchObject({
      id: "late-misp",
      name: "Late MISP",
      format: "misp-warninglist",
      category: "security",
      misp_type: "hostname",
    });

    const largeJsonExport = JSON.stringify({
      picket_feed_export: 1,
      feed: { id: "big-json", name: "Big JSON", format: "plain", category: "privacy", format_options: { domains_as: "subdomains" } },
      entries: padList.map((raw) => ({ raw })),
    });
    expect(largeJsonExport.length).toBeGreaterThan(256 * 1024);
    const jsonFile = new File([largeJsonExport], "big-export.json", { type: "application/json" });
    const jsonInfo = await inspectFile(jsonFile);
    const settledJson = await importBody({ file: jsonFile, text: "", info: jsonInfo });
    expect(settledJson.kind).toBe("json-export");
    expect(settledJson.body.type).toBe("application/json");
    expect(settledJson.declared).toMatchObject({
      id: "big-json",
      format: "plain",
      category: "privacy",
      format_options: { domains_as: "subdomains" },
    });

    const mixedHeader = "# picket-feed-export: 1\n# feed: mixed-a\n# format: plain\n# mixed_format_settings: true\nexample.com\n";
    expect(inspectImport(mixedHeader)).toMatchObject({
      kind: "file-export",
      declared: { id: "mixed-a", format: "plain", mixed_format_settings: true },
    });
  });
});

describe("the edges' encrypted DNS", () => {
  const dns = (edge_dns: object) => encryptedDns({ edge_dns });

  it("builds DoH URLs and DoT names from the settings", () => {
    const d = dns({ name: "DNS.home.arpa.", port: 5335, dot_port: 853, doh_port: 9853 })!;
    expect([dohUrl(d), dohUrl(d, "kids"), dotName(d), dotName(d, "kids")]).toEqual(["https://dns.home.arpa:9853/dns-query", "https://dns.home.arpa:9853/dns-query/kids", "dns.home.arpa", "kids.dns.home.arpa"]);
    const other = dns({ name: "dns.home.arpa", dot_port: 8853, doh_port: 443 })!;
    expect([dohUrl(other), dotName(other, "kids")]).toEqual(["https://dns.home.arpa/dns-query", "kids.dns.home.arpa:8853"]);
  });

  it("has none without a name", () => {
    expect(dns({ name: " " })).toBeNull();
    expect(encryptedDns(undefined)).toBeNull();
  });
});
