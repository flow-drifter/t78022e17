// Redesigned console model defaults, feed imports/exports, safety rules, DNS group validation,
// proxy/SQS connection checks, MAC handling, and delivery telemetry gaps.
import { describe, expect, it } from "vitest";
import schema from "../src/api/openapi.json";
import { validateConnection, proxyAllows } from "./connections";
import { delivery } from "./delivery";
import { dnsGroups, groupSettings, validateDnsGroups } from "./dns-groups";
import { acceptsFeed, appendSource, importedSource, parseList, ruleValue, sourceRows, writeSource } from "./feed-files";
import { canDuplicate, presetLabel, supportsPresets } from "./layers";
import {
  age,
  assignmentAtQuery,
  buckets,
  corePortDefaults,
  isDnsLabel,
  isPolicyRefusal,
  memory,
  preset,
  publishesIds,
  reason,
  recent,
  session,
  trialLimit,
} from "./model";
import { checksFor, defaultSafety, sampleOverlaps, usesReference } from "./safety";
import type { BundleDef, FeedDef, ProfileDef } from "../src/api/schema";

describe("console model, schema-derived defaults, and MAC/query helpers", () => {
  it("reads Core service port defaults directly from openapi.json", () => {
    const props = schema.components.schemas.Settings.properties;
    expect(corePortDefaults).toEqual({
      web: props.web.default.port,
      downloads: props.downloads.default.port,
      edge_api: props.edge_api.default.port,
      metrics: props.metrics.default.port,
    });
    expect(trialLimit).toBe(64);
  });

  it("formats ages, memory, DNS labels, IDS eligibility, and query assignment reasons", () => {
    const now = Date.parse("2026-12-19T12:00:00Z");
    expect(age(null, now)).toBe("—");
    expect(age(now / 1000 - 15, now)).toBe("Just now");
    expect(age(now / 1000 - 300, now)).toBe("5m ago");
    expect(age(now / 1000 - 7200, now)).toBe("2h ago");
    expect(age(now / 1000 - 172800, now)).toBe("2d ago");

    // A time ahead, as Unix seconds and as ISO text; one less than a minute away has no unit to show.
    for (const at of [(s: number) => now / 1000 + s, (s: number) => new Date(now + s * 1000).toISOString()]) {
      expect(age(at(59), now)).toBe("Just now");
      expect(age(at(60), now)).toBe("in 1m");
      expect(age(at(600), now)).toBe("in 10m");
      expect(age(at(7200), now)).toBe("in 2h");
      expect(age(at(259_200), now)).toBe("in 3d");
      expect(age(at(-59), now)).toBe("Just now");
      expect(age(at(-60), now)).toBe("1m ago");
      expect(age(at(-7200), now)).toBe("2h ago");
    }

    expect(memory(0)).toBe("0 MB");
    expect(memory(5000)).toBe("<0.01 MB");
    expect(memory(2_500_000)).toBe("2.50 MB");

    expect(isDnsLabel("kids-1")).toBe(true);
    expect(isDnsLabel("-bad")).toBe(false);
    expect(publishesIds("block")).toBe(true);
    expect(publishesIds("allow")).toBe(true);
    expect(publishesIds("ids")).toBe(true);
    expect(publishesIds("reference")).toBe(false);

    expect(isPolicyRefusal("network_unassigned")).toBe(true);
    expect(isPolicyRefusal("default_none")).toBe(true);
    expect(isPolicyRefusal("group_conflict")).toBe(false);

    expect(reason("default_none")).toBe("No default profile");
    expect(assignmentAtQuery({ refusal: null, selected: "network_profile" })).toBe("Network default");
    expect(assignmentAtQuery({ refusal: null, selected: "group_profile" })).toBe("UniFi client group");
    expect(assignmentAtQuery({ refusal: "default_none", selected: null })).toBe("No default profile");
    expect(assignmentAtQuery({ refusal: null, selected: null })).toBe("Not recorded");
  });

  it("seeds devices with normalized MACs, links queries to known stations, and buckets exact decision totals", () => {
    const data = session().read();
    expect(data.clients.length).toBeGreaterThan(0);
    const clientIds = new Set(data.clients.map((c) => c.id));
    for (const c of data.clients) {
      expect(c.mac).toMatch(/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/);
    }
    const span = preset(24);
    const logs = recent(data.queries, span);
    expect(logs.length).toBeGreaterThan(0);
    const resolved = logs.map((l) => [l, data.stationFor(l)] as const).filter(([, s]) => s !== undefined);
    expect(resolved.length).toBeGreaterThan(0);
    expect(resolved.some(([, s]) => clientIds.has(s!.id))).toBe(true);
    for (const [l, s] of resolved) {
      if (l.device) expect(s!.mac).toBe(l.device);
    }

    const rows = buckets(logs, span, 12);
    expect(rows).toHaveLength(12);
    expect(rows.reduce((sum, b) => sum + b.total, 0)).toBe(logs.length);
    expect(rows.reduce((sum, b) => sum + b.blocked, 0)).toBe(logs.filter((l) => l.decision === "block").length);
    expect(rows.reduce((sum, b) => sum + b.refused, 0)).toBe(logs.filter((l) => l.decision === "refused").length);
    expect(rows.reduce((sum, b) => sum + b.failed, 0)).toBe(logs.filter((l) => l.decision === "servfail").length);
    expect(rows.reduce((sum, b) => sum + b.rewritten, 0)).toBe(logs.filter((l) => l.decision === "rewrite").length);
    for (const b of rows) {
      expect(b.blocked + b.refused + b.failed + b.rewritten).toBeLessThanOrEqual(b.total);
    }
  });
});

describe("feed file parsing, exports, and lossless editing", () => {
  it("enforces bundle purpose and feed format compatibility", () => {
    expect(acceptsFeed("ids", "suricata")).toBe(true);
    expect(acceptsFeed("ids", "adblock")).toBe(false);
    expect(acceptsFeed("block", "misp-warninglist")).toBe(false);
    expect(acceptsFeed("reference", "misp-warninglist")).toBe(true);
  });

  it("parses Adblock, Hosts, Plain, Suricata IDS, MISP warning lists, and Picket exports while rejecting invalid inputs", () => {
    const adblock = parseList("||ads.example^\n@@||ok.example^\n||redir.example^$dnsrewrite=NOERROR;CNAME;safe.example\nexample.com##.banner\n/track[0-9]+/\n192.0.2.0/24", "adblock");
    expect(adblock.map((r) => [r.does, r.recordKind ?? "dns"])).toEqual([
      ["block", "dns"],
      ["allow", "dns"],
      ["rewrite", "dns"],
      ["block", "browser"],
      ["block", "regex"],
      ["block", "ip"],
    ]);

    expect(parseList("0.0.0.0 bad.example # inline comment\n127.0.0.1 two.example", "hosts").map((r) => r.name)).toEqual([
      "bad.example",
      "two.example",
    ]);

    expect(parseList("plain.example ; note\n2001:db8::/32", "plain").map((r) => r.recordKind ?? r.name)).toEqual([
      "plain.example",
      "ip",
    ]);

    const ids = parseList(
      [
        'alert dns any any -> any any (dns.query; content:"malware.example"; endswith; sid:1;)',
        'alert dns any any -> any any (dns.query; pcre:"/^x[0-9]+\\.example$/"; sid:2;)',
        "alert ip any any -> 192.0.2.0/24 any (sid:3;)",
        'alert http any any -> any any (http.uri; content:"/a"; sid:4;)',
      ].join("\n"),
      "suricata",
    );
    expect(ids.map((r) => r.recordKind ?? r.name)).toEqual(["malware.example", "regex", "ip", "source"]);

    const misp = parseList(JSON.stringify({ type: "hostname", list: ["safe.example"] }), "misp-warninglist");
    expect(misp).toEqual([expect.objectContaining({ name: "safe.example", mispType: "hostname" })]);

    const jsonExport = JSON.stringify({
      picket_feed_export: 1,
      feed: { format: "plain", format_options: {} },
      entries: [{ raw: "one.example" }],
    });
    expect(parseList(jsonExport, "plain").map((r) => r.name)).toEqual(["one.example"]);

    // Provider feeds only accept Picket exports, and mismatched formats or MISP types are rejected.
    expect(() => parseList("||ads.example^", "adblock", { id: "f1", name: "F", format: "adblock", provider: "hagezi" } as never)).toThrow(
      /require a Picket export/,
    );
    expect(() => parseList(jsonExport, "adblock")).toThrow(/read as plain and this feed reads adblock/);
    expect(() =>
      parseList(JSON.stringify({ type: "cidr", list: ["192.0.2.0/24"] }), "misp-warninglist", {
        id: "m1",
        name: "M",
        format: "misp-warninglist",
        mispType: "hostname",
      } as never),
    ).toThrow(/same MISP type/);
    expect(() => parseList("", "adblock")).toThrow(/at least one rule/);
  });

  it("preserves formatting, comments, CRLF, and Adblock cosmetic safety on lossless source round-trips", () => {
    const raw = "\ufeff! header\r\n  ||ads.example^\r\n\r\n#note\r\n##.banner\r\n";
    const parsed = sourceRows(raw, "adblock");
    expect(parsed.rows.map((r) => [r.comment, r.text])).toEqual([
      [true, "header"],
      [false, "||ads.example^"],
      [true, "note"],
      [false, "##.banner"],
    ]);
    expect(writeSource(parsed.rows, "adblock", parsed)).toBe(raw);
    expect(ruleValue("example.com ; trailing", "plain")).toBe("example.com");
    expect(appendSource("a.example", "b.example\n")).toBe("a.example\nb.example\n");

    const exported = "! picket-feed-export: 1\n! feed: f1\n! name: Manual\n! format: adblock\n! format_options: {}\n! category: mixed\n\n||ads.example^\n";
    expect(importedSource(exported, "adblock")).toBe("||ads.example^\n");
  });
});

describe("safety checks, DNS group validation, connections, presets, and delivery gaps", () => {
  it("applies category safety checks to blocking and unassigned feeds while exempting disabled, allow-only, and self-references", () => {
    expect(usesReference(defaultSafety, "warn-common")).toBe(true);
    expect(usesReference(defaultSafety, "other")).toBe(false);

    const feeds: FeedDef[] = [
      { id: "sec-unassigned", category: "security", enabled: true },
      { id: "sec-disabled", category: "security", enabled: false },
      { id: "sec-allow-only", category: "security", enabled: true },
      { id: "sec-blocking", category: "security", enabled: true },
      { id: "ref-feed", category: "security", enabled: true },
    ];
    const bundles: BundleDef[] = [
      { id: "warn-common", purpose: "reference", feeds: [{ feed: "ref-feed" }] },
      { id: "allow-b", purpose: "allow", feeds: [{ feed: "sec-allow-only" }] },
      { id: "block-b", purpose: "block", feeds: [{ feed: "sec-blocking" }] },
    ];
    const profiles: ProfileDef[] = [{ id: "default", block: ["block-b"], allow: ["allow-b"] }];

    expect(checksFor(feeds[0]!, bundles, defaultSafety)).toEqual(["warn-common"]);
    expect(checksFor(feeds[1]!, bundles, defaultSafety)).toEqual([]);
    expect(checksFor(feeds[2]!, bundles, defaultSafety)).toEqual([]);
    expect(checksFor(feeds[3]!, bundles, defaultSafety)).toEqual(["warn-common"]);
    expect(checksFor(feeds[4]!, bundles, defaultSafety)).toEqual([]);

    const overlaps = sampleOverlaps(
      feeds,
      bundles,
      profiles,
      [
        { feed: "ref-feed", name: "time.apple.com", does: "block" },
        { feed: "sec-blocking", name: "time.apple.com", does: "block" },
        { feed: "sec-unassigned", name: "time.apple.com", does: "block" },
      ],
      defaultSafety,
    );
    expect(overlaps.get("safety_finding:warn-common:sec-blocking")?.length).toBe(1);
    expect(overlaps.get("safety_finding:warn-common:sec-unassigned")?.length).toBe(1);
  });

  it("validates DNS group eligibility, cross-check independence, proxy reachability, and SQS/proxy fields", () => {
    const data = session().read();
    const groups = dnsGroups(data);
    expect(groups.encrypted.length).toBeGreaterThan(0);
    expect(() => validateDnsGroups(data, data.settings.settings)).not.toThrow();

    const syntheticSettings = {
      ...data.settings.settings,
      dnssec: { ...data.settings.settings.dnssec, group: "g-sec" },
      crosscheck: { ...data.settings.settings.crosscheck, group: "g-sec" },
      resolver: { group: "g-core" },
    };
    expect(groupSettings(syntheticSettings, "g-sec").map((s) => s.section)).toEqual(["dnssec", "crosscheck"]);
    expect(groupSettings(syntheticSettings, "g-core").map((s) => s.section)).toEqual(["resolver"]);
    expect(groupSettings(syntheticSettings, "g-unused")).toEqual([]);
    expect(() => validateDnsGroups(data, syntheticSettings)).toThrow(/requires an encrypted upstream group reachable from Core/);

    expect(() => validateConnection("queues", "q1", { url: "https://bad.example/q", access: "AKIA12345678901234" }, data)).toThrow(/queue URL/);
    expect(() =>
      validateConnection("queues", "q1", { url: "https://sqs.eu-west-1.amazonaws.com/123456789012/lists", access: "short" }, data),
    ).toThrow(/access key ID/);
    expect(() => validateConnection("proxies", "p1", { address: "not-an-ip:443", core: "Yes", reach: "All gateways" }, data)).toThrow(/IP address and port/);
    expect(() =>
      validateConnection("proxies", "p1", { address: "192.0.2.10:443", core: "No", reach: "No gateways" }, data),
    ).toThrow(/Allow Core or at least one gateway/);
    expect(() =>
      validateConnection("proxies", "p1", { address: "192.0.2.10:443", protocol: "HTTP", access: "user:pass", core: "Yes", reach: "No gateways" }, data),
    ).toThrow(/HTTP usernames cannot contain colons/);
    expect(proxyAllows({ core: "Yes", reach: "Selected gateways", reachableEdges: ["e-home"] }, "core")).toBe(true);
    expect(proxyAllows({ core: "No", reach: "Selected gateways", reachableEdges: ["e-home"] }, "e-home")).toBe(true);
    expect(proxyAllows({ core: "No", reach: "Selected gateways", reachableEdges: ["e-home"] }, "e-office")).toBe(false);

    expect(supportsPresets("providers")).toBe(true);
    expect(supportsPresets("proxies")).toBe(false);
    expect(canDuplicate("profiles")).toBe(true);
    expect(canDuplicate("alerts")).toBe(false);
    expect(presetLabel("upstreams", {})).toBe("Picket defaults");
  });

  it("distinguishes missing, stale, incomplete, and complete 24h query log delivery readings", () => {
    const step = 3600;
    const end = Date.parse("2026-12-19T12:00:00Z");
    const times = Array.from({ length: 24 }, (_, i) => (end - 86_400_000) / 1000 + i * step);

    expect(delivery({ step_s: step, series: [] }, end).gap).toBe("Data unavailable");

    const complete = delivery(
      {
        step_s: step,
        series: [
          { name: "log_dropped", edge: null, labels: {}, points: times.map((t) => [t, 1] as [number, number]) },
          { name: "logs.dropped", edge: "e-home", labels: {}, points: times.map((t) => [t, 2] as [number, number]) },
        ],
      },
      end,
    );
    expect(complete.gap).toBeUndefined();
    expect(complete.lost).toBe(72);

    const incomplete = delivery(
      {
        step_s: step,
        series: [
          { name: "log_dropped", edge: null, labels: {}, points: times.filter((_, i) => i !== 5).map((t) => [t, 0] as [number, number]) },
          { name: "logs.dropped", edge: "e-home", labels: {}, points: times.map((t) => [t, 0] as [number, number]) },
        ],
      },
      end,
    );
    expect(incomplete.gap).toBe("Incomplete data");
    expect(incomplete.lost).toBeNull();

    const stale = delivery(
      {
        step_s: step,
        series: [
          { name: "log_dropped", edge: null, labels: {}, points: times.slice(0, 23).map((t) => [t, 0] as [number, number]) },
          { name: "logs.dropped", edge: "e-home", labels: {}, points: times.slice(0, 23).map((t) => [t, 0] as [number, number]) },
        ],
      },
      end,
    );
    expect(stale.gap).toBe("Stale data");
    expect(stale.lost).toBeNull();

    // Crossing a 15-minute boundary at render time must judge completeness against the request
    // cutoff (`chart.range.to`) without raising a false stale warning, while preserving genuine gaps.
    const step15 = 900;
    const cutoffBeforeBoundary = Date.parse("2026-12-19T08:59:50Z");
    const renderAfterBoundary = Date.parse("2026-12-19T09:00:10Z");
    const end0845 = Date.parse("2026-12-19T08:45:00Z");
    const dayTimes = Array.from({ length: 96 }, (_, i) => (end0845 - 86_400_000) / 1000 + i * step15);
    const crossBoundary = delivery(
      {
        step_s: step15,
        range: {
          from: new Date(cutoffBeforeBoundary - 86_400_000).toISOString(),
          to: new Date(cutoffBeforeBoundary).toISOString(),
        },
        series: [
          { name: "log_dropped", edge: null, labels: {}, points: dayTimes.map((t) => [t, 0] as [number, number]) },
          { name: "logs.dropped", edge: "e-home", labels: {}, points: dayTimes.map((t) => [t, 0] as [number, number]) },
        ],
      },
      renderAfterBoundary,
    );
    expect(crossBoundary.gap).toBeUndefined();
    expect(crossBoundary.lost).toBe(0);

    // Genuine gap before the request cutoff (missing 08:30-08:45) is still flagged as Stale data.
    const genuineStale = delivery(
      {
        step_s: step15,
        range: {
          from: new Date(cutoffBeforeBoundary - 86_400_000).toISOString(),
          to: new Date(cutoffBeforeBoundary).toISOString(),
        },
        series: [
          { name: "log_dropped", edge: null, labels: {}, points: dayTimes.slice(0, -1).map((t) => [t, 0] as [number, number]) },
          { name: "logs.dropped", edge: "e-home", labels: {}, points: dayTimes.slice(0, -1).map((t) => [t, 0] as [number, number]) },
        ],
      },
      renderAfterBoundary,
    );
    expect(genuineStale.gap).toBe("Stale data");
    expect(genuineStale.lost).toBeNull();
  });
});
