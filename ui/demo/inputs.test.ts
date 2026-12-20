// What the demo makes of what a request names: chart windows as core takes them, a provider's
// globs as core matches them, and a batch of rules appended whole or not at all.
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import kinds from "../src/test/fixtures/alert-kinds.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { globMatches } from "./lists";
import { seed } from "./seed";

function demo() {
  const state = seed({ ...wave5, ...core, "/alert-kinds": kinds });
  const request = <T>(method: string, path: string, body?: unknown, after = 0) => {
    const url = new URL(path, "http://demo");
    const a = handle(state, method, url.pathname, url.searchParams, body, state.startedAt + after);
    return { status: a.status, body: a.body as T };
  };
  return { state, request };
}

describe("a chart window", () => {
  const { request } = demo();
  const device = request<{ items: { id: string }[] }>("GET", "/devices").body.items[0]!.id;
  const endpoints = [
    "/trial-results?profile=kids&bundle=block-common",
    "/metrics?series=trial_would_block",
    "/metrics?series=decisions",
    "/metrics?series=core_rss",
    "/top?kind=blocked",
    "/query-summary",
    `/devices/${device}/protection`,
    "/queues",
  ];
  const at = (path: string, window: string) => `${path}${path.includes("?") ? "&" : "?"}window=${window}`;

  it.each(endpoints)("is 24 h when absent and one of 1h, 6h, 24h and 72h on %s", (path) => {
    expect(request("GET", path).status).toBe(200);
    expect(request("GET", path).body).toEqual(request("GET", at(path, "24h")).body);
    for (const w of ["1h", "6h", "72h"]) expect(request("GET", at(path, w)).status).toBe(200);
  });

  it.each(endpoints)("is refused with 400 when core knows no such window on %s", (path) => {
    for (const w of ["2h", "7d", "", "constructor", "__proto__", "toString", "hasOwnProperty"]) {
      expect(request("GET", at(path, w)), w).toEqual({ status: 400, body: { error: { code: "bad_request", message: "window is 1h, 6h, 24h or 72h" } } });
    }
  });

  it("draws the lines of a series named like an inherited key as any other", () => {
    for (const name of ["constructor", "__proto__", "toString"]) {
      const a = request<{ series: { name: string }[] }>("GET", `/metrics?series=core_rss,${name}`);
      expect(a.status).toBe(200);
      expect(a.body.series.map((l) => l.name).sort()).toEqual(["core_rss", name].sort());
    }
  });
});

describe("a provider's glob", () => {
  it("matches as the SDK's does", () => {
    // crates/picket-provider-sdk/src/download/glob.rs `stars_stay_in_a_segment_and_double_stars_cross`
    for (const [pattern, path, matches] of [
      ["adblock/*.txt", "adblock/tif.txt", true],
      ["adblock/*.txt", "adblock/sub/tif.txt", false],
      ["adblock/*.txt", "hosts/tif.txt", false],
      ["adblock/*-onlydomains.txt", "adblock/pro-onlydomains.txt", true],
      ["**/*.txt", "a.txt", true],
      ["**/*.txt", "a/b/c.txt", true],
      ["lists/**/list.json", "lists/x/list.json", true],
      ["lists/**/list.json", "lists/list.json", true],
      ["lists/**/list.json", "other/x/list.json", false],
      ["a/b.txt", "a/b.txt", true],
      ["a/b.txt", "a/bxtxt", false],
      ["*", "anything", true],
      ["*", "a/b", false],
      ["a*b*c", "aXXbYYc", true],
      ["a*b*c", "aXXbYY", false],
      ["lists/**", "lists/sub/x.txt", true],
      // `escaped_literal_paths_match_only_themselves`: `\*` and `\\` are literals, `?` and `[` themselves.
      ["lists/a\\*b.txt", "lists/a*b.txt", true],
      ["lists/a\\*b.txt", "lists/aXb.txt", false],
      ["x/\\*", "x/*", true],
      ["x/\\*", "x/y", false],
      ["back\\\\slash\\*.txt", "back\\slash*.txt", true],
      ["\\*\\*", "**", true],
      ["\\*\\*", "a/b", false],
      ["q?x[1].txt", "q?x[1].txt", true],
      ["q?x[1].txt", "qax1.txt", false],
      ["a\\**", "a*xyz", true],
      ["a\\**", "axyz", false],
      // A `\` before anything else is itself.
      ["a\\b*", "a\\bc", true],
      // A pattern over 512 bytes matches nothing.
      [`${"a".repeat(512)}*`, "a".repeat(600), false],
    ] as const) {
      expect(globMatches(pattern, path), `${pattern} vs ${path}`).toBe(matches);
    }
  });

  it("stays bounded on many stars against a long path that doesn't match", () => {
    // `pathological_patterns_stay_fast` and `many_double_stars_against_a_deep_path_take_two_moves_per_state`.
    expect(globMatches("*a*a*a*a*a*a*a*a*a*a*a*a*b", "a".repeat(400))).toBe(false);
    expect(globMatches(`${Array(100).fill("**").join("/")}/x`, Array(100).fill("d").join("/"))).toBe(false);
    const deep = Array(3000).fill("d").join("/");
    const many = `${Array(169).fill("**").join("/")}/x`;
    expect(globMatches(many, deep)).toBe(false);
    expect(globMatches(many, `${deep}/x`)).toBe(true);
  });

  it("keeps a deleted feed out of the next provider listing", () => {
    const { request } = demo();
    const provider = "/feed-providers/hagezi";
    const file = "adblock/ultimate.txt";
    expect(request("DELETE", "/feeds/hagezi-ultimate").status).toBe(200);
    expect(request<{ exclude: string[] }>("GET", provider).body.exclude).toContain(file);
    expect(request("POST", provider + "/check").status).toBe(202);
    const listing = request<{ items: unknown[] }>("GET", provider + "/listing?q=" + file, undefined, 7000);
    expect(listing.body.items).toEqual([
      { file, selected: false, excluded: true, excluded_by: [file], feed: null },
    ]);
  });

  it("selects a top-level file with `**` and takes a folder out with it", () => {
    const { request } = demo();
    type Provider = { files: { match: string; feed: unknown }[]; exclude: string[] };
    const provider = request<Provider>("GET", "/feed-providers/hagezi").body;
    const saved = request("PUT", "/feed-providers/hagezi", { ...provider, files: [...provider.files, { match: "**/*.md", feed: { format: "adblock" } }], exclude: [...provider.exclude, "docs/**"] });
    expect(saved.status).toBe(200);
    type Listing = { items: { file: string; selected: boolean }[] };
    const selected = (q: string) => Object.fromEntries(request<Listing>("GET", `/feed-providers/hagezi/listing${q}`).body.items.map((i) => [i.file, i.selected]));
    expect(selected("")).toMatchObject({ "README.md": true, LICENSE: false });
    expect(selected("?prefix=docs/sources/")).toEqual({ "docs/sources/overview.md": false });
    expect(selected("?prefix=adblock/")).toMatchObject({ "adblock/legacy-2023.txt": false, "adblock/native.apple.txt": true });
  });

  it("seeds every bundled download provider module including Emerging Threats Open", () => {
    const { request } = demo();
    const modules = request<{ id: string }[]>("GET", "/download-modules").body.map((m) => m.id).sort();
    const providers = request<{ items: { id: string; module: string }[] }>("GET", "/feed-providers").body.items;
    expect([...new Set(providers.map((p) => p.module))].sort()).toEqual(modules);

    const resolved = request<{ effective: { config: { suricata_version: string } }; preset_problem?: string }>(
      "GET",
      "/feed-providers/emerging-threats/resolved",
    );
    expect(resolved.status).toBe(200);
    expect(resolved.body.preset_problem).toBeUndefined();
    expect(resolved.body.effective.config.suricata_version).toBe("8.0.7");

    type Listing = { items: { file: string; selected: boolean }[] };
    const etFiles = Object.fromEntries(
      request<Listing>("GET", "/feed-providers/emerging-threats/listing?prefix=rules/").body.items.map((i) => [i.file, i.selected]),
    );
    expect(etFiles).toMatchObject({
      "rules/emerging-malware.rules": true,
      "rules/compromised-ips.txt": true,
      "rules/emerging-info.rules": false,
    });
  });
});

describe("a batch of rules appended to a manual list", () => {
  type Explain = { feed_runs: Record<string, number>; matches: { rule: string; line: number }[] };
  type Status = { building: boolean; head: string; feed_runs: Record<string, number> };

  it("changes nothing when any line is refused, and is one run with its duplicates skipped", () => {
    const { request } = demo();
    const append = (lines: string[]) => request<{ version: string; changed: boolean }>("POST", "/feeds/manual-block/file/lines", { lines });
    const explain = (name: string) => request<Explain>("GET", `/bundles/block-common/explain?name=${name}`).body;
    const status = () => request<Status>("GET", "/bundles/block-common/status").body;
    const runs = () => explain("x.example").feed_runs["manual-block"];
    const before = { status: status(), runs: runs(), first: append([]).body.version };

    // A bad later line: nothing of the batch is kept, and nothing is built.
    for (const bad of ["not a rule", null, 7, "||two.example^\n"]) {
      expect(request("POST", "/feeds/manual-block/file/lines", { lines: ["||one.example^", bad] }).status, String(bad)).toBe(422);
    }
    expect(explain("one.example").matches).toEqual([]);
    expect(runs()).toBe(before.runs);
    expect(status()).toEqual(before.status);
    expect(append([]).body).toEqual({ version: before.first, changed: false });

    // A good batch: one run, in order, a line given twice kept once.
    const added = append(["||one.example^", " ||two.example^ ", "||one.example^"]);
    expect(added).toMatchObject({ status: 200, body: { changed: true } });
    expect(added.body.version).not.toBe(before.first);
    const one = explain("one.example").matches;
    expect(one).toEqual([expect.objectContaining({ rule: "||one.example^" })]);
    expect(explain("two.example").matches).toEqual([expect.objectContaining({ rule: "||two.example^", line: one[0]!.line + 1 })]);
    expect(runs()).toBe(before.runs + 1);
    expect(status().building).toBe(true);

    // A batch of rules the list holds already changes nothing; one with a new rule is one more run.
    expect(append(["||two.example^", "||one.example^"]).body).toEqual({ version: added.body.version, changed: false });
    expect(runs()).toBe(before.runs + 1);
    expect(append(["||two.example^", "||three.example^"]).body.changed).toBe(true);
    expect(explain("three.example").matches).toEqual([expect.objectContaining({ line: one[0]!.line + 2 })]);
    expect(runs()).toBe(before.runs + 2);
  });
});
