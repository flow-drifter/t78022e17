import { describe, expect, it } from "vitest";
import { handle } from "../demo/api";
import { iso, seed } from "../demo/seed";
import schema from "../src/api/openapi.json";
import type { FeedStatus, FeedStatusPage } from "../src/api/schema";
import { checkSchema } from "../src/test/contract";
import core from "../src/test/fixtures/core.json";
import wave from "../src/test/fixtures/w5.json";
import { parseList } from "./feed-files";
import { session } from "./model";

describe("manual feed status", () => {
  it.each([
    ["kids-social", 1, 0, 0],
    ["kids-video", 1, 1, 0],
    ["manual-block", 1, 0, 1],
    ["new-list", 0, 0, 0],
  ] as const)("returns the same complete %s status before and after a save", (id, blocks, rewrites, exceptions) => {
    const state = seed({ ...wave, ...core });
    // The offline console creates a manual feed by adding its definition without a run.
    state.feeds.push({ id: "new-list", name: "New list", format: "adblock" });
    const now = state.startedAt;
    function read(at: number) {
      const get = (path: string) => handle(state, "GET", path, new URLSearchParams(), undefined, at).body;
      const row = (get("/feed-status") as FeedStatusPage).items.find((f) => f.feed === id);
      const detail = get(`/feeds/${id}/status`) as FeedStatus;
      expect(row).toEqual(detail);
      for (const status of [row, detail]) {
        expect(checkSchema(schema.components.schemas.FeedStatus, status)).toEqual([]);
      }
      expect(detail).toMatchObject({
        feed: id, manual: true, busy: false, failures: 0, checks_24h: 0, failures_24h: 0, changes_7d: 0,
        delay: { median_s: null, p90_s: null, sample: { exact: 0, interval_only: 0 }, window_s: 604800 },
        applicable: {
          "modes.browser": { applies: true, reason: null },
          "rule_policy.redirects": { applies: true },
          "rule_policy.browser_changes": { applies: false, reason: "The feed drops its browser rules" },
          "format_options.domains_as": { applies: true },
          "format_options.bare_ips": { applies: true },
        },
      });
      return detail;
    }
    const before = read(now);
    const dns = blocks + rewrites + exceptions;
    expect(before.totals.dns).toBe(dns);
    expect(before.active_by_kind).toMatchObject({ dns_subdomains: blocks, dns_rewrite: rewrites, dns_exception: exceptions });
    if (!dns) expect(before).toMatchObject({ latest_run: null, version: null, saved_at: null, last_change: null });
    const saved = now + 1000;
    const result = handle(state, "POST", `/feeds/${id}/file/lines`, new URLSearchParams(), { lines: ["@@||added.example^"] }, saved);
    expect(result.body).toMatchObject({ changed: true });
    const after = read(saved + 2000);
    expect(after).toMatchObject({
      totals: { dns: dns + 1 }, latest_run: { id: (before.latest_run?.id ?? 0) + 1, total: { dns: dns + 1 } },
      active_by_kind: { ...before.active_by_kind, dns_exception: exceptions + 1 },
      saved_at: iso(saved), last_download: iso(saved), last_change: iso(saved), since_last_change_s: 2,
    });
    expect(after.version).toEqual(after.latest_run?.version);
  });

  it("reflects saved modes and separates imported rules from original signatures", () => {
    const demo = session();
    demo.editFeed("manual-block", { modes: { dns: { mode: "drop" }, browser: { mode: "replace" } } });
    const feeds = demo.read().feeds;
    expect(feeds.find((f) => f.id === "manual-block")!.status.applicable).toMatchObject({
      "rule_policy.client_rules": { applies: false, reason: "The feed drops its DNS rules" },
      "rule_policy.browser_changes": { applies: true, reason: null },
    });
    expect(feeds.find((f) => f.id === "local-ids")!.status).toMatchObject({
      original_signatures: 4, active_by_kind: { dns_subdomains: 1, dns_regex: 1, ip_range: 1 },
      applicable: { "modes.suricata": { applies: true } },
    });
  });

  it("uses the created feed's format and current records after replacement", () => {
    const demo = session();
    demo.createFeed({ id: "plain-list", name: "Plain list", format: "plain" });
    const read = () => demo.read().feeds.find((f) => f.id === "plain-list")!.status;
    expect(read().applicable).toMatchObject({
      "modes.browser": { applies: false, reason: "A plain list holds no browser rules" },
      "modes.ip": { applies: true }, "format_options.domains_as": { applies: true },
    });
    demo.importRules("plain-list", parseList("first.example\nsecond.example", "plain"), true);
    expect(read().active_by_kind.dns_exact).toBe(2);
    demo.importRules("plain-list", parseList("second.example", "plain"), true);
    expect(read().active_by_kind.dns_exact).toBe(1);
  });
});
