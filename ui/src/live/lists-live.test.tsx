import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import type { BundleDef, FeedDef, ProfileDef } from "@/api/types";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import {
  bundleAcceptsFormat,
  resolveExtensionDownloadUrl,
  resolveListDownloadUrl,
  shouldWarnHttpDownloads,
} from "./download-url";
import { eligibleLiveManualFeeds, LivePermanentRule } from "./permanent-rule";
import { LiveProvider } from "./provider";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

describe("live download URL validation and permanent-rule eligibility (#1002, #1003)", () => {
  it("validates extension and list download paths strictly against Core downloads origin", () => {
    const id = {
      plain_http: false,
      services: {
        downloads: "https://picket.home.arpa:8444",
        downloads_http: "http://picket.home.arpa:8080",
        root: "https://picket.home.arpa:8443",
        metrics: null,
      },
    };
    expect(resolveExtensionDownloadUrl(id, "/browser-extension/picket-0.2.0-brave.zip")).toBe(
      "https://picket.home.arpa:8444/browser-extension/picket-0.2.0-brave.zip",
    );
    expect(resolveExtensionDownloadUrl(id, "/browser-extension/picket-0.2.0+build.1-brave.zip")).toBe(
      "https://picket.home.arpa:8444/browser-extension/picket-0.2.0+build.1-brave.zip",
    );
    expect(resolveExtensionDownloadUrl(id, "/browser-extension/.")).toBeNull();
    expect(resolveExtensionDownloadUrl(id, "/browser-extension/..")).toBeNull();
    expect(resolveExtensionDownloadUrl(id, "/browser-extension/../etc/passwd")).toBeNull();
    expect(resolveExtensionDownloadUrl(id, "https://evil.example/x.zip")).toBeNull();
    expect(resolveListDownloadUrl(id, "/lists/default.txt")).toBe("https://picket.home.arpa:8444/lists/default.txt");
    expect(
      resolveListDownloadUrl({ services: { ...id.services, downloads: "" } }, "/lists/default.txt"),
    ).toBeNull();
    expect(resolveListDownloadUrl(id, "/lists/../secret.txt")).toBeNull();
    expect(shouldWarnHttpDownloads(id, "https:")).toBe(false);
    expect(shouldWarnHttpDownloads({ ...id, plain_http: true }, "https:")).toBe(true);
    expect(
      shouldWarnHttpDownloads({ plain_http: false, services: { ...id.services, downloads: "http://picket.local:8444" } }, "https:"),
    ).toBe(true);
    expect(bundleAcceptsFormat("ids", "suricata")).toBe(true);
    expect(bundleAcceptsFormat("ids", "adblock")).toBe(false);
    expect(bundleAcceptsFormat("reference", "misp-warninglist")).toBe(true);
    expect(bundleAcceptsFormat("block", "misp-warninglist")).toBe(false);
  });

  it("reuses one permanent-rule eligibility model for both Queries and Records without non-Adblock or disabled feeds", () => {
    const feeds: FeedDef[] = [
      { id: "manual-allow-all", name: "Manual allow all", format: "adblock", enabled: true },
      { id: "manual-allow-one", name: "Manual allow kids", format: "adblock", enabled: true },
      { id: "manual-block-exc", name: "Manual block exc", format: "adblock", enabled: true },
      { id: "manual-disabled", name: "Disabled", format: "adblock", enabled: false },
      { id: "manual-plain", name: "Plain", format: "plain", enabled: true },
      { id: "provider-adblock", name: "Provider", format: "adblock", provider: "gh-src", enabled: true },
    ];
    const bundles: BundleDef[] = [
      { id: "allow-all", name: "Allow all", purpose: "allow", feeds: [{ feed: "manual-allow-all" }] },
      {
        id: "allow-browser-only",
        name: "Allow browser only",
        purpose: "allow",
        feeds: [{ feed: "manual-allow-one", rule_types: ["browser"] }],
      },
      { id: "allow-kids", name: "Allow kids", purpose: "allow", feeds: [{ feed: "manual-allow-one" }] },
      {
        id: "block-shared",
        name: "Block shared",
        purpose: "block",
        feeds: [{ feed: "provider-adblock" }, { feed: "manual-block-exc" }],
      },
    ];
    const profiles: ProfileDef[] = [
      { id: "default", name: "Default", allow: ["allow-all", "allow-browser-only"], block: ["block-shared"] },
      { id: "kids", name: "Kids", allow: ["allow-all", "allow-kids"], block: ["block-shared"] },
    ];

    // Queries context: profile "default", blocked by "block-shared" -> excludes allow-kids and
    // browser-only allow-browser-only (DNS target). An exception in block-shared's manual feed wouldn't
    // lift the provider feed's block, so that feed is never offered.
    const fromQuery = eligibleLiveManualFeeds(feeds, bundles, profiles, "allow", {
      profile: "default",
      reason: { bundle: "block-shared" },
    });
    expect(fromQuery.map((c) => c.feed.id)).toEqual(["manual-allow-all"]);

    // Records context: provider-adblock blocks both Default and Kids -> prefers feed covering all profiles (0 uncovered).
    const blockingReach = {
      bundles: [bundles[3]!],
      profiles: [
        { profile: profiles[0]!, bundle: "block-shared" },
        { profile: profiles[1]!, bundle: "block-shared" },
      ],
      elsewhere: [],
    };
    const fromRecord = eligibleLiveManualFeeds(feeds, bundles, profiles, "allow", undefined, blockingReach);
    expect(fromRecord.map((c) => c.feed.id)).toEqual([
      "manual-allow-all",
      "manual-allow-one",
    ]);
    expect(fromRecord[0]?.uncovered).toHaveLength(0);
    expect(fromRecord[1]?.uncovered.map((u) => u.profile.id)).toEqual(["default"]);
  });

  it("writes a literal permanent allow rule from a Query context via POST /feeds/{id}/file/lines", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: { items: [{ id: "manual-allow", name: "Manual allow", format: "adblock", enabled: true }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "allow-main", name: "Main allow", purpose: "allow", feeds: [{ feed: "manual-allow" }] },
            { id: "block-main", name: "Main block", purpose: "block", feeds: [] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [{ id: "default", name: "Default", allow: ["allow-main"], block: ["block-main"] }],
          next_cursor: null,
        },
      },
      {
        method: "POST",
        path: "/feeds/manual-allow/file/lines",
        body: { version: "v2", saved_at: "2026-12-19T05:00:00Z", changed: true },
      },
    ]);

    const qc = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc}>
        <LivePermanentRule
          action="allow"
          name="tracker.example.org"
          log={{ profile: "default", reason: { bundle: "block-main" } }}
        />
      </LiveProvider>,
    );

    let trigger: HTMLElement | null = null;
    await waitFor(() => {
      const btn = screen.getByRole("button", { name: "Allow permanently" });
      expect(btn).toHaveAttribute("aria-haspopup", "dialog");
      trigger = btn;
    });
    fireEvent.click(trigger!);
    expect(await screen.findByText("@@||tracker.example.org^")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Add allow rule" }));

    await waitFor(() => {
      const post = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/manual-allow/file/lines");
      expect(post?.body).toEqual({ lines: ["@@||tracker.example.org^"] });
      expect(post?.query.get("expect_action")).toBe("allow");
      expect(post?.query.get("expect_rule_type")).toBe("dns");
      expect(post?.query.get("expect_bundles")).toBe("allow-main");
      expect(post?.query.get("expect_profiles")).toBe("default");
    });
  });
});

describe("live #1001, #1002, and #1003 console flows", () => {
  it("connects provider discovery, probe, ambiguous format selection, prospective pattern, and atomic batch apply (#1001)", async () => {
    let probed = false;
    const api = mockApi([
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            {
              id: "gh-lists",
              name: "GitHub Lists",
              module: "github",
              enabled: true,
              trigger: { kind: "dynamic" },
              files: [{ match: "domains/*.txt" }],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feed-provider-status",
        body: {
          items: [
            {
              provider: "gh-lists",
              name: "GitHub Lists",
              module: "github",
              enabled: true,
              checking: false,
              checks_24h: 4,
              failures_24h: 0,
              feeds: [],
              lists_files: true,
              listing_incomplete: false,
              pending_review: 0,
              skipped: { provider_cap: 0, install_limit: 0, pending: 0 },
              trigger: "dynamic",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-lists/status",
        body: {
          provider: "gh-lists",
          name: "GitHub Lists",
          module: "github",
          enabled: true,
          checking: false,
          checks_24h: 4,
          failures_24h: 0,
          feeds: [],
          lists_files: true,
          listing_incomplete: false,
          pending_review: 0,
          skipped: { provider_cap: 0, install_limit: 0, pending: 0 },
          trigger: "dynamic",
        },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-lists/listing",
        body: () => ({
          items: [
            {
              file: "lists/ambig.txt",
              selected: false,
              excluded: false,
              excluded_by: [],
              feed: null,
              no_feed: null,
              confirmed_format: null,
              previews: [],
              detected_format: null,
              detect_outcome: probed ? "ambiguous" : null,
              detect_candidates: probed ? ["plain", "adblock"] : [],
            },
          ],
          prefixes: [],
          next_cursor: null,
          listing: { files: 1, complete: true, listed_at: "2026-12-19T05:00:00Z" },
        }),
      },
      {
        method: "POST",
        path: "/feed-providers/gh-lists/files/probe",
        body: () => {
          probed = true;
          return [
            {
              file: "lists/ambig.txt",
              outcome: "ambiguous",
              detected_format: null,
              candidates: ["plain", "adblock"],
              addresses_only: false,
              previews: [],
              error: null,
            },
          ];
        },
      },
      {
        method: "POST",
        path: "/feed-providers/gh-lists/files/apply",
        body: { applied: true },
      },
      {
        method: "GET",
        path: "/feeds",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "block-main", name: "Main block", purpose: "block", feeds: [] }],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/providers/gh-lists/files");
    expect(await screen.findByText("lists/ambig.txt")).toBeInTheDocument();

    // Probe file format -> shows ambiguous candidates.
    fireEvent.click(screen.getByRole("button", { name: /Probe formats/i }));
    expect(await screen.findByText(/Ambiguous \(Plain domains \/ Adblock\)/i)).toBeInTheDocument();

    // Update single prospective inclusion pattern.
    const patternInput = screen.getByLabelText("Inclusion pattern");
    fireEvent.change(patternInput, { target: { value: "lists/*.txt" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const apply = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/gh-lists/files/apply");
      expect(apply?.body).toEqual({ inclusion_pattern: "lists/*.txt" });
    });
  });

  it("shows live feed held format_mismatch gate, match-kind counts, daily summaries, and defanged record search (#1001)", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            {
              id: "hagezi-tif",
              name: "HaGeZi TIF",
              format: "adblock",
              category: "security",
              provider: "gh-lists",
              file: "tif.txt",
              enabled: true,
            },
            {
              id: "manual-allow",
              name: "Manual allow",
              format: "adblock",
              category: "mixed",
              enabled: true,
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feed-status",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/feeds/hagezi-tif/status",
        body: {
          feed: "hagezi-tif",
          name: "HaGeZi TIF",
          enabled: true,
          manual: false,
          provider: "gh-lists",
          file: "tif.txt",
          busy: false,
          failures: 0,
          failures_24h: 0,
          checks_24h: 2,
          changes_7d: 1,
          delay: { samples: 0 },
          hits_24h: { decisive: 17, also_matched: 3 },
          totals: { dns: 120, ip: 4, browser: 2 },
          original_signatures: 0,
          active_by_kind: {
            dns_exact: 20,
            dns_subdomains: 90,
            dns_pattern: 5,
            dns_regex: 3,
            dns_rewrite: 1,
            dns_exception: 1,
            ip_literal: 3,
            ip_range: 1,
            browser_network: 1,
            browser_cosmetic: 1,
            browser_other: 0,
          },
          applicable: {},
          pending_update: {
            run: 44,
            status: "rejected",
            gate: "format_mismatch",
            reason: "downloaded file detected as hosts, incompatible with confirmed format adblock",
            actions: ["discard"],
            changes: [],
            next: { kind: "none" },
            regate_queued: false,
            since: null,
            downloaded_at: "2026-12-19T04:00:00Z",
          },
        },
      },
      {
        method: "GET",
        path: "/feeds/hagezi-tif/summaries",
        body: [
          {
            feed_id: "hagezi-tif",
            day: "2026-12-18",
            active_total: 126,
            active_signatures: 0,
            added: 12,
            removed: 4,
            applied_runs: 1,
            held_runs: 0,
            rejected_runs: 1,
            parse_errors: 2,
            updated_at: "2026-12-18T23:00:00Z",
          },
        ],
      },
      {
        method: "GET",
        path: "/feeds/hagezi-tif/entries",
        body: {
          items: [
            {
              id: 1,
              rule_type: "dns",
              kind: "subdomains",
              key: "org.example.bad",
              raw: "||bad.example.org^",
              effect: "block",
              source: "provider",
              first_run: 1,
              first_seen_at: "2026-12-18T10:00:00Z",
              last_seen_at: "2026-12-19T03:00:00Z",
              flags: 0,
              permanent_allow_eligible: true,
              permanent_allow_name: "bad.example.org",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "block-main", name: "Main block", purpose: "block", feeds: [{ feed: "hagezi-tif" }] },
            { id: "allow-main", name: "Main allow", purpose: "allow", feeds: [{ feed: "manual-allow" }] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [{ id: "default", name: "Default", block: ["block-main"], allow: ["allow-main"] }],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/feeds/hagezi-tif");
    expect(await screen.findByText(/Update rejected · Format mismatch/i)).toBeInTheDocument();
    expect(screen.getByText(/Regular expressions \(regex\)/i)).toBeInTheDocument();
    expect(await screen.findByText("2026-12-18")).toBeInTheDocument();

    // Switch to Records tab: Allow permanently must use canonical permanent_allow_name (never reversed key).
    fireEvent.click(screen.getByRole("tab", { name: "Records" }));
    expect(await screen.findByText("||bad.example.org^")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Allow permanently…" }));
    expect(await screen.findByText("@@||bad.example.org^")).toBeInTheDocument();
    expect(screen.queryByText("@@||org.example.bad^")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // Search with a defanged domain indicator.
    const searchInput = screen.getByLabelText(/Search records/i);
    fireEvent.change(searchInput, { target: { value: "bad[.]example[.]org" } });
    await waitFor(() => {
      const call = api.calls.find(
        (c) => c.method === "GET" && c.path === "/feeds/hagezi-tif/entries" && c.query.get("q") === "bad[.]example[.]org",
      );
      expect(call).toBeDefined();
    });
  });

  it("connects bundles compiled totals, Explain built freshness, unassigned safety checks, global safety settings, and trials (#1002)", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            {
              id: "trial-feed-1",
              name: "Trial feed 1",
              purpose: "block",
              trial_profile: "default",
              revision: "rev-bundle-1",
              feeds: [{ feed: "cand-feed" }],
            },
            {
              id: "block-main",
              name: "Main block",
              purpose: "block",
              feeds: [],
            },
            {
              id: "warn-common",
              name: "Common warninglist",
              purpose: "reference",
              feeds: [],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundle-status",
        body: [
          {
            bundle: "trial-feed-1",
            purpose: "block",
            status: "ok",
            building: false,
            attempt: 2,
            head: "1234567890abcdef1234567890abcdef",
            built_at: "2026-12-19T04:30:00Z",
            behind_feeds: ["cand-feed"],
            open_alerts: 0,
            previous: "version",
            compiled_totals: {
              dns_keys: 42,
              hot_keys: 40,
              cold_keys: 2,
              wildcard_patterns: 3,
              regex_patterns: 1,
              rich_rules: 2,
              ip_runs: 5,
              browser_rules: 7,
              suricata_signatures: 0,
            },
          },
        ],
      },
      {
        method: "GET",
        path: "/bundles/trial-feed-1/status",
        body: {
          bundle: "trial-feed-1",
          purpose: "block",
          status: "ok",
          building: false,
          attempt: 2,
          head: "1234567890abcdef1234567890abcdef",
          built_at: "2026-12-19T04:30:00Z",
          behind_feeds: ["cand-feed"],
          open_alerts: 0,
          previous: "version",
          feed_runs: { "cand-feed": 1 },
          shards: [],
          ip_shards: [],
          edges: {},
          safety_checks: [
            {
              bundle: null,
              unassigned: true,
              reference: "warn-common",
              kind: "warn",
              state: "skipped",
              limit: 2000000,
              over: "ip_rules",
              reason: "reference bundle exceeded limit",
            },
          ],
          compiled_totals: {
            dns_keys: 42,
            hot_keys: 40,
            cold_keys: 2,
            wildcard_patterns: 3,
            regex_patterns: 1,
            rich_rules: 2,
            ip_runs: 5,
            browser_rules: 7,
            suricata_signatures: 0,
          },
        },
      },
      {
        method: "GET",
        path: "/bundles/trial-feed-1/safety-findings",
        body: {
          alerts: [],
          counts: { warn: 1, allow: 0, complete: true },
          findings: {
            items: [
              {
                id: 9,
                bundle: null,
                feed: "cand-feed",
                by_bundle: "warn-common",
                by_feed: "misp-common",
                kind: "warn",
                status: "open",
                value: "time.apple.com",
                raw: "||time.apple.com^",
                first_seen: "2026-12-19T01:00:00Z",
                last_seen: "2026-12-19T04:00:00Z",
              },
            ],
            next_cursor: null,
          },
        },
      },
      {
        method: "GET",
        path: "/bundles/trial-feed-1/explain",
        body: {
          built: "differs",
          outcome: "block",
          matches: [{ role: "decisive", feed: "cand-feed", rule: "||ads.example.net^", kind: "subdomains" }],
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: { items: [{ id: "cand-feed", name: "Candidate feed", format: "adblock", enabled: true }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            {
              id: "default",
              name: "Default",
              block: ["block-main"],
              trial_bundles: ["trial-feed-1"],
              query_log: "none",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles/default/resolved",
        body: { stored: {}, inherited: {}, effective: {}, revision: "rev-prof-1" },
      },
      {
        method: "GET",
        path: "/trial-results",
        body: {
          complete: true,
          partial: [],
          total: 14,
          unattributed: 0,
          names_total: 2,
          devices_total: 1,
          observing_since: "2026-12-19T03:00:00Z",
          coverage: {
            state: "complete",
            total: 100,
            analysed: 100,
            unanalysed: 0,
            waiting_for_build: 0,
            records_pending: 0,
          },
          limits: [],
          names: [{ name: "ads.example.net", count: 14 }],
          devices: [],
        },
      },
      {
        method: "DELETE",
        path: "/profiles/default/trials/trial-feed-1",
        body: { bundle: "trial-feed-1", profile: "default", revision: "rev-prof-2", deleted: true },
      },
      {
        method: "GET",
        path: "/safety-findings",
        body: [
          {
            bundle: "warn-common",
            name: "Common warninglist",
            feeds: ["misp-common"],
            checked_feeds: ["cand-feed"],
            unassigned_feeds: ["cand-feed"],
            open_findings: 1,
            incomplete: true,
          },
        ],
      },
    ]);

    renderLive("/bundles/trial-feed-1");
    expect(await screen.findByText("42 (40 hot · 2 cold)")).toBeInTheDocument();
    expect(screen.getByText(/Unassigned feeds/)).toBeInTheDocument();
    expect(await screen.findByText("time.apple.com")).toBeInTheDocument();
    expect(await screen.findByText("14")).toBeInTheDocument();

    // Check a name uses Explain's `built: "differs"` freshness notice.
    fireEvent.click(screen.getByText("Check a name"));
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "ads.example.net" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText(/The published build differs/i)).toBeInTheDocument();

    // Stop trial sends the pinned profile base_revision loaded on view (not refetched at click time)
    // and bundle_revision.
    const resolvedBeforeClick = api.calls.filter(
      (c) => c.method === "GET" && c.path === "/profiles/default/resolved",
    ).length;
    expect(resolvedBeforeClick).toBe(1);
    fireEvent.click(screen.getByRole("button", { name: "Stop trial" }));
    const confirmButtons = await screen.findAllByRole("button", { name: "Stop trial" });
    fireEvent.click(confirmButtons.at(-1)!);
    await waitFor(() => {
      const del = api.calls.find(
        (c) => c.method === "DELETE" && c.path === "/profiles/default/trials/trial-feed-1",
      );
      expect(del?.query.get("base_revision")).toBe("rev-prof-1");
      expect(del?.query.get("bundle_revision")).toBe("rev-bundle-1");
    });
    const deleteIdx = api.calls.findIndex(
      (c) => c.method === "DELETE" && c.path === "/profiles/default/trials/trial-feed-1",
    );
    const resolvedBeforeDelete = api.calls
      .slice(0, deleteIdx)
      .filter((c) => c.method === "GET" && c.path === "/profiles/default/resolved").length;
    expect(resolvedBeforeDelete).toBe(1);
  });

  it("publishes verified browser downloads with single HTTP warning and profile lists, plus server-paged Suricata coverage with 410 recovery (#1003)", async () => {
    let returnGone = false;
    mockApi([
      {
        method: "GET",
        path: "/identity",
        body: {
          instance_id: "inst-1003",
          fingerprint: "SHA256:test",
          dataset: "d-1003",
          version: "0.2.0",
          plain_http: true,
          lanca_zones: ["home.arpa"],
          services: {
            downloads: "http://picket.home.arpa:8444",
            downloads_http: "http://picket.home.arpa:8080",
            root: "http://picket.home.arpa:8443",
            metrics: null,
          },
        },
      },
      {
        method: "GET",
        path: "/browser-extension",
        body: {
          items: [
            {
              browser: "brave",
              file: "picket-0.2.0-brave.zip",
              path: "/browser-extension/picket-0.2.0-brave.zip",
              version: "0.2.0",
              size: 12345,
              sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            },
            {
              browser: "firefox",
              file: "picket-0.2.0-firefox.xpi",
              path: "/browser-extension/picket-0.2.0-firefox.xpi",
              version: "0.2.0",
              size: 12345,
              sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
          ],
        },
      },
      {
        method: "GET",
        path: "/browser-lists",
        body: [
          {
            kind: "not_covered_by_dns",
            target: "default",
            url: "/lists/default.txt",
            version: "v1",
            blake3: "abc",
            written_at: "2026-12-19T04:00:00Z",
            stats: { rules: 12 },
          },
          {
            kind: "all",
            target: "default",
            url: "/lists/default-all.txt",
            version: "v1",
            blake3: "def",
            written_at: "2026-12-19T04:00:00Z",
            stats: { rules: 25 },
          },
        ],
      },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [{ id: "default", name: "Default", dns_name: "default" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "block-main", name: "Main block", purpose: "block", suricata_rules: true, feeds: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/bundle-status", body: [] },
      {
        method: "GET",
        path: "/bundles/block-main/status",
        body: {
          bundle: "block-main",
          purpose: "block",
          status: "ok",
          building: false,
          attempt: 1,
          head: "abcd1234abcd1234",
          behind_feeds: [],
          open_alerts: 0,
          previous: "version",
          feed_runs: {},
          shards: [],
          ip_shards: [],
          edges: {},
          safety_checks: [],
          suricata_rules_file: "/lists/block-main-suricata.tar.gz",
          rules_file: "/lists/block-main.rules",
          suricata_rules_state: { status: "ready", revision: "rev-1", written_at: "2026-12-19T04:00:00Z" },
          suricata_rules_stats: {
            rules: 10,
            base_sid: 9000001,
            end_sid: 9000010,
            exact_domains: 5,
            subs_domains: 5,
            subs_only_domains: 0,
            ipv4_cidrs: 0,
            ipv6_cidrs: 0,
            narrowed_subtrees: 1,
            omitted_patterns: 1,
            omitted_by_pattern: 0,
            omitted_rich: 0,
            omitted_rich_ips: 0,
            omitted_ip_runs: 0,
            omitted_ip_cidrs: 0,
          },
          compiled_totals: {
            dns_keys: 10,
            hot_keys: 10,
            cold_keys: 0,
            wildcard_patterns: 0,
            regex_patterns: 1,
            rich_rules: 0,
            ip_runs: 0,
            browser_rules: 0,
            suricata_signatures: 4,
          },
        },
      },
      {
        method: "GET",
        path: "/bundles/block-main/suricata-coverage",
        body: (c: Call) => {
          if (returnGone && c.query.get("revision") === "rev-1") {
            return reply(410, { error: { code: "coverage_replaced", message: "coverage revision replaced" } });
          }
          return {
            bundle_id: "block-main",
            purpose: "block",
            revision: returnGone ? "rev-2" : "rev-1",
            head_id: "abcd1234abcd1234",
            written_at: "2026-12-19T04:00:00Z",
            next_cursor: c.query.get("cursor") ? null : "2",
            totals: {
              total: 60000,
              omitted: 59999,
              narrowed: 1,
              stored_details: 50000,
              detail_limit: 50000,
              truncated: true,
              filtered_total: 50000,
              by_reason: { regex: 59999, descendant_exception: 1 },
            },
            items: [
              {
                id: 1,
                kind: "omitted",
                reason: "regex",
                rule: "/^ad[0-9]+\\.example\\.org$/",
                feed_id: "hagezi-tif",
                feed_name: "HaGeZi TIF",
              },
            ],
          };
        },
      },
      { method: "GET", path: "/feeds", body: { items: [{ id: "hagezi-tif", name: "HaGeZi TIF", format: "adblock" }], next_cursor: null } },
    ]);

    // 1. Browser integration: verified URLs, ONE HTTP warning, profile lists.
    const first = renderLive("/browser");
    expect(await screen.findByRole("link", { name: "Download for Brave" })).toHaveAttribute(
      "href",
      "http://picket.home.arpa:8444/browser-extension/picket-0.2.0-brave.zip",
    );
    expect(screen.getAllByText("Use HTTPS for downloads")).toHaveLength(1);
    expect(await screen.findByText("http://picket.home.arpa:8444/lists/default.txt")).toBeInTheDocument();
    first.unmount();

    // 2. IDS integration + Suricata Coverage with truncation banner and 410 stale-revision recovery.
    renderLive("/ids/block-main/coverage");
    expect(await screen.findByText("Detail rows capped")).toBeInTheDocument();
    expect(screen.getByText("/^ad[0-9]+\\.example\\.org$/")).toBeInTheDocument();

    returnGone = true;
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("Archive rebuilt")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Load latest" }));
    expect(await screen.findByText("/^ad[0-9]+\\.example\\.org$/")).toBeInTheDocument();
  });

  it("saves global category safety settings via PUT /settings and links incomplete safety alerts (#1002)", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: {
          version: "sv1",
          stored: [],
          release_keys: ["RWKey1"],
          settings: {
            safety_checks: { security: ["warn-common"], privacy: [], mixed: [] },
          },
          lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        },
      },
      {
        method: "PUT",
        path: "/settings",
        body: {
          version: "sv2",
          stored: ["safety_checks.privacy"],
          release_keys: ["RWKey1"],
          settings: {
            safety_checks: { security: ["warn-common"], privacy: ["warn-common"], mixed: [] },
          },
          lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "warn-common", name: "Common warninglist", purpose: "reference", feeds: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/safety-findings",
        body: [
          {
            bundle: "warn-common",
            name: "Common warninglist",
            feeds: ["misp-common"],
            checked_feeds: ["unassigned-feed"],
            unassigned_feeds: ["unassigned-feed"],
            open_findings: 0,
            incomplete: true,
          },
        ],
      },
      {
        method: "GET",
        path: "/alerts",
        body: {
          items: [
            {
              id: 77,
              kind: "safety_check_incomplete",
              dedupe_key: "safety_check_incomplete:warn-common",
              title: "Safety check incomplete for warn-common",
              type: "operational",
              area: "lists",
              severity: "warning",
              bundle: "warn-common",
              first_seen: "2026-12-19T03:00:00Z",
              last_seen: "2026-12-19T04:00:00Z",
              count: 1,
              state: "open",
              resolved_by_hand: false,
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/settings");
    expect(await screen.findByText("Safety check incomplete for warn-common")).toBeInTheDocument();
    const privacyBox = await screen.findByLabelText("Privacy: Common warninglist");
    fireEvent.click(privacyBox);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/settings");
      expect(put?.body).toEqual({
        safety_checks: { privacy: ["warn-common"] },
      });
    });

    fireEvent.click(await screen.findByLabelText("Warn when a feed blocks a major site"));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/settings");
      expect(puts.at(-1)?.body).toEqual({ safety_checks: { major_sites: false } });
    });
  });

  it("sends mode=replace for replacement imports and non-JSON file media type for MISP warninglists (#1001)", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [{ id: "manual-a", name: "Manual A", format: "adblock", category: "mixed", enabled: true }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds/manual-a/status",
        body: {
          feed: "manual-a",
          name: "Manual A",
          enabled: true,
          manual: true,
          busy: false,
          failures: 0,
          failures_24h: 0,
          checks_24h: 0,
          changes_7d: 0,
          delay: { samples: 0 },
          hits_24h: { decisive: 0, also_matched: 0 },
          totals: { dns: 1, ip: 0, browser: 0 },
          original_signatures: 0,
          active_by_kind: {
            dns_exact: 0,
            dns_subdomains: 1,
            dns_pattern: 0,
            dns_regex: 0,
            dns_rewrite: 0,
            dns_exception: 0,
            ip_literal: 0,
            ip_range: 0,
            browser_network: 0,
            browser_cosmetic: 0,
            browser_other: 0,
          },
          applicable: {},
        },
      },
      { method: "GET", path: "/feeds/manual-a/summaries", body: [] },
      { method: "GET", path: "/feeds/manual-a/entries", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds/manual-a/file",
        body: { content: "||old.example^\n", version: "ver-1", saved_at: "2026-12-19T04:00:00Z", size: 15 },
      },
      {
        method: "POST",
        path: "/feeds/manual-a/import",
        body: { feed: "manual-a", created: false, mode: "replace", added: 1, removed: 1, unchanged: 0, errors: 0 },
      },
      {
        method: "POST",
        path: "/feeds/import",
        body: { feed: "misp-common", created: true, mode: "replace", added: 1, removed: 0, unchanged: 0, errors: 0 },
      },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    // 1. Replace import into an existing manual feed uses ?mode=replace (not replace=true) + base_version.
    const first = renderLive("/feeds/manual-a/records");
    const importBtn = await screen.findByRole("button", { name: "Import" });
    fireEvent.click(importBtn);
    fireEvent.click(await screen.findByRole("switch", { name: "Replace existing entries" }));
    fireEvent.change(screen.getByLabelText("Import content"), { target: { value: "||new.example^\n" } });
    const submitImport = await screen.findAllByRole("button", { name: "Import" });
    fireEvent.click(submitImport.at(-1)!);
    await waitFor(() => {
      const call = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/manual-a/import");
      expect(call?.query.get("mode")).toBe("replace");
      expect(call?.query.get("replace")).toBeNull();
      expect(call?.query.get("base_version")).toBe("ver-1");
    });
    first.unmount();

    // 2. MISP warninglist JSON file is sent as a file upload (NOT application/json).
    renderLive("/feeds");
    fireEvent.click(await screen.findByRole("button", { name: "Import feed" }));
    const mispJson = JSON.stringify({
      name: "Common domains",
      version: 1,
      type: "string",
      matching_attributes: ["domain"],
      list: ["example.com"],
    });
    fireEvent.change(screen.getByLabelText("Import content"), { target: { value: mispJson } });
    const importNewBtns = await screen.findAllByRole("button", { name: "Import" });
    fireEvent.click(importNewBtns.at(-1)!);
    await waitFor(() => {
      const call = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/import");
      expect(call).toBeDefined();
      expect(call?.headers.get("content-type")).not.toContain("application/json");
    });
  });

  it("creates GitHub providers with branch and ${secret:...}, retains cross-page file selections, and preserves inherited fields on edit (#1001)", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/download-modules",
        body: [
          { id: "http", lists_files: false, needs_secret: false },
          { id: "github", lists_files: true, needs_secret: false },
        ],
      },
      {
        method: "GET",
        path: "/secrets",
        body: { items: [{ name: "gh-pat" }], next_cursor: null },
      },
      { method: "GET", path: "/sqs-queues", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            {
              id: "gh-lists",
              name: "GitHub Lists",
              module: "github",
              enabled: true,
              trigger: { kind: "dynamic" },
              files: [],
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-provider-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-providers/gh-lists/status",
        body: {
          provider: "gh-lists",
          name: "GitHub Lists",
          module: "github",
          enabled: true,
          checking: false,
          checks_24h: 1,
          failures_24h: 0,
          feeds: [],
          lists_files: true,
          listing_incomplete: false,
          pending_review: 0,
          skipped: { provider_cap: 0, install_limit: 0, pending: 0 },
          trigger: "dynamic",
        },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-lists/listing",
        body: (c: Call) =>
          c.query.get("cursor") === "bGlzdHMvcGFnZTEudHh0"
            ? {
                items: [
                  {
                    file: "lists/page2.txt",
                    selected: false,
                    excluded: false,
                    excluded_by: [],
                    feed: null,
                    no_feed: null,
                    confirmed_format: null,
                    previews: [],
                    detected_format: "plain",
                    detect_outcome: "detected",
                    detect_candidates: [],
                  },
                ],
                prefixes: [],
                next_cursor: null,
                listing: { files: 2, complete: true, listed_at: "2026-12-19T05:00:00Z" },
              }
            : {
                items: [
                  {
                    file: "lists/page1.txt",
                    selected: false,
                    excluded: false,
                    excluded_by: [],
                    feed: null,
                    no_feed: null,
                    confirmed_format: null,
                    previews: [],
                    detected_format: "adblock",
                    detect_outcome: "detected",
                    detect_candidates: [],
                  },
                ],
                prefixes: [],
                next_cursor: "bGlzdHMvcGFnZTEudHh0",
                listing: { files: 2, complete: true, listed_at: "2026-12-19T05:00:00Z" },
              },
      },
      {
        method: "POST",
        path: "/feed-providers/gh-lists/files/apply",
        body: { applied: true },
      },
      {
        method: "POST",
        path: "/feed-providers",
        body: { id: "my-gh", name: "My GH", module: "github", enabled: true },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-lists/resolved",
        body: {
          stored: { id: "gh-lists", name: "GitHub Lists", module: "github" },
          inherited: { enabled: true, max_feeds: 50 },
          effective: { id: "gh-lists", name: "GitHub Lists", module: "github", enabled: true, max_feeds: 50 },
          revision: "prov-rev-1",
        },
      },
      {
        method: "PUT",
        path: "/feed-providers/gh-lists",
        body: { id: "gh-lists", name: "Renamed Lists", module: "github" },
      },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
    ]);

    // 1. Multi-page provider file selection submits files from both page 1 and page 2.
    const first = renderLive("/providers/gh-lists/files");
    fireEvent.click(await screen.findByLabelText("Select lists/page1.txt"));
    fireEvent.click(screen.getByLabelText("Next files page"));
    fireEvent.click(await screen.findByLabelText("Select lists/page2.txt"));
    fireEvent.click(screen.getByRole("button", { name: /2 selected/i }));
    fireEvent.click(screen.getByRole("button", { name: "Apply selection" }));
    await waitFor(() => {
      const call = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/gh-lists/files/apply");
      expect(call?.body).toEqual({
        add: [
          { file: "lists/page1.txt", format: "adblock" },
          { file: "lists/page2.txt", format: "plain" },
        ],
      });
    });

    // 2. Editing a provider name preserves stored intent and does NOT freeze inherited fields like max_feeds.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const nameInput = await screen.findByDisplayValue("GitHub Lists");
    fireEvent.change(nameInput, { target: { value: "Renamed Lists" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feed-providers/gh-lists");
      expect(put?.body).toEqual({ id: "gh-lists", name: "Renamed Lists", module: "github" });
    });
    first.unmount();

    // 3. Creating a GitHub provider sends `branch` and string `${secret:gh-pat}`.
    renderLive("/providers");
    fireEvent.click(await screen.findByRole("button", { name: "New provider" }));
    fireEvent.change(screen.getByPlaceholderText("My feed source"), { target: { value: "My GH" } });
    fireEvent.click(screen.getByRole("combobox", { name: "Module" }));
    const ghOpt = await screen.findByRole("option", { name: "github" });
    fireEvent.pointerDown(ghOpt);
    fireEvent.mouseUp(ghOpt);
    fireEvent.click(ghOpt);
    fireEvent.change(await screen.findByPlaceholderText("org-name"), { target: { value: "picket-org" } });
    fireEvent.change(screen.getByPlaceholderText("lists"), { target: { value: "feeds" } });
    fireEvent.change(screen.getByPlaceholderText("main"), { target: { value: "release" } });
    fireEvent.click(screen.getByRole("combobox", { name: "Credential secret" }));
    const secOpt = await screen.findByRole("option", { name: "gh-pat" });
    fireEvent.pointerDown(secOpt);
    fireEvent.mouseUp(secOpt);
    fireEvent.click(secOpt);
    fireEvent.click(screen.getByRole("button", { name: "Create provider" }));
    await waitFor(() => {
      const post = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers");
      const body = post?.body as { id?: string } | undefined;
      expect(body?.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      expect(post?.body).toMatchObject({
        name: "My GH",
        module: "github",
        config: { owner: "picket-org", repo: "feeds", branch: "release", token: "${secret:gh-pat}" },
      });
    });
  });

  it("creates Emerging Threats Open providers with Suricata version and restricts manual file formats", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/download-modules",
        body: [
          { id: "http", lists_files: false, formats: ["adblock", "hosts", "plain", "suricata", "misp-warninglist"] },
          { id: "emerging_threats", lists_files: true, formats: ["suricata", "plain"], default_feed: { format: "suricata" } },
        ],
      },
      { method: "GET", path: "/secrets", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/sqs-queues", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            {
              id: "emerging-threats",
              name: "Emerging Threats Open",
              module: "emerging_threats",
              enabled: true,
              config: { suricata_version: "8.0.7" },
              trigger: { kind: "dynamic", min_interval: "1h" },
              files: [],
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-provider-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-providers/emerging-threats/status",
        body: {
          provider: "emerging-threats",
          name: "Emerging Threats Open",
          module: "emerging_threats",
          enabled: true,
          checking: false,
          checks_24h: 1,
          failures_24h: 0,
          feeds: [],
          lists_files: true,
          listing_incomplete: false,
          pending_review: 0,
          skipped: { provider_cap: 0, install_limit: 0, pending: 0 },
          trigger: "dynamic",
        },
      },
      {
        method: "GET",
        path: "/feed-providers/emerging-threats/listing",
        body: {
          items: [
            {
              file: "rules/compromised-ips.txt",
              selected: false,
              excluded: false,
              excluded_by: [],
              feed: null,
              no_feed: null,
              confirmed_format: null,
              previews: [],
              detected_format: null,
              detect_outcome: "unrecognized",
              detect_candidates: [],
            },
          ],
          prefixes: [],
          next_cursor: null,
          listing: { files: 1, complete: true, listed_at: "2026-12-19T05:00:00Z" },
        },
      },
      {
        method: "POST",
        path: "/feed-providers",
        body: { id: "et-mirror", name: "ET Mirror", module: "emerging_threats", enabled: true },
      },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
    ]);

    // 1. Creating an emerging_threats provider sends suricata_version and optional base_url (no credentials).
    const first = renderLive("/providers");
    fireEvent.click(await screen.findByRole("button", { name: "New provider" }));
    fireEvent.change(screen.getByPlaceholderText("My feed source"), { target: { value: "ET Mirror" } });
    fireEvent.click(screen.getByRole("combobox", { name: "Module" }));
    const etOpt = await screen.findByRole("option", { name: "emerging_threats" });
    fireEvent.pointerDown(etOpt);
    fireEvent.mouseUp(etOpt);
    fireEvent.click(etOpt);
    expect(screen.queryByRole("combobox", { name: "Credential secret" })).toBeNull();
    fireEvent.change(await screen.findByPlaceholderText("8.0.7"), { target: { value: "8.0.7" } });
    fireEvent.change(screen.getByPlaceholderText("https://rules.emergingthreats.net"), {
      target: { value: "https://mirror.example/et" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create provider" }));
    await waitFor(() => {
      const post = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers");
      const body = post?.body as { id?: string } | undefined;
      expect(body?.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      expect(post?.body).toMatchObject({
        name: "ET Mirror",
        module: "emerging_threats",
        config: { suricata_version: "8.0.7", base_url: "https://mirror.example/et" },
      });
    });
    first.unmount();

    // 2. Files tab restricts manual format choices to Suricata and Plain list.
    renderLive("/providers/emerging-threats/files");
    fireEvent.click(await screen.findByLabelText("Select rules/compromised-ips.txt"));
    fireEvent.click(screen.getByRole("button", { name: /1 selected/i }));
    fireEvent.click(screen.getByRole("combobox", { name: "Format for rules/compromised-ips.txt" }));
    const optionLabels = (await screen.findAllByRole("option")).map((el) => el.textContent);
    expect(optionLabels).toEqual(["Plain domains", "Suricata rules"]);
  });

  it("handles MISP discovery, probe, Plain-only manual format selection, and reload while preserving multi-format HTTP ambiguity (#1091)", async () => {
    let mispProbed = false;
    let appliedAdds = false;
    const providerStatus = (provider: string, name: string, module: string) => ({
      provider,
      name,
      module,
      enabled: true,
      checking: false,
      checks_24h: 1,
      failures_24h: 0,
      feeds: [],
      lists_files: module !== "http",
      listing_incomplete: false,
      pending_review: 0,
      skipped: { provider_cap: 0, install_limit: 0, pending: 0 },
      trigger: "dynamic",
    });
    const listingFile = (
      file: string,
      overrides: Record<string, unknown> = {},
    ) => ({
      file,
      selected: false,
      excluded: false,
      excluded_by: [],
      feed: null,
      no_feed: null,
      confirmed_format: null,
      previews: [],
      detected_format: null,
      detect_outcome: null,
      detect_candidates: [],
      ...overrides,
    });
    const api = mockApi([
      {
        method: "GET",
        path: "/download-modules",
        body: [
          {
            id: "http",
            lists_files: false,
            formats: ["adblock", "hosts", "plain", "suricata", "misp-warninglist"],
            default_feed: { format: "adblock" },
          },
          {
            id: "misp",
            lists_files: true,
            formats: ["plain"],
            default_feed: { format: "plain" },
          },
        ],
      },
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            {
              id: "misp-main",
              name: "MISP Main",
              module: "misp",
              enabled: true,
              trigger: { kind: "dynamic" },
              files: [{ match: "*" }],
            },
            {
              id: "http-bare",
              name: "HTTP Bare",
              module: "http",
              enabled: true,
              trigger: { kind: "dynamic" },
              files: [],
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-provider-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-providers/misp-main/status",
        body: providerStatus("misp-main", "MISP Main", "misp"),
      },
      {
        method: "GET",
        path: "/feed-providers/http-bare/status",
        body: providerStatus("http-bare", "HTTP Bare", "http"),
      },
      {
        method: "GET",
        path: "/feed-providers/misp-main/listing",
        body: () => ({
          items: [
            listingFile("Hostname Only", {
              selected: true,
              feed: appliedAdds ? "misp-main-hostname-only" : null,
              confirmed_format: appliedAdds ? "plain" : null,
              previews: [],
              detected_format: mispProbed ? "plain" : null,
              detect_outcome: mispProbed ? "detected" : null,
              detect_candidates: mispProbed ? ["plain"] : [],
            }),
            listingFile("Second Hostname Event", {
              detected_format: mispProbed ? "plain" : null,
              detect_outcome: mispProbed ? "detected" : null,
              detect_candidates: mispProbed ? ["plain"] : [],
            }),
            listingFile("Empty Event", {
              selected: appliedAdds,
              feed: appliedAdds ? "misp-main-empty-event" : null,
              confirmed_format: appliedAdds ? "plain" : null,
              previews: [],
              detect_outcome: mispProbed ? "empty" : null,
            }),
            listingFile("Failing Event", {
              detect_outcome: mispProbed ? "error" : null,
            }),
          ],
          prefixes: [],
          next_cursor: null,
          listing: { files: 4, complete: true, listed_at: "2026-12-19T05:00:00Z" },
        }),
      },
      {
        method: "POST",
        path: "/feed-providers/misp-main/files/probe",
        body: () => {
          mispProbed = true;
          return [
            { file: "Hostname Only", outcome: "detected", detected_format: "plain", candidates: ["plain"], addresses_only: false, previews: [], error: null },
            { file: "Second Hostname Event", outcome: "detected", detected_format: "plain", candidates: ["plain"], addresses_only: false, previews: [], error: null },
            { file: "Empty Event", outcome: "empty", detected_format: null, candidates: [], addresses_only: false, previews: [], error: null },
            { file: "Failing Event", outcome: "error", detected_format: null, candidates: [], addresses_only: false, previews: [], error: "HTTP 500" },
          ];
        },
      },
      {
        method: "POST",
        path: "/feed-providers/misp-main/files/apply",
        body: () => {
          appliedAdds = true;
          return { applied: true };
        },
      },
      {
        method: "GET",
        path: "/feed-providers/http-bare/listing",
        body: {
          items: [
            listingFile("response", {
              detect_outcome: "ambiguous",
              detect_candidates: ["plain", "adblock"],
            }),
          ],
          prefixes: [],
          next_cursor: null,
          listing: null,
        },
      },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "block-main", name: "Main block", purpose: "block", feeds: [] }],
          next_cursor: null,
        },
      },
    ]);

    // 1. MISP discovery, prospective inclusion pattern, and probe.
    const first = renderLive("/providers/misp-main/files");
    expect(await screen.findByText("Hostname Only")).toBeInTheDocument();
    expect(await screen.findByLabelText("Inclusion pattern")).toHaveValue("*");

    fireEvent.click(screen.getByRole("button", { name: /Probe formats/i }));
    expect(await screen.findAllByText("Plain domains (detected)")).toHaveLength(2);
    expect(screen.getByText("Empty (manual format required)")).toBeInTheDocument();
    expect(screen.getByText("Probe error")).toBeInTheDocument();

    // 2. Selecting detected Hostname Only + empty Empty Event requires manual choice only for the
    //    empty file, and restricts the picker strictly to Plain domains.
    fireEvent.click(screen.getByLabelText("Select Hostname Only"));
    fireEvent.click(screen.getByLabelText("Select Empty Event"));
    fireEvent.click(screen.getByRole("button", { name: /2 selected/i }));
    expect(screen.queryByRole("combobox", { name: "Format for Hostname Only" })).toBeNull();
    const emptyPicker = screen.getByRole("combobox", { name: "Format for Empty Event" });
    expect(screen.getByRole("button", { name: "Apply selection" })).toBeDisabled();

    fireEvent.click(emptyPicker);
    const mispOptions = (await screen.findAllByRole("option")).map((el) => el.textContent);
    expect(mispOptions).toEqual(["Plain domains"]);
    const plainOpt = screen.getByRole("option", { name: "Plain domains" });
    fireEvent.pointerDown(plainOpt);
    fireEvent.mouseUp(plainOpt);
    fireEvent.click(plainOpt);

    fireEvent.click(screen.getByRole("button", { name: "Apply selection" }));
    await waitFor(() => {
      const apply = api.calls.find(
        (c) => c.method === "POST" && c.path === "/feed-providers/misp-main/files/apply",
      );
      expect(apply?.body).toEqual({
        add: [
          { file: "Hostname Only", format: "plain" },
          { file: "Empty Event", format: "plain" },
        ],
      });
    });
    first.unmount();

    // 3. Reloading MISP Files preserves confirmed/detected/error badges and Plain-only restriction.
    const reloaded = renderLive("/providers/misp-main/files");
    expect(await screen.findAllByText("Plain domains (confirmed)")).toHaveLength(2);
    expect(screen.getByText("Plain domains (detected)")).toBeInTheDocument();
    expect(screen.getByText("Probe error")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Select Failing Event"));
    fireEvent.click(screen.getByRole("button", { name: /1 selected/i }));
    fireEvent.click(screen.getByRole("combobox", { name: "Format for Failing Event" }));
    const reloadedOptions = (await screen.findAllByRole("option")).map((el) => el.textContent);
    expect(reloadedOptions).toEqual(["Plain domains"]);
    reloaded.unmount();

    // 4. Multi-format HTTP source preserves Ambiguous badge and offers all supported formats.
    renderLive("/providers/http-bare/files");
    expect(await screen.findByText("Ambiguous (Plain domains / Adblock)")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Select response"));
    fireEvent.click(screen.getByRole("button", { name: /1 selected/i }));
    fireEvent.click(screen.getByRole("combobox", { name: "Format for response" }));
    const httpOptions = (await screen.findAllByRole("option")).map((el) => el.textContent);
    expect(httpOptions).toEqual([
      "Adblock",
      "Hosts",
      "Plain domains",
      "Suricata rules",
      "MISP warninglist",
    ]);
  });

  it("honors provider-specific lists_files for HTTP tar, auto discovery, and single-file sources and reloads saved globs (#1090)", async () => {
    let tarGlob = "";
    let tarDiscovered = false;
    let autoPhase: "before" | "archive" | "reverted" = "before";
    let autoGlob = "";
    let autoNewMember = false;

    const statusOf = (
      provider: string,
      name: string,
      listsFiles: boolean,
      listing: { files: number; whole: boolean } | null,
      feeds: string[],
    ) => ({
      provider,
      name,
      module: "http",
      enabled: true,
      checking: false,
      checks_24h: 1,
      failures_24h: 0,
      feeds,
      lists_files: listsFiles,
      listing,
      listing_incomplete: false,
      pending_review: 0,
      skipped: { provider_cap: 0, install_limit: 0, pending: 0 },
      trigger: "dynamic",
    });

    const row = (file: string, overrides: Record<string, unknown> = {}) => ({
      file,
      selected: false,
      excluded: false,
      excluded_by: [],
      feed: null,
      no_feed: null,
      confirmed_format: null,
      previews: [],
      detected_format: null,
      detect_outcome: null,
      detect_candidates: [],
      ...overrides,
    });

    const api = mockApi([
      {
        method: "GET",
        path: "/download-modules",
        body: [
          {
            id: "http",
            lists_files: false,
            fixed_file: "response",
            formats: ["adblock", "hosts", "plain", "suricata", "misp-warninglist"],
            default_feed: { format: "adblock" },
          },
        ],
      },
      {
        method: "GET",
        path: "/feed-providers",
        body: () => ({
          items: [
            {
              id: "http-tar",
              name: "HTTP Explicit Tar",
              module: "http",
              enabled: true,
              config: { url: "https://lists.example/bundle.tar", archive: "tar" },
              trigger: { kind: "dynamic" },
              files: [
                { match: "lists/one.txt", feed: { format: "hosts" } },
                ...(tarGlob ? [{ match: tarGlob }] : []),
              ],
            },
            {
              id: "http-auto",
              name: "HTTP Auto Archive",
              module: "http",
              enabled: true,
              config: { url: "https://lists.example/auto" },
              trigger: { kind: "dynamic" },
              files: [
                { match: "lists/existing.txt", feed: { format: "hosts" } },
                ...(autoGlob ? [{ match: autoGlob }] : []),
              ],
            },
            {
              id: "http-single",
              name: "HTTP Single File",
              module: "http",
              enabled: true,
              config: { url: "https://lists.example/list.txt", archive: "none" },
              trigger: { kind: "dynamic" },
              files: [],
            },
          ],
          next_cursor: null,
        }),
      },
      { method: "GET", path: "/feed-provider-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-providers/http-tar/status",
        body: () =>
          statusOf(
            "http-tar",
            "HTTP Explicit Tar",
            true,
            tarDiscovered ? { files: 3, whole: true } : null,
            tarDiscovered ? ["http-tar-lists-one", "http-tar-lists-two"] : ["http-tar-lists-one"],
          ),
      },
      {
        method: "GET",
        path: "/feed-providers/http-tar/listing",
        body: () => ({
          items: tarDiscovered
            ? [
                row("lists/one.txt", { selected: true, feed: "http-tar-lists-one", confirmed_format: "hosts" }),
                row("lists/two.txt", { selected: Boolean(tarGlob), feed: tarGlob ? "http-tar-lists-two" : null }),
                row("other/skip.txt"),
              ]
            : [],
          prefixes: [],
          next_cursor: null,
          listing: tarDiscovered ? { files: 3, whole: true } : null,
        }),
      },
      {
        method: "POST",
        path: "/feed-providers/http-tar/files/apply",
        body: (c: Call) => {
          const b = c.body as { inclusion_pattern?: string };
          if (typeof b.inclusion_pattern === "string") tarGlob = b.inclusion_pattern;
          return { added: [], removed: [], ignored: [], unignored: [], bundles_updated: [] };
        },
      },
      {
        method: "POST",
        path: "/feed-providers/http-auto/check",
        status: 202,
        body: () => {
          autoPhase = "archive";
          return { result: "started", at: null };
        },
      },
      {
        method: "GET",
        path: "/feed-providers/http-auto/checks",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/feed-providers/http-auto/status",
        body: () => ({
          ...statusOf(
            "http-auto",
            "HTTP Auto Archive",
            autoPhase === "archive",
            autoPhase === "archive" ? { files: autoNewMember ? 3 : 2, whole: true } : null,
            autoPhase === "archive"
              ? ["http-auto-lists-existing", ...(autoNewMember ? ["http-auto-lists-new"] : [])]
              : ["http-auto"],
          ),
          failures_24h: autoPhase === "before" ? 17 : 0,
        }),
      },
      {
        method: "GET",
        path: "/feed-providers/http-auto/listing",
        body: () => ({
          items:
            autoPhase === "archive"
              ? [
                  row("lists/existing.txt", {
                    selected: true,
                    feed: "http-auto-lists-existing",
                    confirmed_format: "hosts",
                    previews: [],
                  }),
                  ...(autoNewMember ? [row("lists/new.txt", { selected: true, feed: "http-auto-lists-new" })] : []),
                  row("other/skip.txt"),
                ]
              : [row("response", { selected: true, feed: "http-auto", confirmed_format: "adblock" })],
          prefixes: [],
          next_cursor: null,
          listing: autoPhase === "archive" ? { files: autoNewMember ? 3 : 2, whole: true } : null,
        }),
      },
      {
        method: "POST",
        path: "/feed-providers/http-auto/files/apply",
        body: (c: Call) => {
          const b = c.body as { inclusion_pattern?: string };
          if (typeof b.inclusion_pattern === "string") autoGlob = b.inclusion_pattern;
          return { added: [], removed: [], ignored: [], unignored: [], bundles_updated: [] };
        },
      },
      {
        method: "GET",
        path: "/feed-providers/http-single/checks",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/feed-providers/http-single/status",
        body: {
          ...statusOf("http-single", "HTTP Single File", false, null, ["http-single"]),
          failures_24h: 19,
        },
      },
      {
        method: "GET",
        path: "/feed-providers/http-single/listing",
        body: {
          items: [row("response", { selected: true, feed: "http-single", confirmed_format: "adblock" })],
          prefixes: [],
          next_cursor: null,
          listing: null,
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "http-tar-lists-one", name: "lists/one.txt", format: "hosts", provider: "http-tar", file: "lists/one.txt" },
            { id: "http-auto-lists-existing", name: "lists/existing.txt", format: "hosts", provider: "http-auto", file: "lists/existing.txt" },
            { id: "http-single", name: "HTTP Single File", format: "adblock", provider: "http-single", file: "response" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            {
              id: "block-main",
              name: "Main block",
              purpose: "block",
              feeds: [{ feed: "http-tar-lists-one" }, { feed: "http-auto-lists-existing" }],
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    // 1. Explicit tar shows inclusion pattern editor even before discovery; save and reload keeps it
    //    and reflects newly discovered matching members alongside existing feeds.
    const tarBefore = renderLive("/providers/http-tar/files");
    const tarInput = await screen.findByLabelText("Inclusion pattern");
    expect(tarInput).toHaveValue("");
    fireEvent.change(tarInput, { target: { value: "lists/*.txt" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const apply = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/http-tar/files/apply");
      expect(apply?.body).toEqual({ inclusion_pattern: "lists/*.txt" });
    });
    tarBefore.unmount();

    tarDiscovered = true;
    const tarReloaded = renderLive("/providers/http-tar/files");
    expect(await screen.findByLabelText("Inclusion pattern")).toHaveValue("lists/*.txt");
    expect(await screen.findByText("lists/two.txt")).toBeInTheDocument();
    expect(screen.getByText("http-tar-lists-two")).toBeInTheDocument();
    expect(screen.getByText("http-tar-lists-one")).toBeInTheDocument();
    tarReloaded.unmount();

    // 2. Automatic discovery hides the pattern editor before an archive is identified, then
    //    surfaces it in the same mounted session once Check now identifies an archive.
    const autoSession = renderLive("/providers/http-auto");
    // Wait for status-backed 24h failures count ("17") so status has definitively loaded and rendered.
    expect(await screen.findByText("17")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    expect(await screen.findByText("response")).toBeInTheDocument();
    expect(screen.queryByLabelText("Inclusion pattern")).toBeNull();

    // Trigger Check now in the same mounted session -> mock transitions http-auto to an archive
    // and invalidates provider status + listing.
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    fireEvent.click(await screen.findByRole("button", { name: /Check now/i }));
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    const autoInput = await screen.findByLabelText("Inclusion pattern");
    expect(await screen.findByText("lists/existing.txt")).toBeInTheDocument();

    // 3. Save a glob on the discovered auto archive, reload, and verify newly discovered matching
    //    member is selected while existing feed membership is preserved.
    fireEvent.change(autoInput, { target: { value: "lists/*.txt" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const apply = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/http-auto/files/apply");
      expect(apply?.body).toEqual({ inclusion_pattern: "lists/*.txt" });
    });
    autoSession.unmount();

    autoNewMember = true;
    const autoReloaded = renderLive("/providers/http-auto/files");
    expect(await screen.findByLabelText("Inclusion pattern")).toHaveValue("lists/*.txt");
    expect(await screen.findByText("lists/new.txt")).toBeInTheDocument();
    expect(screen.getByText("http-auto-lists-new")).toBeInTheDocument();
    expect(screen.getByText("http-auto-lists-existing")).toBeInTheDocument();
    autoReloaded.unmount();

    // 4. Reverting the auto source to a single response keeps the editor reachable while a stale
    //    glob remains so the operator can clear it, then hides it once cleared.
    autoPhase = "reverted";
    const autoReverted = renderLive("/providers/http-auto/files");
    expect(await screen.findByText("response")).toBeInTheDocument();
    expect(await screen.findByText(/currently serves a single file/i)).toBeInTheDocument();
    const staleInput = screen.getByLabelText("Inclusion pattern");
    expect(staleInput).toHaveValue("lists/*.txt");
    fireEvent.change(staleInput, { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const clearCall = api.calls.find(
        (c) =>
          c.method === "POST" &&
          c.path === "/feed-providers/http-auto/files/apply" &&
          (c.body as { inclusion_pattern?: string }).inclusion_pattern === "",
      );
      expect(clearCall).toBeDefined();
    });
    await waitFor(() => {
      expect(screen.queryByLabelText("Inclusion pattern")).toBeNull();
    });
    autoReverted.unmount();

    // 5. Explicit single-file HTTP source (archive: none) keeps the pattern editor hidden even
    //    after its status payload has rendered.
    const single = renderLive("/providers/http-single");
    // Wait for status-backed 24h failures count ("19") so status has definitively loaded and rendered.
    expect(await screen.findByText("19")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    expect(await screen.findByText("response")).toBeInTheDocument();
    expect(screen.queryByLabelText("Inclusion pattern")).toBeNull();
    single.unmount();
  });

  it("renders Explain exception outcomes accurately and surfaces 409 trial revision conflicts (#1002)", async () => {
    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            {
              id: "trial-1",
              name: "Trial 1",
              purpose: "block",
              trial_profile: "default",
              revision: "b-rev-1",
              feeds: [{ feed: "cand-feed" }],
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/bundle-status", body: [] },
      {
        method: "GET",
        path: "/bundles/trial-1/status",
        body: {
          bundle: "trial-1",
          purpose: "block",
          status: "ok",
          building: false,
          attempt: 1,
          head: "head-1",
          behind_feeds: [],
          open_alerts: 0,
          previous: "version",
          feed_runs: {},
          shards: [],
          ip_shards: [],
          edges: {},
          safety_checks: [],
          compiled_totals: {
            dns_keys: 1,
            hot_keys: 1,
            cold_keys: 0,
            wildcard_patterns: 0,
            regex_patterns: 0,
            rich_rules: 0,
            ip_runs: 0,
            browser_rules: 0,
            suricata_signatures: 0,
          },
        },
      },
      {
        method: "GET",
        path: "/bundles/trial-1/safety-findings",
        body: { alerts: [], counts: { warn: 0, allow: 0, complete: true }, findings: { items: [], next_cursor: null } },
      },
      {
        method: "GET",
        path: "/bundles/trial-1/explain",
        body: {
          built: "current",
          outcome: "exception",
          matches: [{ role: "overridden", feed: "cand-feed", rule: "||ok.example^", kind: "subdomains" }],
        },
      },
      { method: "GET", path: "/feeds", body: { items: [{ id: "cand-feed", name: "Candidate", format: "adblock" }], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [{ id: "default", name: "Default", trial_bundles: ["trial-1"] }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/profiles/default/resolved",
        body: { stored: {}, inherited: {}, effective: {}, revision: "rev-stale" },
      },
      {
        method: "GET",
        path: "/trial-results",
        body: {
          complete: true,
          partial: [],
          total: 0,
          unattributed: 0,
          names_total: 0,
          devices_total: 0,
          observing_since: "2026-12-19T03:00:00Z",
          coverage: { state: "complete", total: 10, analysed: 10, unanalysed: 0, waiting_for_build: 0, records_pending: 0 },
          limits: [],
          names: [],
          devices: [],
        },
      },
      {
        method: "DELETE",
        path: "/profiles/default/trials/trial-1",
        status: 409,
        refuses: true,
        body: { error: { code: "intent_changed", message: "profile revision mismatch" } },
      },
    ]);

    renderLive("/bundles/trial-1");
    fireEvent.click(await screen.findByText("Check a name"));
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "ok.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Exception (passed over)")).toBeInTheDocument();
    expect(screen.queryByText("Decisive")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Stop trial" }));
    const confirmBtns = await screen.findAllByRole("button", { name: "Stop trial" });
    fireEvent.click(confirmBtns.at(-1)!);
    expect(await screen.findByText(/changed since you opened it/i)).toBeInTheDocument();
  });
});
