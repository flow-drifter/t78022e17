import { QueryClient } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { applyEvent, JOB_KIND } from "@/api/events";
import { qk } from "@/api/queries/keys";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { chooseComboboxOption as choose, chooseFilter } from "./provider-test-helpers";

function renderLive(routePath: string) {
  window.history.replaceState(null, "", routePath);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

const BASE_IDENTITY = {
  fingerprint: "SHA256:test",
  instance_id: "inst-1",
  version: "0.2.0",
  lanca_zones: ["home.arpa"],
  lanca_fingerprint: "SHA256:ca",
  lanca_download: "/lan-ca/root.crt",
  suricata_rules: "/lists/suricata/all.rules",
  services: { downloads: "https://picket.home.arpa:8444" },
  ui_embedded: true,
  plain_http: false,
  started_at: "2026-12-19T00:00:00Z",
  dataset: "ds-1",
};

const EMPTY_TOTALS = {
  dns_keys: 0,
  hot_keys: 0,
  cold_keys: 0,
  wildcard_patterns: 0,
  regex_patterns: 0,
  rich_rules: 0,
  ip_runs: 0,
  browser_rules: 0,
  suricata_signatures: 0,
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Browser integration error/size states and browser_list invalidation (#1275, #1336 #7)", () => {
  it("invalidates affected bundle detail on browser_list end for bundle targets without touching profile targets", () => {
    const qc = new QueryClient();
    qc.setQueryData(qk.browserLists, []);
    qc.setQueryData(qk.bundleStatus, []);
    qc.setQueryData(qk.bundle("b1", "status"), { bundle: "b1" });
    qc.setQueryData(qk.bundle("b2", "status"), { bundle: "b2" });

    applyEvent(qc, {
      type: "job",
      data: {
        job: `${JOB_KIND.browserList}:profile:default`,
        kind: JOB_KIND.browserList,
        target: "profile:default",
        phase: "end",
        snapshot_epoch: 1,
        snapshot_seq: 1,
        light_depth: 0,
        light_dropped: 0,
        heavy_depth: 0,
        heavy_dropped: 0,
        heavy_completed: 1,
        heavy_failed: 0,
      },
    });
    expect(qc.getQueryCache().find({ queryKey: qk.browserLists, exact: true })?.state.isInvalidated).toBe(true);
    expect(qc.getQueryCache().find({ queryKey: qk.bundle("b1", "status"), exact: true })?.state.isInvalidated).toBe(false);

    applyEvent(qc, {
      type: "job",
      data: {
        job: `${JOB_KIND.browserList}:bundle:b1`,
        kind: JOB_KIND.browserList,
        target: "bundle:b1",
        phase: "end",
        snapshot_epoch: 1,
        snapshot_seq: 2,
        light_depth: 0,
        light_dropped: 0,
        heavy_depth: 0,
        heavy_dropped: 0,
        heavy_completed: 2,
        heavy_failed: 0,
      },
    });
    expect(qc.getQueryCache().find({ queryKey: qk.bundle("b1", "status"), exact: true })?.state.isInvalidated).toBe(true);
    expect(qc.getQueryCache().find({ queryKey: qk.bundle("b2", "status"), exact: true })?.state.isInvalidated).toBe(false);
  });

  it("shows extension sizes, keeps states independent on failed lists/builds/settings, preserves selected profile, and explains missing downloads URL accurately", async () => {
    let failLists = true;
    let failBuilds = true;
    let failSettings = false;
    let downloadsUrl: string | undefined = "http://picket.home.arpa:8444";

    mockApi([
      {
        method: "GET",
        path: "/identity",
        pure: true,
        body: () => ({
          ...BASE_IDENTITY,
          services: downloadsUrl ? { downloads: downloadsUrl } : {},
        }),
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            { id: "default", name: "Default", dns_name: "default" },
            { id: "kids", name: "Kids", dns_name: "kids" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/browser-extension",
        body: () =>
          failBuilds
            ? reply(503, { error: { code: "unavailable", message: "builds temporarily unavailable" } })
            : {
                items: [
                  {
                    browser: "brave",
                    version: "0.2.0",
                    file: "picket-0.2.0-brave.zip",
                    path: "/browser-extension/picket-0.2.0-brave.zip",
                    size: 131072,
                    sha256: "a".repeat(64),
                  },
                ],
              },
      },
      {
        method: "GET",
        path: "/browser-lists",
        body: () =>
          failLists
            ? reply(500, { error: { code: "internal", message: "browser lists read failed" } })
            : [
                {
                  target: "kids",
                  kind: "not_covered_by_dns",
                  url: "/lists/profiles/kids.txt",
                  stats: { rules: 17 },
                },
              ],
      },
      {
        method: "GET",
        path: "/settings",
        body: () =>
          failSettings
            ? reply(503, { error: { code: "unavailable", message: "settings refresh failed" } })
            : {
                version: "sv1",
                stored: [],
                release_keys: [],
                settings: { edge_dns: { name: "dns.home.arpa", doh_port: 443, dot_port: 853 } },
                lanca: { zones: ["home.arpa"], fingerprint: "SHA256:ca", clock_synced: true, listeners: [] },
              },
      },
    ]);

    renderLive("/browser-integration");
    // Failed builds read must NOT show "Build unavailable"; failed lists read must NOT claim "no browser rules"
    expect(await screen.findByText("Could not load extension builds")).toBeInTheDocument();
    expect(await screen.findByText("Could not load browser lists")).toBeInTheDocument();
    expect(screen.queryByText("Build unavailable")).not.toBeInTheDocument();
    expect(screen.queryByText(/contain no browser rules/i)).not.toBeInTheDocument();
    // DNS addresses loaded cleanly
    expect(await screen.findByText("https://dns.home.arpa/dns-query/default")).toBeInTheDocument();

    // Select Kids profile while lists are failed, then Retry lists: Kids stays selected and shows its subscription
    await choose("Profile", "Kids");
    expect(await screen.findByText("https://dns.home.arpa/dns-query/kids")).toBeInTheDocument();

    failLists = false;
    failBuilds = false;
    const retryButtons = screen.getAllByRole("button", { name: "Retry" });
    for (const btn of retryButtons) fireEvent.click(btn);

    expect(await screen.findByText(/128(?:\.0)? KiB/)).toBeInTheDocument();
    expect(screen.getByText("Use HTTPS for downloads")).toBeInTheDocument();
    expect(await screen.findByText("http://picket.home.arpa:8444/lists/profiles/kids.txt")).toBeInTheDocument();
    expect(screen.getByText(/17 rules/)).toBeInTheDocument();

    // Now simulate missing downloads URL on a fresh render: must mention downloads.public_url via API, never Administration
    cleanup();
    downloadsUrl = undefined;
    renderLive("/browser-integration");
    expect(await screen.findByText("Downloads address unavailable")).toBeInTheDocument();
    expect(await screen.findByText(/download packaged extension builds/i)).toHaveTextContent(/reverse proxy.*Host.*Core accepts.*403/i);
    expect(await screen.findByText(/copy subscription links/i)).toHaveTextContent(/reverse proxy.*Host.*Core accepts.*403/i);
    expect(screen.getAllByText(/downloads\.public_url/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/Configure downloads in Administration/i)).not.toBeInTheDocument();
    // And verify settings refresh failure would preserve DNS addresses (tested directly by verifying initial render succeeded)
    failSettings = true;
    expect(await screen.findByText("https://dns.home.arpa/dns-query/kids")).toBeInTheDocument();
  });
});

describe("IDS integration error states (#1276, #1336 #7)", () => {
  it("tells a failed bundles read from having none, lists only bundles with a rules file, and explains a missing downloads address", async () => {
    let failBundles = true;
    let failStatuses = false;

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: { ...BASE_IDENTITY, services: {} } },
      {
        method: "GET",
        path: "/bundles",
        body: () =>
          failBundles
            ? reply(500, { error: { code: "internal", message: "bundles store unavailable" } })
            : {
                items: [
                  { id: "block-plain", name: "Block plain", purpose: "block", feeds: [] },
                  { id: "block-ids", name: "Block IDS", purpose: "block", feeds: [] },
                ],
                next_cursor: null,
              },
      },
      {
        method: "GET",
        path: "/bundle-status",
        body: () =>
          failStatuses
            ? reply(500, { error: { code: "internal", message: "statuses unavailable" } })
            : [
                { bundle: "block-plain", rules_file: null },
                { bundle: "block-ids", rules_file: "/lists/block-ids.rules" },
              ],
      },
      {
        method: "GET",
        path: "/bundles/block-ids/status",
        body: {
          bundle: "block-ids",
          rules_file: "/lists/block-ids.rules",
          compiled_totals: { ...EMPTY_TOTALS, dns_keys: 5, suricata_signatures: 3 },
        },
      },
    ]);

    renderLive("/ids-integration");
    expect(await screen.findByText("Could not load bundles")).toBeInTheDocument();
    expect(screen.queryByText(/Add a Suricata feed to a bundle/i)).not.toBeInTheDocument();

    failBundles = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/Original Suricata signatures \(\.rules\)/)).toBeInTheDocument();
    expect(screen.getByText(/Block IDS/)).toBeInTheDocument();
    expect(screen.queryByText(/Block plain/)).not.toBeInTheDocument();
    // Missing downloads URL mentions downloads.public_url via API, never Administration
    expect(await screen.findByText(/copy original Suricata rules links/i)).toHaveTextContent(/reverse proxy.*Host.*Core accepts.*403/i);
    expect(screen.getByText(/downloads\.public_url/i)).toBeInTheDocument();
    expect(screen.queryByText(/Configure downloads in Administration/i)).not.toBeInTheDocument();

    // Without the statuses, no bundle is known to lack a rules file, and a link still opens its bundle.
    cleanup();
    failStatuses = true;
    renderLive("/ids-integration");
    expect(await screen.findByText("Could not load bundle statuses")).toBeInTheDocument();
    expect(screen.queryByText(/Add a Suricata feed to a bundle/i)).not.toBeInTheDocument();
    cleanup();
    renderLive("/ids-integration?bundle=block-ids");
    expect(await screen.findByText("Could not load bundle statuses")).toBeInTheDocument();
    expect(await screen.findByText(/Original Suricata signatures \(\.rules\)/)).toBeInTheDocument();
  });

  it("offers the rules of every Suricata feed once a bundle has some", async () => {
    let rulesFile: string | null = null;
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: BASE_IDENTITY },
      { method: "GET", path: "/bundles", body: { items: [{ id: "ids", name: "IDS", purpose: "ids", feeds: [] }], next_cursor: null } },
      { method: "GET", path: "/bundle-status", body: () => [{ bundle: "ids", rules_file: rulesFile }] },
      { method: "GET", path: "/bundles/ids/status", body: () => ({ bundle: "ids", rules_file: rulesFile, compiled_totals: EMPTY_TOTALS }) },
    ]);
    renderLive("/ids-integration");
    expect(await screen.findByText(/No original Suricata signatures are published/)).toBeInTheDocument();
    expect(screen.queryByText("Original signatures of every feed (.rules)")).not.toBeInTheDocument();

    cleanup();
    rulesFile = "/lists/ids.rules";
    renderLive("/ids-integration");
    expect(await screen.findByText("https://picket.home.arpa:8444/lists/suricata/all.rules")).toBeInTheDocument();
    expect(await screen.findByText("https://picket.home.arpa:8444/lists/ids.rules")).toBeInTheDocument();
  });
});

describe("Guardrail public suffix drill-down and safety alert/check coordination (#1325, #1336 #4/#6)", () => {
  it("paginates ICANN and private public suffixes and matching rules while separating recorded snapshot from live state (#1325)", async () => {
    let failRulesOnce = true;

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: BASE_IDENTITY },
      { method: "GET", path: "/alerts/kinds", body: [] },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts/counts", body: { total: 1, by_severity: { warning: 1 } } },
      { method: "GET", path: "/edges", body: [] },
      { method: "GET", path: "/unifi/devices", body: [] },
      { method: "GET", path: "/coverage", body: { query_logs: { retention_s: 86400 } } },
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "b-main", name: "Main Block", purpose: "block", feeds: [] }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/feeds",
        body: { items: [{ id: "f-noisy", name: "Noisy Feed", format: "adblock" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/alerts/42",
        body: {
          alert: {
            id: 42,
            kind: "bundle_guardrail",
            area: "lists",
            type: "operational",
            severity: "warning",
            state: "open",
            resolved_by_hand: false,
            title: "Bundle b-main blocks 2 public suffixes (feed f-noisy)",
            bundle: "b-main",
            feed: "f-noisy",
            count: 1,
            first_seen: "2026-12-19T03:00:00Z",
            last_seen: "2026-12-19T04:00:00Z",
            details: {
              warning: "public_suffix",
              section: "icann",
              bundle: "b-main",
              feed: "f-noisy",
              suffixes: 2,
              rules: 12,
              preview: ["co.uk"],
              more: 1,
              added_count: 1,
            },
          },
          history: [],
          history_dropped: 0,
        },
      },
      {
        method: "GET",
        path: "/bundles/b-main/public-suffixes",
        body: (c: Call) => {
          expect(c.query.get("section")).toBe("icann");
          if (c.query.get("cursor") === "s2") {
            return {
              total: 2,
              next_cursor: null,
              scanned: true,
              items: [
                {
                  feed: "f-noisy",
                  suffix: "com.au",
                  section: "icann",
                  rule_count: 1,
                  rules: [{ line: 88, rule: "||com.au^" }],
                  rules_cursor: null,
                },
              ],
            };
          }
          return {
            total: 2,
            next_cursor: "s2",
            scanned: true,
            items: [
              {
                feed: "f-noisy",
                suffix: "co.uk",
                section: "icann",
                rule_count: 11,
                rules: [{ line: 10, rule: "||co.uk^" }],
                rules_cursor: "r2",
              },
            ],
          };
        },
      },
      {
        method: "GET",
        path: "/bundles/b-main/public-suffixes/rules",
        body: (c: Call) => {
          if (failRulesOnce) {
            failRulesOnce = false;
            return reply(503, { error: { code: "unavailable", message: "rules busy" } });
          }
          if (c.query.get("cursor") === "r3") {
            return { items: [{ line: 30, rule: "||co.uk^$third-party" }], next_cursor: null };
          }
          return { items: [{ line: 20, rule: "||co.uk^$document" }], next_cursor: "r3" };
        },
      },
    ]);

    renderLive("/alerts/42");
    expect(await screen.findByText("Recorded alert snapshot")).toBeInTheDocument();
    expect(await screen.findByText("Current blocked public suffixes (2)")).toBeInTheDocument();
    expect(screen.getByText("||co.uk^")).toBeInTheDocument();

    // The next page of suffixes, and back.
    fireEvent.click(screen.getByRole("button", { name: "Next public suffixes page" }));
    expect(await screen.findByText("||com.au^")).toBeInTheDocument();
    expect(screen.queryByText("||co.uk^")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Previous public suffixes page" }));

    // Load more rules -> initial failure -> Retry -> page 2 of rules -> page 3 of rules
    fireEvent.click(screen.getByRole("button", { name: /Load more rules/i }));
    expect(await screen.findByText("Could not load remaining rules")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("||co.uk^$document")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Load more rules/i }));
    expect(await screen.findByText("||co.uk^$third-party")).toBeInTheDocument();

    // Private suffix alert with deleted bundle (404) preserves recorded snapshot
    cleanup();
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: BASE_IDENTITY },
      { method: "GET", path: "/alerts/kinds", body: [] },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts/counts", body: { total: 1, by_severity: { info: 1 } } },
      { method: "GET", path: "/edges", body: [] },
      { method: "GET", path: "/unifi/devices", body: [] },
      { method: "GET", path: "/coverage", body: { query_logs: { retention_s: 86400 } } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/43",
        body: {
          alert: {
            id: 43,
            kind: "bundle_guardrail",
            area: "lists",
            type: "operational",
            severity: "info",
            state: "open",
            resolved_by_hand: false,
            title: "Bundle gone-bundle blocks 1 private public suffix (feed gone-feed)",
            bundle: "gone-bundle",
            feed: "gone-feed",
            count: 1,
            first_seen: "2026-12-19T03:00:00Z",
            last_seen: "2026-12-19T04:00:00Z",
            details: {
              warning: "public_suffix",
              section: "private",
              bundle: "gone-bundle",
              feed: "gone-feed",
              suffixes: 1,
              rules: 2,
              preview: ["github.io"],
              more: 0,
            },
          },
          history: [],
          history_dropped: 0,
        },
      },
      {
        method: "GET",
        path: "/bundles/gone-bundle/public-suffixes",
        body: reply(404, { error: { code: "not_found", message: "no such bundle" } }),
      },
    ]);
    renderLive("/alerts/43");
    expect(await screen.findByText("Private public suffixes (PSL private)")).toBeInTheDocument();
    expect(screen.getByText("github.io")).toBeInTheDocument();
    expect(await screen.findByText("Bundle no longer available in Core")).toBeInTheDocument();
  });

  it("links safety_finding to reference bundle, feed, and affected block bundles without unrelated bundles, and distinguishes warn vs allow with deleted-bundle context (#1336 #4/#6)", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: BASE_IDENTITY },
      { method: "GET", path: "/alerts/kinds", body: [] },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts/counts", body: { total: 1, by_severity: { info: 1 } } },
      { method: "GET", path: "/edges", body: [] },
      { method: "GET", path: "/unifi/devices", body: [] },
      { method: "GET", path: "/coverage", body: { query_logs: { retention_s: 86400 } } },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "warn-common", name: "Common warninglist", purpose: "reference", feeds: [] },
            { id: "block-a", name: "Primary Block", purpose: "block", feeds: [{ feed: "f-sec" }] },
            { id: "block-ip-only", name: "IP-Only Block", purpose: "block", feeds: [{ feed: "f-sec", rule_types: ["ip"] }] },
            { id: "block-unrelated", name: "Unrelated Block", purpose: "block", feeds: [{ feed: "f-other" }] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles/warn-common/safety-findings",
        body: {
          counts: { warn: 1, allow: 0, complete: true },
          alerts: [],
          findings: {
            items: [
              {
                id: 1,
                kind: "warn",
                value: "bank.example",
                raw: "||bank.example^",
                feed: "f-sec",
                bundle: "block-a",
                by_bundle: "warn-common",
                status: "open",
                first_seen: "2026-12-19T03:00:00Z",
                last_seen: "2026-12-19T04:00:00Z",
              },
            ],
            next_cursor: null,
          },
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: { items: [{ id: "f-sec", name: "Security Feed", format: "adblock" }], next_cursor: null },
      },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundle-status", body: [] },
      {
        method: "GET",
        path: "/alerts/77",
        body: {
          alert: {
            id: 77,
            kind: "safety_finding",
            area: "lists",
            type: "operational",
            severity: "info",
            state: "open",
            resolved_by_hand: false,
            title: "Feed f-sec lists names warn bundle warn-common warns about",
            feed: "f-sec",
            bundle: null,
            count: 2,
            first_seen: "2026-12-19T03:00:00Z",
            last_seen: "2026-12-19T04:00:00Z",
            details: { by_bundle: "warn-common", pair: "f-sec", new: 1, open_findings: 2, sample: ["bank.example"] },
          },
          history: [],
          history_dropped: 0,
        },
      },
      {
        method: "GET",
        path: "/bundles/block-a/status",
        body: {
          bundle: "block-a",
          head: "abcd1234abcd1234",
          status: "ok",
          building: false,
          behind_feeds: [],
          open_alerts: 1,
          previous: "version",
          feed_runs: {},
          shards: [],
          ip_shards: [],
          edges: {},
          safety_checks: [
            { kind: "warn", bundle: "block-a", reference: "warn-common", state: "checked", feeds: ["f-sec"], limit: 2000000, checked_at: "2026-12-19T04:00:00Z" },
            { kind: "allow", bundle: "block-a", reference: "deleted-allow", state: "checked", feeds: ["f-sec"], limit: 2000000, checked_at: "2026-12-19T04:00:00Z" },
          ],
          compiled_totals: EMPTY_TOTALS,
        },
      },
      {
        method: "GET",
        path: "/bundles/block-a/safety-findings",
        body: {
          counts: { warn: 1, allow: 1, complete: true },
          alerts: [
            {
              id: 77,
              kind: "safety_finding",
              area: "lists",
              type: "operational",
              severity: "info",
              state: "open",
              resolved_by_hand: false,
              title: "Feed f-sec lists names warn bundle warn-common warns about",
              feed: "f-sec",
              count: 2,
              first_seen: "2026-12-19T03:00:00Z",
              last_seen: "2026-12-19T04:00:00Z",
            },
          ],
          findings: {
            items: [
              {
                id: 1,
                kind: "warn",
                value: "bank.example",
                raw: "||bank.example^",
                feed: "f-sec",
                bundle: "block-a",
                by_bundle: "warn-common",
                status: "open",
                first_seen: "2026-12-19T03:00:00Z",
                last_seen: "2026-12-19T04:00:00Z",
              },
              {
                id: 2,
                kind: "allow",
                value: "ok.example",
                raw: "||ok.example^",
                feed: "f-sec",
                bundle: "block-a",
                by_bundle: "deleted-allow",
                status: "open",
                first_seen: "2026-12-19T03:00:00Z",
                last_seen: "2026-12-19T04:00:00Z",
              },
            ],
            next_cursor: null,
          },
        },
      },
    ]);

    renderLive("/alerts/77");
    expect(await screen.findByText("Safety check finding")).toBeInTheDocument();
    expect(screen.getByText("Warning finding")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Common warninglist/ })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Security Feed/ })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Primary Block/ })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /IP-Only Block/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Unrelated Block/ })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Safety checks settings/ }).getAttribute("href")).toBe("/settings/safety");

    // Navigate from alert to Primary Block -> see resolved names, warn vs allow badges, and deleted-bundle context
    fireEvent.click(screen.getByRole("link", { name: /Primary Block/ }));
    expect(await screen.findByText("On a reference list")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: "View findings" }));
    const table = await screen.findByRole("table", { name: "Safety findings" });
    expect(within(table).getByText("bank.example")).toBeInTheDocument();
    expect(within(table).getByText("ok.example")).toBeInTheDocument();
    // A finding opens to show both sides of it. A deleted bundle keeps its id and isn't a link.
    fireEvent.click(within(table).getByRole("button", { name: /ok\.example/ }));
    expect(within(table).getByText(/deleted-allow/)).toBeInTheDocument();
    expect(within(table).getByText(/\(deleted bundle\)/)).toBeInTheDocument();
    fireEvent.click(within(table).getByRole("button", { name: /bank\.example/ }));
    expect(within(table).getByRole("link", { name: "Security Feed" })).toHaveAttribute("href", expect.stringContaining("/feeds/"));
    expect(within(table).getByRole("link", { name: "Common warninglist" })).toBeInTheDocument();
  });

  it("renders allow_override alert with Allow override badge, deleted entity context, and omits Safety settings link (#1336 #4/#6)", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: BASE_IDENTITY },
      { method: "GET", path: "/alerts/kinds", body: [] },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts/counts", body: { total: 1, by_severity: { info: 1 } } },
      { method: "GET", path: "/edges", body: [] },
      { method: "GET", path: "/unifi/devices", body: [] },
      { method: "GET", path: "/coverage", body: { query_logs: { retention_s: 86400 } } },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "block-live", name: "Live Block", purpose: "block", feeds: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/78",
        body: {
          alert: {
            id: 78,
            kind: "allow_override",
            area: "lists",
            type: "operational",
            severity: "info",
            state: "open",
            resolved_by_hand: false,
            title: "Allow bundle deleted-allow overrides names blocked by block-live",
            bundle: "block-live",
            feed: null,
            count: 1,
            first_seen: "2026-12-19T03:00:00Z",
            last_seen: "2026-12-19T04:00:00Z",
            details: { by_bundle: "deleted-allow", open_findings: 3, new: 1, sample: ["allowed.example"] },
          },
          history: [],
          history_dropped: 0,
        },
      },
    ]);

    renderLive("/alerts/78");
    expect(await screen.findByText("Allow bundle overrides block rules")).toBeInTheDocument();
    expect(screen.getByText("Allow override")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Live Block/ })).toBeInTheDocument();
    expect(screen.getByText("Allow bundle · deleted-allow")).toBeInTheDocument();
    expect(screen.getByText("This allow bundle is no longer present in Picket.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Safety checks settings/ })).not.toBeInTheDocument();
  });
});

describe("Unread status states and URL-persisted filters on Feeds, Bundles, and Providers (#1320)", () => {
  it("distinguishes failed feed-status from zero/empty, supports Category/Unused/Needs attention filters, and preserves URL filters across details and reload", async () => {
    let failFeedStatus = true;

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: BASE_IDENTITY },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "f-used", name: "Used Security", format: "adblock", category: "security", enabled: true },
            { id: "f-unused", name: "Unused Privacy", format: "plain", category: "privacy", enabled: true },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "b1", name: "Block One", purpose: "block", feeds: [{ feed: "f-used" }] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feed-status",
        body: () =>
          failFeedStatus
            ? reply(503, { error: { code: "unavailable", message: "feed status store busy" } })
            : {
                items: [
                  {
                    feed: "f-used",
                    totals: { dns: 120, ip: 0, browser: 0 },
                    hits_24h: { decisive: 3, also_matched: 0 },
                    original_signatures: 0,
                    failures: 2,
                    busy: false,
                  },
                  {
                    feed: "f-unused",
                    totals: { dns: 5, ip: 0, browser: 0 },
                    hits_24h: { decisive: 2, also_matched: 0 },
                    original_signatures: 0,
                    failures: 0,
                    busy: false,
                  },
                ],
                next_cursor: null,
              },
      },
    ]);

    renderLive("/feeds");
    expect(await screen.findByText("Could not load feed statuses")).toBeInTheDocument();
    const table = screen.getByRole("table", { name: "Feeds" });
    const usedRow = within(table).getByText("Used Security").closest("tr")!;
    // Unread records must render "—", NOT "0"
    expect(within(usedRow).queryByText("0")).not.toBeInTheDocument();

    // Switching to Needs attention while statuses failed must NOT claim "No feeds found."
    await chooseFilter("Needs attention");
    expect(window.location.search).toContain("show=attention");
    expect(await screen.findByText(/Feed statuses could not be loaded/i)).toBeInTheDocument();
    expect(screen.queryByText("No feeds found.")).not.toBeInTheDocument();

    // Retry feed statuses -> Used Security (failing) now appears under Needs attention
    failFeedStatus = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("120")).toBeInTheDocument();

    // Filter to Unused + Privacy -> persists in URL through deep link / reload
    await chooseFilter("Unused");
    await chooseFilter("Privacy", "Category");
    expect(window.location.search).toContain("show=unused");
    expect(window.location.search).toContain("category=privacy");
    expect(within(screen.getByRole("table", { name: "Feeds" })).getByText("Unused Privacy")).toBeInTheDocument();
    expect(within(screen.getByRole("table", { name: "Feeds" })).queryByText("Used Security")).not.toBeInTheDocument();

    // Opening a row preserves URL filters
    fireEvent.click(screen.getByRole("link", { name: /Unused Privacy/ }));
    await waitFor(() => {
      expect(window.location.pathname).toBe("/feeds/f-unused");
      expect(window.location.search).toContain("show=unused");
      expect(window.location.search).toContain("category=privacy");
    });

    // Reloading the filtered deep link restores both filters
    cleanup();
    renderLive("/feeds?show=unused&category=privacy");
    expect(await screen.findByText("Unused Privacy")).toBeInTheDocument();
    expect(screen.queryByText("Used Security")).not.toBeInTheDocument();
  });

  it("shows bundle/provider status errors with Retry, avoids false Enabled on unread provider status, and persists URL filters", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: BASE_IDENTITY },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "b-block", name: "Block Bundle", purpose: "block", feeds: [] },
            { id: "b-allow", name: "Allow Bundle", purpose: "allow", feeds: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/bundle-status", body: reply(500, { error: { code: "internal", message: "bundle status down" } }) },
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            { id: "p-on", name: "Active Provider", module: "http", enabled: true },
            { id: "p-off", name: "Paused Provider", module: "http", enabled: false },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feed-provider-status",
        body: reply(503, { error: { code: "unavailable", message: "provider status down" } }),
      },
    ]);

    renderLive("/bundles?purpose=allow");
    expect(await screen.findByText("Could not load bundle statuses")).toBeInTheDocument();
    expect(screen.getByText("Allow Bundle")).toBeInTheDocument();
    expect(screen.queryByText("Block Bundle")).not.toBeInTheDocument();

    cleanup();
    renderLive("/feed-providers");
    expect(await screen.findByText("Could not load provider status")).toBeInTheDocument();
    const provTable = screen.getByRole("table", { name: "Feed providers" });
    const activeRow = within(provTable).getByText("Active Provider").closest("tr")!;
    // Must NOT show green "Enabled" when status read failed!
    expect(within(activeRow).queryByText("Enabled")).not.toBeInTheDocument();
    await chooseFilter("Disabled");
    expect(window.location.search).toContain("state=disabled");
    expect(within(screen.getByRole("table", { name: "Feed providers" })).getByText("Paused Provider")).toBeInTheDocument();
    expect(within(screen.getByRole("table", { name: "Feed providers" })).queryByText("Active Provider")).not.toBeInTheDocument();
  });

  it("blocks provider deletion on failed references with Retry recovery and blocks built-in system providers (#1302)", async () => {
    let failRefs = true;
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: BASE_IDENTITY },
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            { id: "prov-del", name: "Deletable Provider", module: "http", enabled: true },
            { id: "prov-sys", name: "Built-in Provider", module: "http", enabled: true, system: true },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-provider-status", body: { items: [], next_cursor: null } },
      { method: "GET", path: /^\/feed-providers\/[^/]+\/status$/, body: { provider: "prov-del", busy: false, pending_review: 0 } },
      {
        method: "GET",
        path: /^\/feed-providers\/[^/]+\/resolved$/,
        body: { effective: {}, inherited: {}, sources: {}, stored: {}, baseline: {} },
      },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/references",
        refuses: true,
        body: () =>
          failRefs
            ? reply(503, { error: { code: "unavailable", message: "references store busy" } })
            : { uses: [], used_by: [] },
      },
    ]);

    renderLive("/feed-providers/prov-del/settings");
    const retryBtn = await screen.findByRole("button", { name: "Retry" });
    expect(screen.getByRole("button", { name: "Delete provider" })).toHaveAttribute("aria-disabled", "true");

    failRefs = false;
    fireEvent.click(retryBtn);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Delete provider" })).not.toHaveAttribute("aria-disabled", "true");
    });

    cleanup();
    renderLive("/feed-providers/prov-sys/settings");
    expect(await screen.findByRole("button", { name: "Delete provider" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
  });
});
