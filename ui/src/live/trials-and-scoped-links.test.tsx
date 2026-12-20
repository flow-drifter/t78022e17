import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Alert } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { decisionQueryParam, scopedQueriesFilters } from "./edge-telemetry";
import { buildFinderResults } from "./finder-index";
import { trialMatchFilters } from "./trials";

const CUSTOM_FROM = "2026-11-22T00:00:00Z";
const CUSTOM_TO = "2026-11-22T03:00:00Z";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function simulateBack(targetPath: string) {
  act(() => {
    const currentIdx = (window.history.state as { picketIndex?: number } | null)?.picketIndex ?? 1;
    window.history.replaceState({ picketIndex: currentIdx - 1 }, "", targetPath);
    window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: currentIdx - 1 } }));
  });
}

function makeChartRange(from: string, to: string, stepS = 300) {
  return {
    from,
    to,
    step_s: stepS,
    retained_from: "2026-11-15T00:00:00Z",
    clipped: false,
    complete: true,
    incomplete_reason: null,
  };
}

function makeLogRecord(overrides: Record<string, unknown> = {}) {
  return {
    id: "rec-1",
    ts: "2026-12-19T20:00:00Z",
    edge: "e-home",
    listener: "udp:53",
    proto: "udp",
    source_addr: "10.0.0.10",
    device: "aa:bb:cc:dd:ee:01",
    ctag: null,
    profile: "kids",
    assignment: "asgn-1",
    refusal: null,
    qname: "social.example",
    qtype: "A",
    decision: "allow",
    rcode: "NOERROR",
    reason: null,
    cname: [],
    answer_id: null,
    answer_missing: false,
    wire_check: null,
    cold_check: null,
    cold_unchecked: [],
    truncated: false,
    us: { total: 420 },
    ...overrides,
  };
}

function makeLogDetail(overrides: Record<string, unknown> = {}) {
  return {
    ...makeLogRecord(overrides),
    attribution: null,
    lookups: [],
    versions: null,
    answer: null,
    response: {
      records: ["social.example. 60 IN A 198.51.100.1"],
      decoded: null,
      incomplete: false,
      approximate: false,
    },
    would_blocks: [],
    context: {
      profile_selection: { reason: "network_profile", listener: "udp:53" },
      policy: { edge_config: "cfg-0123456789abcdef", edge_config_recorded: "cfg-0123456789abcdef", bundles: {} },
      since: { profile_changed: false, bundle_changed: [], complete: true },
    },
    device_context: null,
    device_id: null,
    ...overrides,
  };
}

function makeLogTotals(from: string, to: string, overrides: Record<string, unknown> = {}) {
  const t0 = Math.floor(Date.parse(from) / 1000);
  return {
    total: 10,
    by_decision: { allow: 6, block: 2, refused: 1, servfail: 0, rewrite: 1 },
    complete: true,
    from,
    to,
    step_s: 300,
    over_time: [
      { name: "decisions", labels: { decision: "allow" }, edge: null, points: [[t0, 6]] },
      { name: "decisions", labels: { decision: "block" }, edge: null, points: [[t0, 2]] },
      { name: "decisions", labels: { decision: "refused" }, edge: null, points: [[t0, 1]] },
      { name: "decisions", labels: { decision: "rewrite" }, edge: null, points: [[t0, 1]] },
    ],
    most: {
      names: [{ key: "example.com", count: 6 }],
      blocked_names: [{ key: "ads.example", count: 2 }],
      devices: [],
      profiles: [{ key: "kids", count: 10 }],
    },
    ...overrides,
  };
}

function makeFlaggedAlert(domain: string): Alert {
  return {
    id: 404,
    kind: "category_blocked",
    dedupe_key: `category_blocked:${domain}`,
    title: `Security domain ${domain} blocked`,
    type: "security",
    area: "traffic",
    severity: "warning",
    state: "open",
    first_seen: "2026-12-19T10:00:00Z",
    last_seen: "2026-12-19T20:00:00Z",
    count: 1,
    resolved_by_hand: false,
    details: { name: domain },
  };
}

describe("trial match links and matched trial rules (#1247)", () => {
  it("opens Queries scoped to profile, would_block, and observation window without mixing shared-bundle profiles, preserving Back and refresh", async () => {
    expect(trialMatchFilters("kids", "shared-trial", "24h", undefined)).toEqual({
      profile: "kids",
      would_block: "shared-trial",
      window: "24h",
    });

    const api = mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            { id: "kids", name: "Kids", trial_bundles: ["shared-trial"], block: [], allow: [] },
            { id: "guest", name: "Guest", trial_bundles: ["shared-trial"], block: [], allow: [] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles/kids/resolved",
        body: { stored: {}, inherited: {}, effective: {}, revision: "rev-kids" },
      },
      {
        method: "GET",
        path: "/profiles/guest/resolved",
        body: { stored: {}, inherited: {}, effective: {}, revision: "rev-guest" },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "shared-trial", name: "Social trial", purpose: "block", feeds: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/bundles/status", body: [] },
      {
        method: "GET",
        path: "/bundles/shared-trial/status",
        body: {
          bundle: "shared-trial",
          status: "ok",
          building: false,
          attempt: 1,
          head: "abcdef0123456789",
          built_at: "2026-12-19T00:00:00Z",
          behind_feeds: [],
          compiled_totals: {
            dns_keys: 10,
            hot_keys: 10,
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
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/trial-results",
        body: (c: Call) => {
          const prof = c.query.get("profile");
          const win = c.query.get("window") ?? "24h";
          if (prof === "kids") {
            return {
              complete: true,
              partial: [],
              total: 5,
              unattributed: 0,
              names_total: 1,
              devices_total: 1,
              names: [{ name: "kids-social.example", count: 5 }],
              devices: [{ key: "10.0.0.10", count: 5 }],
              coverage: { state: "complete", records_pending: 0, query_log: "all" },
              limits: [],
              observing_since: "2026-12-19T18:00:00Z",
              range: {
                from: "2026-12-19T00:00:00Z",
                to: "2026-12-20T00:00:00Z",
                clipped: false,
                complete: true,
              },
            };
          }
          if (win === "6h") {
            return {
              complete: true,
              partial: [],
              total: 1,
              unattributed: 0,
              names_total: 1,
              devices_total: 1,
              names: [{ name: "guest-clipped.example", count: 1 }],
              devices: [{ key: "10.0.0.20", count: 1 }],
              coverage: { state: "complete", records_pending: 0, query_log: "all" },
              limits: [],
              observing_since: "2026-12-18T00:00:00Z",
              range: {
                from: "2026-12-19T20:00:00Z",
                to: "2026-12-20T00:00:00Z",
                clipped: true,
                complete: true,
              },
            };
          }
          return {
            complete: true,
            partial: [],
            total: 2,
            unattributed: 0,
            names_total: 1,
            devices_total: 1,
            names: [{ name: "guest-only.example", count: 2 }],
            devices: [{ key: "10.0.0.20", count: 2 }],
            coverage: { state: "complete", records_pending: 0, query_log: "all" },
            limits: [],
            observing_since: "2026-12-18T00:00:00Z",
            range: {
              from: "2026-12-19T00:00:00Z",
              to: "2026-12-20T00:00:00Z",
              clipped: false,
              complete: true,
            },
          };
        },
      },
      {
        method: "GET",
        path: "/logs",
        body: (c: Call) => {
          const prof = c.query.get("profile");
          const wb = c.query.get("would_block");
          if (wb !== "shared-trial") return { items: [], next_cursor: null };
          if (prof === "kids") {
            return {
              items: [makeLogRecord({ id: "rec-kids", profile: "kids", qname: "kids-social.example" })],
              next_cursor: null,
            };
          }
          if (prof === "guest") {
            return {
              items: [makeLogRecord({ id: "rec-guest", profile: "guest", qname: "guest-only.example" })],
              next_cursor: null,
            };
          }
          return {
            items: [
              makeLogRecord({ id: "rec-kids", profile: "kids", qname: "kids-social.example" }),
              makeLogRecord({ id: "rec-guest", profile: "guest", qname: "guest-only.example" }),
            ],
            next_cursor: null,
          };
        },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) =>
          makeLogTotals(
            c.query.get("from") ?? "2026-12-19T18:00:00Z",
            c.query.get("to") ?? "2026-12-20T00:00:00Z",
            { total: c.query.get("profile") === "kids" ? 5 : 2 },
          ),
      },
      { method: "GET", path: "/coverage", body: { query_logs: { retained_from: "2026-12-10T00:00:00Z", retention_s: 259200 }, metrics: {}, alerts: {}, dnssec_results: {} } },
      { method: "GET", path: "/unifi/known-devices", body: [] },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles/guest/reach", body: { profile: "guest", devices: [], by_reason: {}, devices_total: 0, complete: true } },
    ]);

    const first = renderLive("/bundles/shared-trial");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    await within(inspector).findByText("kids-social.example");
    await within(inspector).findByText("guest-only.example");

    const kidsSection = within(inspector).getByRole("heading", { name: "Trial · Kids" }).closest("section");
    const guestSection = within(inspector).getByRole("heading", { name: "Trial · Guest" }).closest("section");
    expect(kidsSection).not.toBeNull();
    expect(guestSection).not.toBeNull();

    // Kids trial started after range.from -> clamps from to observing_since and omits misleading window=24h.
    const kidsLink = within(kidsSection!).getByRole("link", { name: /View matches/i });
    const kidsParams = new URL(kidsLink.getAttribute("href") ?? "", window.location.origin).searchParams;
    expect(kidsParams.get("profile")).toBe("kids");
    expect(kidsParams.get("would_block")).toBe("shared-trial");
    expect(kidsParams.get("from")).toBe("2026-12-19T18:00:00Z");
    expect(kidsParams.get("to")).toBe("2026-12-20T00:00:00Z");
    expect(kidsParams.get("window")).toBeNull();

    // Guest trial covers full unclipped 24h -> keeps exact from/to AND window=24h.
    const guestLink = within(guestSection!).getByRole("link", { name: /View matches/i });
    const guestParams = new URL(guestLink.getAttribute("href") ?? "", window.location.origin).searchParams;
    expect(guestParams.get("profile")).toBe("guest");
    expect(guestParams.get("would_block")).toBe("shared-trial");
    expect(guestParams.get("window")).toBe("24h");
    expect(guestParams.get("from")).toBe("2026-12-19T00:00:00Z");
    expect(guestParams.get("to")).toBe("2026-12-20T00:00:00Z");

    // Clicking Kids View matches scopes Queries strictly to kids + shared-trial without leaking guest matches.
    fireEvent.click(kidsLink);
    expect(await screen.findByRole("heading", { name: "Queries", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("kids-social.example")).toBeInTheDocument();
    expect(screen.queryByText("guest-only.example")).not.toBeInTheDocument();

    const scopedLogCall = api.calls.find(
      (c) => c.path === "/logs" && c.query.get("would_block") === "shared-trial" && c.query.get("profile") === "kids",
    );
    expect(scopedLogCall?.query.get("from")).toBe("2026-12-19T18:00:00Z");
    expect(scopedLogCall?.query.get("to")).toBe("2026-12-20T00:00:00Z");

    // Refresh preserves exact URL params and scoped results.
    const queriesUrl = window.location.pathname + window.location.search;
    first.unmount();
    const refreshed = renderLive(queriesUrl);
    expect(await screen.findByText("kids-social.example")).toBeInTheDocument();
    expect(screen.queryByText("guest-only.example")).not.toBeInTheDocument();
    const refreshedParams = new URLSearchParams(window.location.search);
    expect(refreshedParams.get("profile")).toBe("kids");
    expect(refreshedParams.get("would_block")).toBe("shared-trial");
    expect(refreshedParams.get("from")).toBe("2026-12-19T18:00:00Z");
    expect(refreshedParams.get("to")).toBe("2026-12-20T00:00:00Z");

    // Back returns cleanly to the bundle details page.
    simulateBack("/bundles/shared-trial");
    expect(await screen.findByRole("heading", { name: "Bundles", level: 1 })).toBeInTheDocument();
    refreshed.unmount();

    // On Profile overview, switching to a clipped 6h trial range omits misleading window=6h and keeps clipped bounds.
    const profileView = renderLive("/profiles/guest");
    const profInspector = await screen.findByRole("complementary", { name: "Details" });
    await within(profInspector).findByText("guest-only.example");
    fireEvent.click(within(profInspector).getByRole("combobox", { name: "Trial window" }));
    const sixHour = await screen.findByRole("option", { name: "6 hours" });
    fireEvent.pointerDown(sixHour);
    fireEvent.mouseUp(sixHour);
    fireEvent.click(sixHour);
    await within(profInspector).findByText("guest-clipped.example");
    const profTrialSection = within(profInspector).getByRole("heading", { name: "Trial · Guest" }).closest("section");
    const clippedHref = within(profTrialSection!).getByRole("link", { name: /View matches/i }).getAttribute("href") ?? "";
    const clippedParams = new URL(clippedHref, window.location.origin).searchParams;
    expect(clippedParams.get("profile")).toBe("guest");
    expect(clippedParams.get("would_block")).toBe("shared-trial");
    expect(clippedParams.get("from")).toBe("2026-12-19T20:00:00Z");
    expect(clippedParams.get("to")).toBe("2026-12-20T00:00:00Z");
    expect(clippedParams.get("window")).toBeNull();
    profileView.unmount();
  });

  it("shows matched trial rules, readable bundle link, deleted trial plain text, missing match detail, and trial-only restricted records", async () => {
    mockApi([
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "shared-trial", name: "Social trial", purpose: "block", feeds: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "feed-social", name: "Social Media List", format: "adblock" },
            { id: "feed-ex", name: "Social Exceptions", format: "adblock" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/alerts", body: { items: [makeFlaggedAlert("evil.example")], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [{ id: "e-home", name: "Home gateway" }], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/coverage", body: { query_logs: { retained_from: "2026-12-10T00:00:00Z", retention_s: 259200 }, metrics: {}, alerts: {}, dnssec_results: {} } },
      { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/logs/totals", body: makeLogTotals("2026-12-19T00:00:00Z", "2026-12-20T00:00:00Z") },
      {
        method: "GET",
        path: "/logs/rec-trial-multi",
        body: makeLogDetail({
          id: "rec-trial-multi",
          qname: "track.evil.example",
          decision: "allow",
          would_blocks: [
            {
              bundle: "shared-trial",
              head: "abcdef0123456789deadbeef",
              stage: "cname",
              key: "track.evil.example",
              status: "complete",
              matches: [
                {
                  bundle: "shared-trial",
                  feed: "feed-social",
                  line: 42,
                  role: "would_block",
                  stage: "cname",
                  rule_type: "dns",
                  value: "track.evil.example",
                  text: "||evil.example^",
                },
                {
                  bundle: "shared-trial",
                  feed: "feed-ex",
                  line: 9,
                  role: "overridden",
                  by: "exception",
                  stage: "query",
                  rule_type: "dns",
                  value: "ok.evil.example",
                  text: "@@||ok.evil.example^",
                },
              ],
            },
            {
              bundle: "deleted-trial",
              head: "99887766554433221100",
              stage: "query",
              key: "ads.example",
              status: "incomplete",
              matches: [],
            },
          ],
        }),
      },
      {
        method: "GET",
        path: "/logs/rec-trial-only",
        body: makeLogDetail({
          id: "rec-trial-only",
          profile: "private-profile",
          qname: "tracker.example",
          decision: "allow",
          reason: null,
          response: { records: [], decoded: null, incomplete: true, approximate: false },
          would_blocks: [
            {
              bundle: "stopped-trial",
              head: "1234567890abcdef",
              stage: "query",
              key: "tracker.example",
              status: "complete",
              matches: [
                {
                  bundle: "stopped-trial",
                  feed: "raw-feed-id",
                  line: null,
                  role: "would_block",
                  stage: "query",
                  rule_type: "dns",
                  value: "tracker.example",
                  text: "0.0.0.0 tracker.example",
                },
              ],
            },
          ],
        }),
      },
    ]);

    const view = renderLive("/queries/rec-trial-multi");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const trialHeading = await within(inspector).findByRole("heading", { name: "Trial bundle matches" });
    const trialSection = trialHeading.closest("section")!;

    // Clearly marks historical trial evidence that did not block the reply.
    expect(within(trialSection).getByText(/Historical trial evidence recorded at query time/i)).toBeInTheDocument();
    expect(within(trialSection).getByText(/did not block the reply/i)).toBeInTheDocument();

    // Existing bundle shows readable name and links to /bundles/<id>.
    const bundleLink = await within(trialSection).findByRole("link", { name: /Social trial/i });
    expect(bundleLink).toHaveAttribute("href", "/bundles/shared-trial");

    // Context fields & defanged flagged matched key.
    expect(within(trialSection).getByText("track[.]evil[.]example")).toBeInTheDocument();
    expect(within(trialSection).getByText("abcdef012345")).toBeInTheDocument();
    expect(within(trialSection).getByText("complete")).toBeInTheDocument();

    // Both retained matches show resolved feed names, lines, roles, by, stages, rule types, defanged values, and raw rules.
    expect(within(trialSection).getByText("Matched trial rules (2)")).toBeInTheDocument();
    expect(
      within(trialSection).getByText(/Social Media List · line 42 · would_block · cname · dns · track\[\.\]evil\[\.\]example/),
    ).toBeInTheDocument();
    expect(within(trialSection).getByText("||evil.example^")).toBeInTheDocument();
    expect(
      within(trialSection).getByText(/Social Exceptions · line 9 · overridden \(by exception\) · query · dns · ok\[\.\]evil\[\.\]example/),
    ).toBeInTheDocument();
    expect(within(trialSection).getByText("@@||ok.evil.example^")).toBeInTheDocument();

    // Deleted/stopped bundle renders plain text without a broken link and clearly explains missing match details.
    expect(within(trialSection).getByText("deleted-trial")).toBeInTheDocument();
    expect(within(trialSection).getByText(/Historical bundle \(no longer exists\)/i)).toBeInTheDocument();
    expect(trialSection.querySelector('a[href="/bundles/deleted-trial"]')).toBeNull();
    expect(within(trialSection).getByText("998877665544")).toBeInTheDocument();
    expect(
      within(trialSection).getByText(/Detailed matched rules are unavailable for this historical trial check \(incomplete\)/i),
    ).toBeInTheDocument();

    view.unmount();

    // Trial-only record captured under restricted logging still displays its matched trial rule and fallback feed ID.
    const restrictedView = renderLive("/queries/rec-trial-only");
    const restrictedInspector = await screen.findByRole("complementary", { name: "Details" });
    const restrictedSection = (
      await within(restrictedInspector).findByRole("heading", { name: "Trial bundle matches" })
    ).closest("section")!;
    expect(within(restrictedSection).getByText("stopped-trial")).toBeInTheDocument();
    expect(restrictedSection.querySelector('a[href="/bundles/stopped-trial"]')).toBeNull();
    expect(within(restrictedSection).getByText(/raw-feed-id · would_block · query · dns · tracker\.example/)).toBeInTheDocument();
    expect(within(restrictedSection).getByText("0.0.0.0 tracker.example")).toBeInTheDocument();
    restrictedView.unmount();
  });
});

describe("scoped Queries links from Overview, Client, and Profile DNS activity (#1248)", () => {
  it("maps decision labels cleanly and omits decision when empty or all 5 selected", () => {
    expect(decisionQueryParam([])).toBeUndefined();
    expect(decisionQueryParam(["Allowed", "Blocked", "Refused", "Failed", "Rewritten"])).toBeUndefined();
    expect(decisionQueryParam(["Rewritten", "Blocked"])).toBe("block,rewrite");
    expect(
      scopedQueriesFilters(
        { from: Date.parse(CUSTOM_FROM), to: Date.parse(CUSTOM_TO) },
        ["Failed", "Allowed"],
        { profile: "kids" },
      ),
    ).toEqual({
      from: CUSTOM_FROM,
      to: CUSTOM_TO,
      profile: "kids",
      decision: "allow,servfail",
    });
  });

  it("links Overview DNS activity to Queries with custom range and selected decisions, preserving new-tab href, refresh, and Back", async () => {
    const t0 = Math.floor(Date.parse(CUSTOM_FROM) / 1000);
    const api = mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const series = (c.query.get("series") ?? "").split(",");
          const from = c.query.get("from") ?? CUSTOM_FROM;
          const to = c.query.get("to") ?? CUSTOM_TO;
          if (series.includes("queries")) {
            return {
              step_s: 300,
              range: makeChartRange(from, to, 300),
              series: [
                { name: "queries", labels: {}, edge: null, points: [[t0, 25]] },
                { name: "by_decision.allow", labels: {}, edge: null, points: [[t0, 15]] },
                { name: "by_decision.block", labels: {}, edge: null, points: [[t0, 7]] },
                { name: "by_decision.rewrite", labels: {}, edge: null, points: [[t0, 3]] },
              ],
            };
          }
          return { step_s: 300, range: makeChartRange(from, to, 300), series: [] };
        },
      },
      { method: "GET", path: "/devices", body: { items: [], total: 0, complete: true, next_cursor: null } },
      { method: "GET", path: "/unifi/clients", body: [] },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/logs", body: { items: [makeLogRecord({ qname: "overview-hit.example", decision: "block" })], next_cursor: null } },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => makeLogTotals(c.query.get("from") ?? CUSTOM_FROM, c.query.get("to") ?? CUSTOM_TO),
      },
      { method: "GET", path: "/coverage", body: { query_logs: { retained_from: "2026-11-15T00:00:00Z", retention_s: 2592000 }, metrics: {}, alerts: {}, dnssec_results: {} } },
      { method: "GET", path: "/unifi/known-devices", body: [] },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    const overviewPath = `/overview?from=${encodeURIComponent("2026-11-22T00:00:00.000Z")}&to=${encodeURIComponent("2026-11-22T03:00:00.000Z")}`;
    const view = renderLive(overviewPath);
    const dnsSection = (await screen.findByRole("heading", { name: /DNS activity/i })).closest("section")!;
    await within(dnsSection).findByRole("button", { name: /Blocked/i });

    // Before selecting decisions, href carries exact custom bounds with no decision filter.
    const link = within(dnsSection).getByRole("link", { name: /View in Queries/i });
    const initialParams = new URL(link.getAttribute("href") ?? "", window.location.origin).searchParams;
    expect(initialParams.get("from")).toBe(CUSTOM_FROM);
    expect(initialParams.get("to")).toBe(CUSTOM_TO);
    expect(initialParams.get("window")).toBeNull();
    expect(initialParams.get("decision")).toBeNull();

    // Selecting Blocked + Rewritten updates the new-tab href immediately.
    fireEvent.click(within(dnsSection).getByRole("button", { name: /Blocked/i }));
    fireEvent.click(within(dnsSection).getByRole("button", { name: /Rewritten/i }));
    const filteredParams = new URL(link.getAttribute("href") ?? "", window.location.origin).searchParams;
    expect(filteredParams.get("from")).toBe(CUSTOM_FROM);
    expect(filteredParams.get("to")).toBe(CUSTOM_TO);
    expect(filteredParams.get("decision")).toBe("block,rewrite");

    // Clicking opens Queries with exact custom range and decision filter applied to Core /logs.
    fireEvent.click(link);
    expect(await screen.findByRole("heading", { name: "Queries", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("overview-hit.example")).toBeInTheDocument();
    const logCall = api.calls.find((c) => c.path === "/logs" && c.query.get("decision") === "block,rewrite");
    expect(logCall?.query.get("from")).toBe(CUSTOM_FROM);
    expect(logCall?.query.get("to")).toBe(CUSTOM_TO);

    // Refresh preserves exact URL and filter state.
    const queriesPath = window.location.pathname + window.location.search;
    view.unmount();
    const reloaded = renderLive(queriesPath);
    expect(await screen.findByText("overview-hit.example")).toBeInTheDocument();
    const reloadSp = new URLSearchParams(window.location.search);
    expect(reloadSp.get("from")).toBe(CUSTOM_FROM);
    expect(reloadSp.get("to")).toBe(CUSTOM_TO);
    expect(reloadSp.get("decision")).toBe("block,rewrite");

    // Back returns to Overview with custom range intact.
    simulateBack(overviewPath);
    expect(await screen.findByRole("heading", { name: "Overview", level: 1 })).toBeInTheDocument();
    expect(window.location.search).toContain("from=2026-11-22T00%3A00%3A00.000Z");
    reloaded.unmount();
  });

  it("links Client DNS activity using controller ID or source_addr fallback with edge, omits link when identity is missing, and links Profile DNS activity", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            { id: "e-home", name: "Home gateway" },
            { id: "e-office", name: "Office gateway" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          {
            id: "dev-tv",
            name: "Living Room TV",
            mac: "11:22:33:44:55:01",
            edge: "e-home",
            generation: "g1",
            active: true,
            ips: ["10.0.0.50"],
            profiles: ["kids"],
            allowed: [],
            effective: [],
          },
        ],
      },
      {
        method: "GET",
        path: "/devices",
        body: {
          items: [
            {
              key: "aa:bb:cc:dd:ee:99",
              mac: "aa:bb:cc:dd:ee:99",
              id: null,
              addresses: ["10.0.2.99"],
              macs: ["aa:bb:cc:dd:ee:99"],
              queries: 12,
              blocked: 3,
              last_seen: CUSTOM_TO,
              edge: "e-office",
            },
            {
              key: "aa:bb:cc:dd:ee:77",
              mac: "aa:bb:cc:dd:ee:77",
              id: null,
              addresses: [],
              macs: ["aa:bb:cc:dd:ee:77"],
              queries: 4,
              blocked: 0,
              last_seen: CUSTOM_TO,
              edge: "e-home",
            },
          ],
          total: 2,
          complete: true,
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [{ id: "kids", name: "Kids", allow: [], block: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles/kids/reach",
        body: {
          profile: "kids",
          devices: [],
          by_reason: {},
          devices_total: 1,
          complete: true,
          range: makeChartRange(CUSTOM_FROM, CUSTOM_TO),
        },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => makeLogTotals(c.query.get("from") ?? CUSTOM_FROM, c.query.get("to") ?? CUSTOM_TO),
      },
      {
        method: "GET",
        path: "/logs",
        body: (c: Call) => ({
          items: [
            makeLogRecord({
              id: `rec-${c.query.get("device") ?? c.query.get("source_addr") ?? c.query.get("profile") ?? "any"}`,
              qname: `${c.query.get("device") ?? c.query.get("source_addr") ?? c.query.get("profile") ?? "any"}.example`,
              decision: "block",
            }),
          ],
          next_cursor: null,
        }),
      },
      { method: "GET", path: "/coverage", body: { query_logs: { retained_from: "2026-11-15T00:00:00Z", retention_s: 2592000 }, metrics: {}, alerts: {}, dnssec_results: {} } },
      { method: "GET", path: "/unifi/known-devices", body: [] },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    ]);

    const rangeQs = `from=${encodeURIComponent("2026-11-22T00:00:00.000Z")}&to=${encodeURIComponent("2026-11-22T03:00:00.000Z")}`;

    // 1. Client with controller ID + edge.
    const c1Path = `/clients/e-home%7Cdev-tv?${rangeQs}`;
    const c1 = renderLive(c1Path);
    const c1Inspector = await screen.findByRole("complementary", { name: "Details" });
    const c1Dns = (await within(c1Inspector).findByRole("heading", { name: "DNS activity" })).closest("section")!;
    fireEvent.click(await within(c1Dns).findByRole("button", { name: /Blocked/i }));
    const c1Link = within(c1Dns).getByRole("link", { name: /View in Queries/i });
    const c1Params = new URL(c1Link.getAttribute("href") ?? "", window.location.origin).searchParams;
    expect(c1Params.get("edge")).toBe("e-home");
    expect(c1Params.get("device")).toBe("dev-tv");
    expect(c1Params.get("source_addr")).toBeNull();
    expect(c1Params.get("decision")).toBe("block");
    expect(c1Params.get("from")).toBe(CUSTOM_FROM);
    expect(c1Params.get("to")).toBe(CUSTOM_TO);

    fireEvent.click(c1Link);
    expect(await screen.findByRole("heading", { name: "Queries", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("dev-tv.example")).toBeInTheDocument();
    expect(
      api.calls.some(
        (c) =>
          c.path === "/logs" &&
          c.query.get("edge") === "e-home" &&
          c.query.get("device") === "dev-tv" &&
          c.query.get("decision") === "block" &&
          c.query.get("from") === CUSTOM_FROM &&
          c.query.get("to") === CUSTOM_TO,
      ),
    ).toBe(true);
    simulateBack(c1Path);
    expect(await screen.findByRole("heading", { name: "Client Devices", level: 1 })).toBeInTheDocument();
    c1.unmount();

    // 2. Client without controller ID falls back to source_addr + edge.
    const c2Path = `/clients/e-office%7Caa%3Abb%3Acc%3Add%3Aee%3A99?${rangeQs}`;
    const c2 = renderLive(c2Path);
    const c2Inspector = await screen.findByRole("complementary", { name: "Details" });
    const c2Dns = (await within(c2Inspector).findByRole("heading", { name: "DNS activity" })).closest("section")!;
    fireEvent.click(await within(c2Dns).findByRole("button", { name: /Refused/i }));
    fireEvent.click(within(c2Dns).getByRole("button", { name: /Failed/i }));
    const c2Link = within(c2Dns).getByRole("link", { name: /View in Queries/i });
    const c2Params = new URL(c2Link.getAttribute("href") ?? "", window.location.origin).searchParams;
    expect(c2Params.get("edge")).toBe("e-office");
    expect(c2Params.get("device")).toBeNull();
    expect(c2Params.get("source_addr")).toBe("10.0.2.99");
    expect(c2Params.get("decision")).toBe("refused,servfail");
    expect(c2Params.get("from")).toBe(CUSTOM_FROM);
    expect(c2Params.get("to")).toBe(CUSTOM_TO);

    fireEvent.click(c2Link);
    expect(await screen.findByText("10.0.2.99.example")).toBeInTheDocument();
    const c2QueriesUrl = window.location.pathname + window.location.search;
    c2.unmount();
    const c2Reloaded = renderLive(c2QueriesUrl);
    expect(await screen.findByText("10.0.2.99.example")).toBeInTheDocument();
    expect(new URLSearchParams(window.location.search).get("source_addr")).toBe("10.0.2.99");
    c2Reloaded.unmount();

    // 3. Client with neither controller ID nor IP omits the View in Queries link completely.
    const c3 = renderLive(`/clients/e-home%7Caa%3Abb%3Acc%3Add%3Aee%3A77?${rangeQs}`);
    const c3Inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(c3Inspector).findByText(/Controller ID or source address is not available/i)).toBeInTheDocument();
    expect(within(c3Inspector).queryByRole("link", { name: /View in Queries/i })).toBeNull();
    c3.unmount();

    // 4. Profile DNS activity link carries profile scope, custom range, and selected decisions.
    const pPath = `/profiles/kids?${rangeQs}`;
    const pView = renderLive(pPath);
    const pInspector = await screen.findByRole("complementary", { name: "Details" });
    const pDns = (await within(pInspector).findByRole("heading", { name: "DNS activity" })).closest("section")!;
    fireEvent.click(await within(pDns).findByRole("button", { name: /Blocked/i }));
    const pLink = within(pDns).getByRole("link", { name: /View in Queries/i });
    const pParams = new URL(pLink.getAttribute("href") ?? "", window.location.origin).searchParams;
    expect(pParams.get("profile")).toBe("kids");
    expect(pParams.get("decision")).toBe("block");
    expect(pParams.get("from")).toBe(CUSTOM_FROM);
    expect(pParams.get("to")).toBe(CUSTOM_TO);

    fireEvent.click(pLink);
    expect(await screen.findByRole("heading", { name: "Queries", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("kids.example")).toBeInTheDocument();
    const pQueriesUrl = window.location.pathname + window.location.search;
    pView.unmount();
    const pReloaded = renderLive(pQueriesUrl);
    expect(await screen.findByText("kids.example")).toBeInTheDocument();
    expect(new URLSearchParams(window.location.search).get("profile")).toBe("kids");
    simulateBack(pPath);
    expect(await screen.findByRole("heading", { name: "Profiles", level: 1 })).toBeInTheDocument();
    pReloaded.unmount();
  });
});

describe("Finder Search Queries fallback (#1248)", () => {
  it("builds Search Queries fallback with defanging/unfanging for non-empty terms and omits it for empty terms", () => {
    expect(buildFinderResults("", {}).some((r) => r.name.startsWith("Search Queries"))).toBe(false);
    expect(buildFinderResults("   ", {}).some((r) => r.name.startsWith("Search Queries"))).toBe(false);

    const unmatched = buildFinderResults("tracker.example.org", {});
    expect(unmatched).toEqual([
      {
        page: "queries",
        name: 'Search Queries for "tracker.example.org"',
        filters: { qname: "tracker.example.org" },
        detail: "Queries",
      },
    ]);

    const alerts = [makeFlaggedAlert("evil.example")];
    const defanged = buildFinderResults("bad[.]evil[.]example", { alerts });
    expect(defanged.at(-1)).toEqual({
      page: "queries",
      name: 'Search Queries for "bad[.]evil[.]example"',
      filters: { qname: "bad.evil.example" },
      detail: "Queries",
    });

    const rawFlagged = buildFinderResults("bad.evil.example", { alerts });
    expect(rawFlagged.at(-1)).toEqual({
      page: "queries",
      name: 'Search Queries for "bad[.]evil[.]example"',
      filters: { qname: "bad.evil.example" },
      detail: "Queries",
    });
  });

  it("navigates to Queries for unmatched and matched terms, respects IME composition, supports ArrowDown/Enter, Back, and refresh", async () => {
    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [makeFlaggedAlert("evil.example")], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [{ id: "kids", name: "Kids" }], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/devices", body: [] },
      { method: "GET", path: "/unifi/clients", body: [] },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/network-policies", body: [] },
      { method: "GET", path: "/devices", body: { items: [], total: 0, complete: true, next_cursor: null } },
      { method: "GET", path: "/coverage", body: { query_logs: { retained_from: "2026-12-10T00:00:00Z", retention_s: 259200 }, metrics: {}, alerts: {}, dnssec_results: {} } },
      { method: "GET", path: "/unifi/known-devices", body: [] },
      {
        method: "GET",
        path: "/logs",
        body: (c: Call) => ({
          items: [makeLogRecord({ id: "rec-q", qname: c.query.get("qname") ?? "bad.evil.example" })],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) =>
          makeLogTotals(
            c.query.get("from") ?? "2026-12-19T00:00:00Z",
            c.query.get("to") ?? "2026-12-20T00:00:00Z",
          ),
      },
    ]);

    const view = renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview", level: 1 });

    // Open Finder and type a defanged flagged domain that matches no resource.
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByLabelText("Search everywhere");
    fireEvent.change(input, { target: { value: "bad[.]evil[.]example" } });
    const popup = screen.getByRole("dialog");

    const fallbackLink = await within(popup).findByRole("link", {
      name: /Search Queries for "bad\[\.\]evil\[\.\]example"/i,
    });
    expect(fallbackLink).toHaveAttribute("href", "/queries?qname=bad.evil.example");

    // IME composition Enter (both isComposing and WebKit keyCode 229) must NOT navigate.
    for (const ime of [{ isComposing: true }, { isComposing: false, keyCode: 229 }]) {
      fireEvent.keyDown(input, { key: "Enter", ...ime });
      expect(window.location.pathname).toBe("/overview");
      expect(input).toBeInTheDocument();
    }

    // Normal Enter navigates to Queries with unfanged qname filter.
    fireEvent.keyDown(input, { key: "Enter" });
    expect(await screen.findByRole("heading", { name: "Queries", level: 1 })).toBeInTheDocument();
    await waitFor(() => {
      expect(new URLSearchParams(window.location.search).get("qname")).toBe("bad.evil.example");
    });
    expect(api.calls.some((c) => c.path === "/logs" && c.query.get("qname") === "bad.evil.example")).toBe(true);

    // Refresh preserves qname and pinned bounds; Back returns to Overview.
    const queriesUrl = window.location.pathname + window.location.search;
    view.unmount();
    const reloaded = renderLive(queriesUrl);
    expect(await screen.findByRole("heading", { name: "Queries", level: 1 })).toBeInTheDocument();
    expect(new URLSearchParams(window.location.search).get("qname")).toBe("bad.evil.example");

    simulateBack("/overview");
    expect(await screen.findByRole("heading", { name: "Overview", level: 1 })).toBeInTheDocument();

    // When a resource matches ("Kids"), ArrowDown reaches both the resource match and the Search Queries fallback.
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input2 = await screen.findByLabelText("Search everywhere");
    fireEvent.change(input2, { target: { value: "Kids" } });
    const popup2 = screen.getByRole("dialog");
    const profileLink = await within(popup2).findByRole("link", { name: /^Kids/i });
    const searchKidsLink = within(popup2).getByRole("link", { name: /Search Queries for "Kids"/i });
    expect(searchKidsLink).toHaveAttribute("href", "/queries?qname=Kids");

    fireEvent.keyDown(input2, { key: "ArrowDown" });
    expect(profileLink).toHaveFocus();
    fireEvent.keyDown(profileLink, { key: "ArrowDown" });
    expect(searchKidsLink).toHaveFocus();

    fireEvent.click(searchKidsLink);
    expect(await screen.findByRole("heading", { name: "Queries", level: 1 })).toBeInTheDocument();
    await waitFor(() => {
      expect(new URLSearchParams(window.location.search).get("qname")).toBe("Kids");
    });
    reloaded.unmount();
  });
});
