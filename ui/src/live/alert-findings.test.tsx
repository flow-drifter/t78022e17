import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import openapi from "@/api/openapi.json";
import type { AlertDetail } from "@/api/types";
import alertKindsFixture from "@/test/fixtures/alert-kinds.json";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { LiveApp } from "./app";

afterEach(cleanup);

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeDetail(overrides: Partial<AlertDetail["alert"]>): AlertDetail {
  const alert: AlertDetail["alert"] = {
    id: 100,
    dedupe_key: `${overrides.kind ?? "ui_auth_failures"}:test`,
    kind: "ui_auth_failures",
    title: "Test alert",
    severity: "warning",
    type: "security",
    area: "health",
    edge: null,
    bundle: null,
    feed: null,
    feed_provider: null,
    first_seen: "2026-12-19T09:00:00Z",
    last_seen: "2026-12-19T10:00:00Z",
    count: 3,
    state: "open",
    resolved_by_hand: false,
    details: {},
    ...overrides,
  };
  return {
    alert,
    history: [{ at: "2026-12-19T09:00:00Z", change: "raised", detail: null }],
    history_dropped: 0,
  };
}

describe("Alert catalogue fixture sync (#1332 check 2)", () => {
  it("matches the OpenAPI alert kind enum with every kind", () => {
    const params = openapi.paths["/api/ui/v1/alerts"].get.parameters;
    const kindParam = params.find((p) => "name" in p && p.name === "kind");
    const enumKinds =
      kindParam && "schema" in kindParam && "enum" in kindParam.schema
        ? [...(kindParam.schema.enum as string[])].sort((a, b) => a.localeCompare(b))
        : [];
    const fixtureKinds = alertKindsFixture.map((k) => k.kind).sort((a, b) => a.localeCompare(b));
    expect(fixtureKinds).toEqual(enumKinds);
    expect(fixtureKinds).toHaveLength(111);
    for (const expected of [
      "guard_missing",
      "network_cleanup_failed",
      "dns_redirect_repaired",
      "dns_redirect_exposure",
      "safety_check_incomplete",
    ]) {
      expect(fixtureKinds).toContain(expected);
    }
  });
});

describe("Resources an alert is about", () => {
  const ID = "7b0c3a52-6f0e-4d0b-9a55-1f2e3d4c5b6a";
  const cases = [
    ["bundle_cold_share", { bundle: ID }, "bundles", "Bundle", "/bundles/"],
    ["feed_down", { feed: ID }, "feeds", "Feed", "/feeds/"],
    ["feed_provider_down", { feed_provider: ID }, "feed-providers", "Feed provider", "/feed-providers/"],
    ["lookup_provider_down", { details: { provider: ID } }, "lookup-providers", "Lookup provider", "/lookup-providers/"],
    ["sqs_queue_down", { details: { queue: ID, failing: ["receive"] } }, "sqs-queues", "SQS queue", "/sqs-queues/"],
    ["edge_upstream_down", { details: { condition: "upstream_down", key: ID } }, "upstream-groups", "Upstream group", "/upstream-groups/"],
    ["proxy_unreachable", { details: { proxy: ID } }, "proxies", "Proxy", "/proxies/"],
    ["bundle_build_failed", { bundle: ID, details: { bundle: ID, previous: "none" } }, "bundles", "Bundle", "/bundles/"],
  ] as const;

  function open(kind: string, about: Partial<AlertDetail["alert"]>, collection: string, items: readonly object[]) {
    const detail = makeDetail({ id: 150, kind, type: "operational", area: "health", ...about });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/150", body: detail },
      { method: "GET", path: `/${collection}`, body: { items, next_cursor: null } },
    ]);
    renderLive("/alerts/150");
    return screen.findByRole("complementary");
  }

  it.each(cases)("links %s to its resource by name", async (kind, about, collection, meta, path) => {
    const panel = await open(kind, about, collection, [{ id: ID, name: "Living room" }]);
    const link = await within(panel).findByRole("link", { name: new RegExp(`Living room.*${meta}`) });
    expect(link.getAttribute("href")).toContain(path);
    expect(panel).not.toHaveTextContent(ID);
  });

  it("shows no ID of a resource that exists, whatever the kind", async () => {
    const id = (n: number) => `${n}b0c3a52-6f0e-4d0b-9a55-1f2e3d4c5b6a`;
    const about = { bundle: id(1), feed: id(2), feed_provider: id(3), edge: id(4) };
    const details = { ...about, provider: id(5), queue: id(6), proxy: id(7), profile: id(8), group: id(9), upstream_group: id(9), validator_group: id(9) };
    const named = Object.entries({
      bundles: details.bundle, feeds: details.feed, "feed-providers": details.feed_provider, edges: details.edge,
      "lookup-providers": details.provider, "sqs-queues": details.queue, proxies: details.proxy, profiles: details.profile, "upstream-groups": details.group,
    });
    const shown: string[] = [];
    const guardrails = ["cross_feed_cancellation", "unsupported_exception", "public_suffix", "major_site", "patterns_past_limits"];
    const cases = alertKindsFixture.flatMap((k) => (k.kind === "bundle_guardrail" ? guardrails : [""]).map((warning) => ({ ...k, warning })));
    for (const { kind, type, area, warning } of cases) {
      const detail = makeDetail({ id: 151, kind, type, area, ...about, details: { ...details, warning } } as Partial<AlertDetail["alert"]>);
      mockApi([
        { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
        { method: "GET", path: "/alerts/151", body: detail },
        { method: "GET", path: `/feeds/${about.feed}/status`, body: { feed: about.feed, name: "Named feed", pending_update: null } },
        ...named.map(([collection, id]) => ({ method: "GET" as const, path: `/${collection}`, body: { items: [{ id, name: `Named ${collection}` }], next_cursor: null } })),
      ]);
      renderLive("/alerts/151");
      const panel = await screen.findByRole("complementary");
      await waitFor(() => expect(within(panel).queryByText(/^(Loading|Checking) /)).not.toBeInTheDocument());
      const left = named.filter(([, id]) => panel.textContent.includes(id)).map(([collection]) => collection);
      if (left.length) shown.push(`${kind} ${warning}: ${left.join(", ")}`);
      cleanup();
    }
    expect(shown).toEqual([]);
  }, 60_000);

  it.each(cases)("says that the resource of %s is deleted, without a link", async (kind, about, collection, meta) => {
    const panel = await open(kind, about, collection, []);
    expect(await within(panel).findByText(/no longer (present in Picket|configured in Core)/)).toBeInTheDocument();
    expect(within(panel).queryByRole("link", { name: new RegExp(`${ID}.*${meta}`) })).not.toBeInTheDocument();
  });
});

describe("Skipped names of connections", () => {
  it("shows how many and since when", async () => {
    const detail = makeDetail({
      id: 141,
      kind: "edge_names_skipped",
      type: "operational",
      area: "health",
      edge: "e1",
      title: "Edge e1: too many new connections at once to check every name",
      details: { edge: "e1", skipped: 1234, since: "2026-12-20T10:00:00.000Z" },
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/141", body: detail },
    ]);

    renderLive("/alerts/141");

    expect((await screen.findByText("Names skipped")).closest("div")).toHaveTextContent("1,234");
    expect(screen.getByText("Skipped since")).toBeInTheDocument();
  });
});

describe("A failed health check", () => {
  it.each([
    ["its failures", { status: "failed", summary: "cause", failures: ["cause", "what it means for DNS", "cause"] }, ["cause", "what it means for DNS"]],
    ["a failure that came in parts as one", { status: "failed", failures: ["apply failed: it did not end", "… in time and was given up on", "other"] }, ["apply failed: it did not end in time and was given up on", "other"]],
    ["its summary without any", { status: "missing", summary: "there is no report from it" }, ["there is no report from it"]],
  ])("shows %s", async (_, report, lines) => {
    const detail = makeDetail({
      id: 140,
      kind: "edge_external_health_failed",
      type: "operational",
      area: "health",
      edge: "e1",
      title: "Edge e1: external health check picket-unifi-guard failed",
      details: { key: "picket-unifi-guard", detail: report },
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/140", body: detail },
    ]);

    renderLive("/alerts/140");

    expect(await screen.findByText("What the check reported")).toBeInTheDocument();
    for (const line of lines) expect(screen.getByText(line)).toBeInTheDocument();
  });
});

describe("Non-traffic security findings (#1203)", () => {
  it("renders feed_rules_dropped with option counts, escaped samples, and feed policy link without query replay", async () => {
    const detail = makeDetail({
      id: 101,
      kind: "feed_rules_dropped",
      type: "security",
      area: "lists",
      feed: "f-community",
      feed_provider: "p-main",
      title: "Feed Community: rules its rule_policy drops",
      details: {
        run: 19,
        new_by_option: { redirects: 4, client_rules: 2 },
        samples: [{ line_no: 14, option: "redirects", text: "0.0.0.0 evil.example\u0007" }],
      },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/101", body: detail },
      { method: "GET", path: "/feeds", body: { items: [{ id: "f-community", name: "Community Blocklist" }], next_cursor: null } },
      { method: "GET", path: "/feed-providers", body: { items: [{ id: "p-main", name: "Main Provider" }], next_cursor: null } },
    ]);

    renderLive("/alerts/101");

    expect(await screen.findByText("Rules dropped by feed policy")).toBeInTheDocument();
    expect(screen.getByText("#19")).toBeInTheDocument();
    expect(screen.getByText("4 dropped")).toBeInTheDocument();
    expect(screen.getByText("2 dropped")).toBeInTheDocument();
    expect(screen.getByText(/Line 14 · Redirects · 0\.0\.0\.0 evil\.example\\x07/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Community Blocklist.*Feed policy/i })).toHaveAttribute(
      "href",
      "/feeds/f-community/settings",
    );
    expect(screen.getByRole("link", { name: /Main Provider.*Feed provider/i })).toHaveAttribute(
      "href",
      "/feed-providers/p-main",
    );
    expect(screen.queryByText("Investigation links")).not.toBeInTheDocument();
  });

  it("says nothing of a gateway's state while the list of gateways couldn't be read", async () => {
    const detail = makeDetail({
      id: 103, kind: "edge_key_mismatch", type: "security", area: "health", severity: "critical", edge: "e-home", title: "Another key",
      details: { edge: "e-home", claimed_name: "Home gateway", key: "SHA256:abcd", addr: "192.0.2.88" },
    });
    mockApi([
      { method: "GET", path: "/alerts/103", body: detail },
      { method: "GET", path: "/edges", body: reply(500, { error: { code: "internal", message: "no gateways" } }) },
    ]);
    renderLive("/alerts/103");
    expect(await screen.findByText("Gateway key mismatch")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^e-home\s*Gateway$/i })).toBeInTheDocument();
    expect(screen.queryByText(/Gateway · Offline/)).toBeNull();
  });

  it("renders ui_auth_failures, feed_redirect_added, edge_key_mismatch, broad_allow, upstream_invalid_spike, and transition_false_allow", async () => {
    const authDetail = makeDetail({
      id: 102,
      kind: "ui_auth_failures",
      type: "security",
      area: "health",
      title: "Repeated failed UI sign-ins from 198.51.100.4",
      details: { ip: "198.51.100.4", failures: 10, window: "10m" },
    });
    const keyDetail = makeDetail({
      id: 103,
      kind: "edge_key_mismatch",
      type: "security",
      area: "health",
      severity: "critical",
      edge: "e-home",
      title: "A key that isn't edge Home gateway's claims its name",
      details: { edge: "e-home", claimed_name: "Home gateway", key: "SHA256:abcd", addr: "192.0.2.88" },
    });
    const transitionDetail = makeDetail({
      id: 104,
      kind: "transition_false_allow",
      type: "security",
      area: "health",
      edge: "e-home",
      title: "Edge Home gateway: 2 false allow(s) during activation transition",
      details: {
        edge: "e-home",
        window_kind: "activation",
        close_reason: "confirmed",
        checked: 50,
        determined: 48,
        indeterminate: 2,
        false_allows: 2,
      },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [authDetail.alert, keyDetail.alert, transitionDetail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/102", body: authDetail },
      { method: "GET", path: "/alerts/103", body: keyDetail },
      { method: "GET", path: "/alerts/104", body: transitionDetail },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-12-19T10:00:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/alerts/102");
    expect(await screen.findByText("Repeated UI sign-in failures")).toBeInTheDocument();
    expect(screen.getByText("198.51.100.4")).toBeInTheDocument();
    expect(screen.getByText("10m")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Administration · Password & sessions/i })).toHaveAttribute("href", "/administration");
    expect(screen.queryByText("Investigation links")).not.toBeInTheDocument();

    cleanup();
    renderLive("/alerts/103");
    expect(await screen.findByText("Gateway key mismatch")).toBeInTheDocument();
    expect(screen.getByText("SHA256:abcd")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.88")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Home gateway.*Gateway · Online/i })).toHaveAttribute("href", "/unifi-devices/e-home");

    cleanup();
    renderLive("/alerts/104");
    expect(await screen.findByText("False allows during activation transition")).toBeInTheDocument();
    expect(screen.getByText("50")).toBeInTheDocument();
    expect(screen.getByText(/available in the Recorded evidence tab/i)).toBeInTheDocument();
  });
});

describe("A device that reached a blocked name", () => {
  it("shows the connection and the rule that blocks the name", async () => {
    const detail = makeDetail({
      id: 150,
      kind: "blocked_name_reached",
      area: "traffic",
      edge: "e1",
      title: "A sensor saw Laptop reach ads.example, which Picket blocks for it",
      details: {
        name: "ads.example",
        server: "192.0.2.7",
        port: 443,
        source_addr: "192.168.1.50",
        profile: "kids",
        bundle: "ads",
        key: "||ads.example^",
        last: "2026-12-19T09:58:00Z",
      },
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/150", body: detail },
      { method: "GET", path: "/bundles", body: { items: [{ id: "ads", name: "Ads and trackers" }], next_cursor: null } },
    ]);

    renderLive("/alerts/150");

    const section = (await screen.findByRole("heading", { name: "Connection" })).closest("section") as HTMLElement;
    for (const shown of ["192.0.2.7", "443", "192.168.1.50"]) {
      expect(within(section).getByText(shown)).toBeInTheDocument();
    }
    expect(within(section).getByRole("link", { name: "kids" })).toHaveAttribute("href", expect.stringContaining("/profiles/kids"));
    expect(within(section).getByRole("link", { name: "Ads and trackers" })).toHaveAttribute("href", expect.stringContaining("/bundles/ads"));
    expect(within(section).getByText("Rule")).toBeInTheDocument();
    expect(within(section).getByText("Latest connection")).toBeInTheDocument();
  });
});

describe("LAN CA and trust store findings (#1203)", () => {
  it("renders lanca_listener_other_root with listeners, root, unsynchronised clock, guidance, and LAN CA link", async () => {
    const detail = makeDetail({
      id: 110,
      kind: "lanca_listener_other_root",
      type: "operational",
      area: "health",
      edge: "e-home",
      title: "Edge Home gateway serves listener certificates from another LAN CA root",
      details: {
        edge: "e-home",
        current_root: "SHA256:root-now",
        clock_synced: false,
        listeners: [
          { listener: "dot-lan", state: "other_root", root: "SHA256:root-old" },
          { listener: "doh-lan", state: "none", root: null },
        ],
        hint: "Check that core's clock is synchronised.",
      },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/110", body: detail },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-12-19T10:00:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/alerts/110");

    expect(await screen.findByText("LAN CA listener certificates")).toBeInTheDocument();
    expect(screen.getByText("SHA256:root-now")).toBeInTheDocument();
    expect(screen.getByText(/Not synchronised/i)).toBeInTheDocument();
    expect(screen.getByText("dot-lan")).toBeInTheDocument();
    expect(screen.getByText("SHA256:root-old")).toBeInTheDocument();
    expect(screen.getByText("doh-lan")).toBeInTheDocument();
    expect(screen.getByText(/No LAN CA certificate/i)).toBeInTheDocument();
    expect(screen.getByText("Check that core's clock is synchronised.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /LAN CA.*Certificate authority/i })).toHaveAttribute("href", "/lan-ca");
  });

  it("renders trust store expiry with linked, deleted, and missing store fallbacks", async () => {
    const activeStore = makeDetail({
      id: 111,
      kind: "trust_store_certificate_expired",
      type: "operational",
      area: "health",
      severity: "critical",
      title: "Trust store Corp CA: certificate CN=Corp Root expired",
      details: {
        trust_store: "corp-ca",
        trust_store_name: "Corp CA",
        subject: "CN=Corp Root",
        issuer: "CN=Corp Root",
        not_after: "2026-12-01T00:00:00Z",
        fingerprint: "SHA256:beef",
        used_by: [
          { kind: "upstream", id: "corp-dot", name: "Corp DoT" },
          { kind: "unifi_controller", id: "e-home", name: "Home gateway" },
        ],
      },
    });
    const deletedStore = makeDetail({
      id: 112,
      kind: "trust_store_certificate_expiring",
      type: "operational",
      area: "health",
      title: "Trust store Old CA: certificate expires soon",
      details: {
        trust_store: "old-ca",
        trust_store_name: "Old CA",
        subject: "CN=Old Root",
        not_after: "2027-01-05T00:00:00Z",
        used_by: [{ kind: "upstream", id: "old", name: null }],
      },
    });
    const missingStore = makeDetail({
      id: 113,
      kind: "trust_store_certificate_expiring",
      type: "operational",
      area: "health",
      title: "Trust store certificate expires soon",
      details: { subject: "CN=Unknown" },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [activeStore.alert, deletedStore.alert, missingStore.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/111", body: activeStore },
      { method: "GET", path: "/alerts/112", body: deletedStore },
      { method: "GET", path: "/alerts/113", body: missingStore },
      { method: "GET", path: "/trust-stores", body: { items: [{ id: "corp-ca", name: "Corp CA" }], next_cursor: null } },
    ]);

    renderLive("/alerts/111");
    expect(await screen.findByText("Trust store certificate expired")).toBeInTheDocument();
    expect(screen.getAllByText("CN=Corp Root").length).toBeGreaterThan(0);
    expect(screen.getByText("Corp DoT (upstream)")).toBeInTheDocument();
    expect(screen.getByText("Home gateway (unifi controller)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Corp CA.*Trust store/i })).toHaveAttribute("href", "/trust-stores/corp-ca");

    cleanup();
    const deletedStoreView = renderLive("/alerts/112");
    expect(await screen.findByText(/This trust store is no longer present in Picket/i)).toBeInTheDocument();
    expect(deletedStoreView.container.querySelector('.inspector a[href^="/trust-stores/"]')).toBeNull();

    cleanup();
    renderLive("/alerts/113");
    expect(await screen.findByText("Trust store not recorded")).toBeInTheDocument();
  });
});

describe("DNS validation, crosscheck, root zone, and proxy findings (#1332 checks 1 & 3)", () => {
  it("preserves root zone '.' in dnssec_bogus and crosscheck_paused and renders disagreement and stalled validator details", async () => {
    const bogusRoot = makeDetail({
      id: 120,
      kind: "dnssec_bogus",
      type: "security",
      area: "traffic",
      severity: "critical",
      title: "DNSSEC validation failed for . (EDE 6 dnssec-bogus)",
      details: {
        zone: ".",
        ede: 6,
        ede_text: "dnssec-bogus",
        proof: "root DNSKEY signature invalid",
        validator_group: "g-dnssec",
        validator_answered_by: [{ upstream: "u-quad9", ip: "198.51.100.9", port: 853, tls_host: "dns.quad9.net", route: "direct" }],
        names: [{ qname: ".", qtype: "DNSKEY", incomplete: true }],
        names_left_out: 7,
      },
    });
    const disagrees = makeDetail({
      id: 121,
      kind: "upstream_disagrees",
      type: "security",
      area: "traffic",
      title: "Upstream group g-isp answered bad.example A NXDOMAIN where the cross-check resolver returned 198.51.100.5",
      details: {
        check: "negative",
        name: "bad.example",
        domain: "bad.example",
        qtype: "A",
        upstream_group: "g-isp",
        upstream: { rcode: "NXDOMAIN", addresses: [] },
        resolver: {
          rcode: "NOERROR",
          addresses: ["198.51.100.5"],
          ede: [9, 23],
          server: { group: "g-indep", upstream: "u-indep", ip: "203.0.113.10", port: 853, route: "direct" },
        },
      },
    });
    const paused = makeDetail({
      id: 122,
      kind: "crosscheck_paused",
      type: "operational",
      area: "health",
      title: "Independent DNS checks paused",
      details: {
        group: "g-indep",
        status: "paused",
        reason: "Upstream overlaps forwarding group for root zone.",
        conflicts: [
          {
            code: "crosscheck_forwards",
            upstream: "u-shared",
            forwarding_upstream: "u-shared",
            forwarding_groups: ["g-default"],
            zone: ".",
            detail: ".",
            message: "Shared upstream forwards root zone .",
          },
        ],
      },
    });
    const unavailable = makeDetail({
      id: 123,
      kind: "dnssec_unavailable",
      type: "operational",
      area: "health",
      title: "DNSSEC validation is stalled",
      details: {
        waiting: 14,
        group: "g-dnssec",
        hint: "Check DoT reachability.",
        members: [{ upstream: "u-quad9", ip: "198.51.100.9", port: 853, tls_host: "dns.quad9.net", route: "direct" }],
      },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [bogusRoot.alert, disagrees.alert, paused.alert, unavailable.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/120", body: bogusRoot },
      { method: "GET", path: "/alerts/121", body: disagrees },
      { method: "GET", path: "/alerts/122", body: paused },
      { method: "GET", path: "/alerts/123", body: unavailable },
      {
        method: "GET",
        path: "/upstream-groups",
        body: {
          items: [
            { id: "g-dnssec", name: "DNSSEC Group" },
            { id: "g-isp", name: "ISP Group" },
            { id: "g-indep", name: "Independent Group" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/upstreams", body: { items: [{ id: "u-quad9", name: "Quad9 DoT" }], next_cursor: null } },
    ]);

    renderLive("/alerts/120");
    expect(await screen.findByText("DNSSEC validation details")).toBeInTheDocument();
    expect(screen.getAllByText(". (root zone)").length).toBeGreaterThan(0);
    expect(screen.getByText(/EDE 6 \(dnssec-bogus\)/)).toBeInTheDocument();
    expect(screen.getByText(/Times one was left out: 7\./)).toBeInTheDocument();
    expect(screen.getByText(/Names that may lack some of their clients: 1\./)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /DNSSEC Group.*Validator group/i })).toHaveAttribute("href", "/upstream-groups/g-dnssec");
    expect(screen.getByRole("link", { name: /DNSSEC audit settings/i })).toHaveAttribute("href", "/settings/dnssec");

    cleanup();
    renderLive("/alerts/121");
    expect(await screen.findByText("Cross-check disagreement")).toBeInTheDocument();
    expect(screen.getByText("NXDOMAIN")).toBeInTheDocument();
    expect(screen.getByText(/NOERROR · 198\.51\.100\.5 · EDE 9, 23/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /ISP Group.*Upstream group/i })).toHaveAttribute("href", "/upstream-groups/g-isp");
    expect(screen.getByRole("link", { name: /Independent DNS check settings/i })).toHaveAttribute("href", "/settings/crosscheck");

    cleanup();
    renderLive("/alerts/122");
    expect(await screen.findByText("Conflicting routes (1)")).toBeInTheDocument();
    expect(screen.getByText(/zone \. \(root zone\)/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Independent DNS check settings/i })).toHaveAttribute("href", "/settings/crosscheck");

    cleanup();
    renderLive("/alerts/123");
    expect(await screen.findByText("DNSSEC validation stalled")).toBeInTheDocument();
    expect(screen.getByText("14")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Quad9 DoT.*Validator upstream/i })).toHaveAttribute("href", "/upstreams/u-quad9");
    expect(screen.getByRole("link", { name: /DNSSEC audit settings/i })).toHaveAttribute("href", "/settings/dnssec");
  });

  it("links proxy_unreachable by recorded proxy ID and falls back cleanly for deleted proxies", async () => {
    const liveProxy = makeDetail({
      id: 124,
      kind: "proxy_unreachable",
      type: "operational",
      area: "health",
      title: "Core can't reach proxy socks-egress",
      details: { proxy: "socks-egress", error: "connection refused" },
    });
    const deletedProxy = makeDetail({
      id: 125,
      kind: "edge_proxy_unreachable",
      type: "operational",
      area: "health",
      edge: "e-home",
      title: "Edge can't reach proxy gone-proxy",
      details: { edge: "e-home", condition: "proxy_unreachable", key: "gone-proxy", detail: { error: "timed out" } },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [liveProxy.alert, deletedProxy.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/124", body: liveProxy },
      { method: "GET", path: "/alerts/125", body: deletedProxy },
      { method: "GET", path: "/proxies", body: { items: [{ id: "socks-egress", name: "Egress SOCKS" }], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [{ id: "e-home", name: "Home gateway" }], next_cursor: null } },
    ]);

    renderLive("/alerts/124");
    expect(await screen.findByText("connection refused")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Egress SOCKS.*Proxy/i })).toHaveAttribute("href", "/proxies/socks-egress");

    cleanup();
    const deletedProxyView = renderLive("/alerts/125");
    expect(await screen.findByText("timed out")).toBeInTheDocument();
    expect(screen.getByText(/This proxy is no longer present in Picket/i)).toBeInTheDocument();
    expect(deletedProxyView.container.querySelector('.inspector a[href^="/proxies/"]')).toBeNull();
  });
});

describe("Feed discovery, build failure, safety, and guardrail findings (#1332 checks 4 & 5)", () => {
  it("distinguishes skipped sample size from total on feed_added and links to provider Files tab", async () => {
    const detail = makeDetail({
      id: 130,
      kind: "feed_added",
      type: "operational",
      area: "lists",
      severity: "info",
      feed_provider: "p-oisd",
      title: "Feed provider p-oisd: files not added past its feed cap",
      details: { count: 140, skipped: ["lists/one.txt", "lists/two.txt"] },
    });

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [detail.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/130", body: detail },
      { method: "GET", path: "/feed-providers", body: { items: [{ id: "p-oisd", name: "OISD Provider" }], next_cursor: null } },
    ]);

    renderLive("/alerts/130");

    expect(await screen.findByText("Provider files skipped at limit")).toBeInTheDocument();
    expect(screen.getByText("140")).toBeInTheDocument();
    expect(screen.getByText("2 of 140")).toBeInTheDocument();
    expect(screen.getByText(/Showing 2 of 140/)).toBeInTheDocument();
    expect(screen.getByText("lists/one.txt")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Review skipped files · OISD Provider.*Provider · Files/i })).toHaveAttribute(
      "href",
      "/feed-providers/p-oisd/files",
    );
  });

  it("renders possible_overblock with its rules, deciding hop, counts and first queries, and the policy difference apart", async () => {
    const details = {
      profile: "p-kids",
      bundle: "b-main",
      feed: "f-block",
      exception: { text: "@@||ok.cond.example^$dnstype=CNAME", line: 2, id: "0123456789abcdef" },
      block: { text: "||cond.example^", line: 1 },
      hop: { stage: "cname", value: "ok.cond.example" },
      last_hit_at: "2026-12-19T09:30:00Z",
      examples: [
        { record: "r-1", at: "2026-12-19T09:00:00Z", name: "www.shop.example", qtype: "A", stage: "cname", value: "ok.cond.example", result: "pass" },
      ],
    };
    const unsupported = makeDetail({
      id: 141,
      kind: "possible_overblock",
      type: "operational",
      area: "lists",
      bundle: "b-main",
      feed: "f-block",
      title: "Feed f-block in bundle b-main blocked an answer that its own exception allows",
      details: { ...details, cause: "unsupported_exception", unsupported: "conditional", answers: 7, queries: 2 },
    });
    const policy = makeDetail({
      id: 142,
      kind: "possible_overblock",
      type: "operational",
      area: "lists",
      severity: "info",
      bundle: "b-main",
      feed: "f-block",
      title: "Feed f-block in bundle b-main blocked the answer of a name it exempts",
      details: { ...details, cause: "answer_policy", unsupported: null, answers: 3, queries: 0 },
    });
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [unsupported.alert, policy.alert], next_cursor: null } },
      { method: "GET", path: "/alerts/141", body: unsupported },
      { method: "GET", path: "/alerts/142", body: policy },
      { method: "GET", path: "/bundles", body: { items: [{ id: "b-main", name: "Main Block" }], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [{ id: "f-block", name: "Block Feed" }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [{ id: "p-kids", name: "Kids" }], next_cursor: null } },
    ]);

    renderLive("/alerts/141");
    expect(await screen.findByText("Possible overblock")).toBeInTheDocument();
    expect(screen.getByText("@@||ok.cond.example^$dnstype=CNAME")).toBeInTheDocument();
    expect(screen.getByText("||cond.example^")).toBeInTheDocument();
    expect(screen.getByText(/It applies only to some query types, clients or tags/)).toBeInTheDocument();
    expect(screen.getByText(/ok\.cond\.example, a name the answer pointed to \(CNAME\)/)).toBeInTheDocument();
    expect(screen.getByText("Answers that would otherwise pass").nextElementSibling).toHaveTextContent("7");
    expect(screen.getByText("Blocked before an answer").nextElementSibling).toHaveTextContent("2");
    expect(screen.getByText("www.shop.example")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Main Block.*Bundle/i })).toHaveAttribute("href", "/bundles/b-main");
    expect(screen.getByRole("link", { name: /Block Feed.*Feed/i })).toHaveAttribute("href", "/feeds/f-block");
    expect(screen.getByRole("link", { name: /Kids.*Profile/i })).toHaveAttribute("href", "/profiles/p-kids");

    cleanup();
    renderLive("/alerts/142");
    expect(await screen.findByText("Expected difference of answer policy")).toBeInTheDocument();
    expect(screen.getByText(/its own rules still check the answer/)).toBeInTheDocument();
    expect(screen.queryByText("Why it isn't applied")).not.toBeInTheDocument();
  });

  it("renders bundle_build_failed error and previous retention, safety_finding, safety_check_incomplete, and bundle_guardrail variants", async () => {
    const buildFailed = makeDetail({
      id: 131,
      kind: "bundle_build_failed",
      type: "operational",
      area: "health",
      bundle: "b-main",
      title: "Bundle b-main failed to build; the previous build is retained",
      details: { bundle: "b-main", error: "rule count exceeded shard budget", previous: "version" },
    });
    const safetyFinding = makeDetail({
      id: 132,
      kind: "safety_finding",
      type: "operational",
      area: "lists",
      severity: "info",
      feed: "f-block",
      title: "Feed f-block lists names warn bundle b-ref warns about",
      details: { by_bundle: "b-ref", pair: "f-block", new: 2, open_findings: 7, sample: ["bank.example"] },
    });
    const safetyIncomplete = makeDetail({
      id: 133,
      kind: "safety_check_incomplete",
      type: "operational",
      area: "lists",
      bundle: "b-ref",
      title: "Safety check against b-ref could not run",
      details: { reference: "b-ref", reason: "reference_too_large", over: "domain_matchers", count: 55000, limit: 50000 },
    });
    const guardrailPsl = makeDetail({
      id: 134,
      kind: "bundle_guardrail",
      type: "operational",
      area: "lists",
      bundle: "b-main",
      feed: "f-block",
      title: "Public suffixes blocked in b-main",
      details: {
        warning: "public_suffix",
        section: "ICANN",
        bundle: "b-main",
        feed: "f-block",
        suffixes: 12,
        rules: 15,
        preview: ["co.uk", "org.uk"],
        more: 10,
        added: ["co.uk"],
        added_count: 1,
      },
    });
    const guardrailCancel = makeDetail({
      id: 135,
      kind: "bundle_guardrail",
      type: "operational",
      area: "lists",
      bundle: "b-main",
      feed: "f-allow",
      title: "2 rules in feed f-allow cancel at least 8 rules in bundle b-main",
      details: {
        warning: "cross_feed_cancellation",
        bundle: "b-main",
        feed: "f-allow",
        cancellers: 2,
        cancellations: 8,
        exhaustive: false,
        unproven: 1,
        preview: [{ rule: "@@||example.org^", line: 42, cancelled: 8, proven: true, exhaustive: false }],
        more: 0,
      },
    });
    const guardrailMajor = makeDetail({
      id: 138,
      kind: "bundle_guardrail",
      type: "operational",
      area: "lists",
      bundle: "b-main",
      feed: "f-block",
      title: "Feed f-block in bundle b-main blocks major sites: google.com, *.gstatic.com",
      details: {
        warning: "major_site",
        bundle: "b-main",
        feed: "f-block",
        count: 2,
        sites: [
          { name: "google.com", rule: "||goo*le.com^", line: 7 },
          { name: "*.gstatic.com", rule: "||gstatic.com^", line: null },
        ],
      },
    });
    const guardrailPatterns = makeDetail({
      id: 136,
      kind: "bundle_guardrail",
      type: "operational",
      area: "lists",
      bundle: "b-main",
      title: "Bundle b-main: 3 pattern(s) past the memory budget are dropped",
      details: {
        warning: "patterns_over_budget",
        budget_mib: 32,
        allowance_bytes: 24 * 1024 * 1024,
        admitted_bytes: 21 * 1024 * 1024,
        used_percent: 87.5,
        minimum_mib: 38,
        recommended_mib: 48,
        bundle: "b-main",
        count: 3,
        sample: ["/bad-regex-[0-9]+/"],
      },
    });
    const guardrailLimits = makeDetail({
      id: 139,
      kind: "bundle_guardrail",
      type: "operational",
      area: "lists",
      bundle: "b-main",
      title: "3 of the 40 pattern rules of feed f-block have no effect in bundle b-main",
      details: {
        warning: "patterns_past_limits",
        bundle: "b-main",
        count: 5,
        feed: "f-block",
        feed_count: 3,
        feed_patterns: 40,
        why: "5 are so general that every lookup would have to try them.",
        help: "Move a feed whose rules have no effect further up in the bundle.",
        sample: ["a*b*c^"],
      },
    });
    const guardrailShards = makeDetail({
      id: 137,
      kind: "bundle_guardrail",
      type: "operational",
      area: "lists",
      bundle: "b-main",
      title: "Bundle b-main: a shard holds more than max_shard_keys and can't split again",
      details: { warning: "cant_split", bundle: "b-main", hot_shards: [16, 21], cold_shards: [17] },
    });

    mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: {
          items: [
            buildFailed.alert,
            safetyFinding.alert,
            safetyIncomplete.alert,
            guardrailPsl.alert,
            guardrailCancel.alert,
            guardrailPatterns.alert,
            guardrailShards.alert,
            guardrailLimits.alert,
            guardrailMajor.alert,
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/alerts/131", body: buildFailed },
      { method: "GET", path: "/alerts/132", body: safetyFinding },
      { method: "GET", path: "/alerts/133", body: safetyIncomplete },
      { method: "GET", path: "/alerts/134", body: guardrailPsl },
      { method: "GET", path: "/alerts/135", body: guardrailCancel },
      { method: "GET", path: "/alerts/136", body: guardrailPatterns },
      { method: "GET", path: "/alerts/139", body: guardrailLimits },
      { method: "GET", path: "/alerts/137", body: guardrailShards },
      { method: "GET", path: "/alerts/138", body: guardrailMajor },
      {
        method: "GET",
        path: "/bundles/b-main/cancellations",
        body: {
          items: [
            {
              id: "c-1",
              rule: "@@||example.org^",
              line: 42,
              cancelled: 8,
              proven: true,
              exhaustive: false,
              sample: ["sub.example.org"],
            },
          ],
          total: 2,
          next_cursor: null,
          scanned: true,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "b-main", name: "Main Block" },
            { id: "b-ref", name: "Security Reference" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "f-block", name: "Block Feed" },
            { id: "f-allow", name: "Allow Feed" },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/alerts/138");
    expect(await screen.findByText("||goo*le.com^")).toBeInTheDocument();
    expect(screen.getByText("*.gstatic.com")).toBeInTheDocument();

    cleanup();
    renderLive("/alerts/131");
    expect(await screen.findByText("rule count exceeded shard budget")).toBeInTheDocument();
    expect(screen.getByText("Previous published bundle version retained")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Main Block.*Bundle/i })).toHaveAttribute("href", "/bundles/b-main");

    cleanup();
    renderLive("/alerts/132");
    expect(await screen.findByText("Safety check finding")).toBeInTheDocument();
    expect(screen.getByText("bank.example")).toBeInTheDocument();
    // Findings are counted for each block bundle, so their number is no total of the names.
    expect(screen.getByText("Matching rule samples (1 recorded)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Safety checks settings/i })).toHaveAttribute("href", "/settings/safety");
    expect(screen.getByRole("link", { name: /Block Feed.*Feed/i })).toHaveAttribute("href", "/feeds/f-block");
    expect(screen.getByRole("link", { name: /Security Reference.*Reference bundle/i })).toHaveAttribute("href", "/bundles/b-ref");

    cleanup();
    renderLive("/alerts/133");
    expect(await screen.findByText("Safety check skipped")).toBeInTheDocument();
    expect(screen.getByText("Reference bundle exceeded the matcher limit")).toBeInTheDocument();
    expect(screen.getByText("55,000")).toBeInTheDocument();
    expect(screen.getByText("50,000")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Safety checks settings/i })).toHaveAttribute("href", "/settings/safety");

    cleanup();
    renderLive("/alerts/134");
    expect(await screen.findByText("Public suffix rules blocked")).toBeInTheDocument();
    expect(screen.getByText(/10 additional public suffixes are not shown/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Main Block.*Bundle/i })).toHaveAttribute("href", "/bundles/b-main");

    cleanup();
    renderLive("/alerts/135");
    expect(await screen.findByText("Cross-feed rule cancellation")).toBeInTheDocument();
    expect(screen.getByText("At least 8")).toBeInTheDocument();
    expect(screen.getByText("Lower bound (hit scan limit)")).toBeInTheDocument();
    expect(await screen.findByText("@@||example.org^")).toBeInTheDocument();
    const related = screen.getByRole("heading", { name: "Related" }).closest("section");
    expect(related).not.toBeNull();
    expect(within(related!).getByRole("link", { name: /Allow Feed.*Feed/i })).toHaveAttribute("href", "/feeds/f-allow");

    cleanup();
    renderLive("/alerts/136");
    expect(await screen.findByText(/Dropped pattern samples \(Showing 1 of 3\)/)).toBeInTheDocument();
    expect(screen.getByText("Pattern admission")).toBeInTheDocument();
    expect(screen.getByText("21.0 MiB (87.5%)")).toBeInTheDocument();
    expect(screen.getByText("38 MiB")).toBeInTheDocument();
    expect(screen.getByText("48 MiB")).toBeInTheDocument();
    expect(screen.getByText("/bad-regex-[0-9]+/")).toBeInTheDocument();

    cleanup();
    renderLive("/alerts/139");
    expect((await screen.findByText("Most of them in feed")).closest("div")).toHaveTextContent("Block Feed (3 of 40)");
    expect(screen.getByText("5 are so general that every lookup would have to try them.")).toBeInTheDocument();
    expect(screen.getByText("Move a feed whose rules have no effect further up in the bundle.")).toBeInTheDocument();
    expect(screen.getByText("a*b*c^")).toBeInTheDocument();

    cleanup();
    renderLive("/alerts/137");
    expect(await screen.findByText("Hot shards")).toBeInTheDocument();
    expect(screen.getByText("16, 21")).toBeInTheDocument();
    expect(screen.getByText("Cold shards")).toBeInTheDocument();
    expect(screen.getByText("17")).toBeInTheDocument();
  });
});
