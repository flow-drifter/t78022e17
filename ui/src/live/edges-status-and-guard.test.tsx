import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Alert, AllowGrant, EdgeStatusView, TempAllowView, UnifiDeviceView } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { expectHint } from "@/test/hints";
import { mockApi, reply, type Route } from "@/test/mock-api";
import { openSocket, socket } from "@/test/sockets";
import { LiveApp } from "./app";
import { deferred } from "./clients-test-fixtures";

const T0 = "2026-12-20T01:00:00Z";
const T1 = "2026-12-20T01:05:00Z";
const FP_E1 = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

afterEach(() => {
  vi.useRealTimers();
});

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeRolloutItem(overrides: Partial<NonNullable<EdgeStatusView["rollout"]["config"]>> = {}): NonNullable<EdgeStatusView["rollout"]["config"]> {
  return {
    kind: "config",
    target: "config",
    published: "cfg-served-00000001",
    published_at: T0,
    applied: "cfg-served-00000001",
    mixed: false,
    state: "applied",
    pending_since: null,
    reason: null,
    detail: null,
    ...overrides,
  };
}

function makeAlert(overrides: Partial<Alert> & Pick<Alert, "id" | "kind" | "title">): Alert {
  return {
    area: "health",
    type: "operational",
    severity: "warning",
    state: "open",
    edge: "e1",
    dedupe_key: `${overrides.kind}:e1`,
    first_seen: T0,
    last_seen: T1,
    count: 1,
    resolved_by_hand: false,
    details: {},
    ...overrides,
  };
}

function makeEdgeStatus(overrides: Partial<EdgeStatusView> = {}): EdgeStatusView {
  return {
    edge: "e1",
    name: "Home gateway",
    online: true,
    last_seen: T1,
    offline_since: null,
    alert_after_s: 120,
    config: "cfg-served-00000001",
    config_revision: 4,
    config_held: null,
    missing_heads: [],
    missing_verdict_sets: [],
    missing_secrets: [],
    unavailable_secrets: [],
    secrets_waiting_for_key: false,
    release: { version: "1.2.0" },
    release_state: { core_version: "1.2.0", offered: "1.2.0", running: "1.2.0", relation: "same", next: "none" },
    hello: { edge_version: "1.2.0" },
    heartbeat: null,
    diag_log: null,
    external_health: [],
    ap_guard: {},
    guard: null,
    dns_endpoints: [],
    conditions: [],
    named: [],
    rollout: {
      state: "applied",
      config: makeRolloutItem(),
      bundles: [],
      verdict_sets: [],
      secrets: null,
    },
    activation: { target: "cfg-served-00000001", state: "applied", since: T0, steps: null, failure: null, not_loaded: [] },
    have: {},
    versions: { config: "cfg-served-00000001", bundles: {} },
    ready_version: "cfg-served-00000001",
    requests: [],
    update: null,
    interfaces: { state: "ok", reported_at: T1, items: [], truncated: false },
    events: [],
    ...overrides,
  };
}

interface GatewayHarnessOpts {
  status: () => EdgeStatusView;
  gatewayId?: () => string | null;
  alerts?: () => Alert[];
  devices?: () => UnifiDeviceView[];
  tempAllows?: () => TempAllowView[];
  allowGrants?: () => AllowGrant[];
  extraRoutes?: Route[];
}

function makeGatewayRoutes(opts: GatewayHarnessOpts): Route[] {
  const getGwId = opts.gatewayId ?? (() => "gw-1");
  return [
    {
      method: "GET",
      path: "/identity",
      pure: true,
      body: { version: "1.2.0", dataset: "ds-1", fingerprint: FP_E1, plain_http: false, services: { edge_api: "https://198.51.100.1:7443" } },
    },
    { method: "GET", path: "/settings", pure: true, body: { version: "s-1", stored: [], release_keys: [], settings: { edge_api: { port: 7443 } }, lanca: { zones: [], fingerprint: "", clock_synced: true, listeners: [] } } },
    {
      method: "GET",
      path: "/edges",
      pure: true,
      body: () => {
        const s = opts.status();
        return {
          items: [
            {
              id: s.edge,
              name: s.name || s.edge,
              key: FP_E1,
              gateway_id: getGwId(),
              status: { edge: s.edge, online: s.online, last_seen: s.last_seen, guard: s.guard, conditions: s.conditions },
            },
          ],
          next_cursor: null,
        };
      },
    },
    { method: "GET", path: "/edges/e1/status", pure: true, body: () => opts.status() },
    { method: "GET", path: "/edges/e1/resolved", pure: true, body: { revision: "rev-1", stored: { id: "e1", name: "Home gateway", key: FP_E1 }, inherited: {}, effective: { id: "e1", name: "Home gateway", key: FP_E1 } } },
    { method: "GET", path: "/edges/pending", pure: true, body: { items: [] } },
    { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
    { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
    { method: "GET", path: "/unifi/devices", pure: true, body: () => opts.devices?.() ?? [] },
    { method: "GET", path: "/unifi/writes", pure: true, body: [] },
    { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
    { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
    { method: "GET", path: "/alerts", pure: true, body: () => ({ items: opts.alerts?.() ?? [], next_cursor: null }) },
    { method: "GET", path: "/temp-allows", pure: true, body: () => ({ items: opts.tempAllows?.() ?? [], next_cursor: null }) },
    { method: "GET", path: "/allow-grants", pure: true, body: () => ({ items: opts.allowGrants?.() ?? [], next_cursor: null }) },
    { method: "GET", path: "/references", pure: true, body: { uses: [], used_by: [] } },
    ...(opts.extraRoutes ?? []),
  ];
}

describe("gateway updates, rollout exceptions, critical conditions, flush tracking, Activity links, Guard consolidation, equipment access, and 90s freshness", () => {
  it("keeps the status rows open that a person opened while they were loading", async () => {
    const status = deferred();
    const route = {
      method: "GET", path: "/edges/e1/status",
      body: () => status.promise.then(() => makeEdgeStatus({ dns_endpoints: [{ id: "lan", proto: "dns", bind: "192.0.2.1:53", bound }] })),
    };
    let bound = true;
    mockApi([route, ...makeGatewayRoutes({ status: () => makeEdgeStatus() })]);
    const { qc } = renderLive("/unifi-devices/e1");
    const summary = (title: string) => screen.getByText(title, { selector: "summary > span" });
    await screen.findByText("Loading Software…");
    fireEvent.click(summary("Software"));
    fireEvent.click(summary("DNS endpoints"));

    await act(async () => status.resolve());
    await screen.findByText("1 of 1 bound");
    expect(summary("Software").closest("details")).toHaveAttribute("open");
    expect(summary("DNS endpoints").closest("details")).toHaveAttribute("open");

    // A row that was closed again still opens by itself when something goes wrong.
    fireEvent.click(summary("DNS endpoints"));
    expect(summary("DNS endpoints").closest("details")).not.toHaveAttribute("open");
    bound = false;
    await act(async () => qc.invalidateQueries());
    await screen.findByText("0 of 1 bound");
    expect(summary("DNS endpoints").closest("details")).toHaveAttribute("open");
  });

  it("says why a release is blocked after two interruptions and how to install it anyway", async () => {
    const status = makeEdgeStatus({
      release_state: { core_version: "1.2.1", offered: "1.2.1", running: "1.2.0", relation: "edge_older", next: "blocked" },
      update: { version: "1.2.1", outcome: "failed", stage: "interrupted", at: T0 },
    });
    mockApi(makeGatewayRoutes({ status: () => status }));

    renderLive("/unifi-devices/e1");
    expect(await screen.findByText("Offered release blocked on this gateway")).toBeInTheDocument();
    expect(screen.getByText(/An update to 1\.2\.1 failed/)).toHaveTextContent("To install it anyway, install it directly on the device.");
    expect(screen.getByText(/was interrupted twice/)).toHaveTextContent("Version 1.2.1 was interrupted twice");
  });

  it("names every list, provider, proxy and upstream group on the page, and links to their IDs (#2906)", async () => {
    const id = (n: number) => `7b0c3a52-6f0e-4d0b-9a55-1f2e3d4c5b0${n}`;
    const [list, provider, proxy, group, other] = [1, 2, 3, 4, 5].map(id) as [string, string, string, string, string];
    const item = (kind: string, target: string) =>
      makeRolloutItem({ kind, target, published: "head-new-000000002", applied: null, state: "failed", pending_since: T0, reason: "over_budget", detail: "too large" });
    const since = { since: T0, severity: "warning" };
    let component: "bundle" | "verdict_set" = "bundle";
    let state: "blocked" | "reverting" = "blocked";
    const status = () =>
      makeEdgeStatus({
        activation: {
          target: "cfg-new-000000000002",
          state,
          since: T0,
          steps: { done: 0, total: 2 },
          failure: { component, id: component === "bundle" ? list : provider, head: null, part: "head", stage: "budget", reason: "too large", attempts: 1, since: T0, at: T1, retry_at: null },
          not_loaded: [
            { component: "bundle", id: list, reason: "pending" },
            { component: "verdict_set", id: provider, reason: "pending" },
          ],
        },
        versions: { config: "cfg-old-000000000001", bundles: { [list]: "head-old-0000001" }, not_loaded: { cold: [other], verdict_sets: [] } },
        rollout: { state: "failed", config: makeRolloutItem(), bundles: [item("bundle", list)], verdict_sets: [item("verdict_set", provider)], secrets: null },
        missing_heads: [other],
        missing_verdict_sets: [provider],
        conditions: [
          { kind: "cold_unchecked", key: list, ...since },
          { kind: "proxy_unreachable", key: proxy, ...since },
          { kind: "upstream_down", key: group, ...since },
        ],
        events: [
          { at: T1, kind: "activation_failed", detail: { bundle: list, head: "head-new-000000002", stage: "budget", reason: "too large" } },
          { at: T1, kind: "activated", detail: { verdict_set: provider, head: "head-new-000000002" } },
          { at: T0, kind: "page_file_refetched", detail: { bundle: list, missing: true } },
          { at: T0, kind: "page_file_refetched", detail: { provider, still_bad: true } },
          { at: T0, kind: "condition", detail: { kind: "upstream_down", key: group, change: "appeared" } },
        ],
      });
    const named = (path: string, items: object[]): Route => ({ method: "GET", path, body: { items, next_cursor: null } });
    const extraRoutes = [
      named("/bundles", [{ id: list, name: "Ads & trackers", feeds: [] }, { id: other, name: "Malware", feeds: [] }]),
      named("/lookup-providers", [{ id: provider, name: "Threat check", module: "http_json", config: {} }]),
      named("/proxies", [{ id: proxy, name: "Exit proxy", protocol: "socks5", address: "192.0.2.9:1080" }]),
      named("/upstream-groups", [{ id: group, name: "Encrypted DNS", upstreams: [] }]),
    ];
    mockApi(makeGatewayRoutes({ status, extraRoutes }));
    const { qc } = renderLive("/unifi-devices/e1");
    const page = await screen.findByRole("complementary", { name: "Details" });
    const read = () => page.textContent;
    for (const text of [
      "Bundle · Ads & trackers",
      "Lookup verdicts · Threat check",
      "Bundle Ads & trackers: Not loaded yet",
      "Lookup verdicts Threat check: Not loaded yet",
      "Bundle Malware: SSD part not loaded",
      "Missing bundle builds: Malware",
      "Missing lookup verdict sets: Threat check",
      ": Exit proxy",
      ": Encrypted DNS",
      "Could not apply bundle Ads & trackers",
      "Started using the lookup verdicts of Threat check",
      "(Encrypted DNS)",
      "bundle: Ads & trackers",
      "provider: Threat check",
    ])
      await waitFor(() => expect(read()).toContain(text));
    expect(within(page).getByRole("link", { name: /Ads & trackers/ })).toHaveAttribute("href", expect.stringContaining(list));

    component = "verdict_set";
    state = "reverting";
    await qc.invalidateQueries({ queryKey: ["edges"] });
    await waitFor(() => expect(read()).toContain("Reverting lookup verdicts for Threat check back"));
    expect(within(page).getByRole("link", { name: /Threat check/ })).toHaveAttribute("href", expect.stringContaining(provider));
    expect(read()).not.toContain(id(0).slice(0, -1));
    expect(read()).not.toContain("Loading");

    // Without a name, such as after it was deleted.
    qc.setQueryData(["config", "bundles"], []);
    await waitFor(() => expect(read()).toContain(`Bundle · ${list}`));
  });

  it("says whether the reader of connection names works, so that silence isn't taken for nothing found", async () => {
    const names = { received: 1200, blocked: 3, uncertain: { client: 4, recent_change: 5 }, settling_s: 0 };
    const reader = { reason: null, names: 1200, dropped: 7, packets: 9000, lost: 0 };
    let view: EdgeStatusView["name_reader"] = { status: reader, names, alerts: 2, max_alerts: 1000 };
    mockApi(makeGatewayRoutes({ status: () => makeEdgeStatus({ name_reader: view }) }));
    const first = renderLive("/unifi-devices/e1");
    const section = async () => (await screen.findByRole("heading", { name: "Names of connections" })).closest("section")!;
    const working = within(await section());
    expect(working.getByText("Working")).toBeInTheDocument();
    expect(working.getByText("1,200")).toBeInTheDocument();
    expect(working.getByText("9")).toBeInTheDocument();
    expect(working.getByText("2 of at most 1,000")).toBeInTheDocument();
    expect(working.queryByText(/names are missing/)).not.toBeInTheDocument();
    first.unmount();

    view = { ...view, status: { ...reader, reason: "accounting_off", lost: 3 } };
    const second = renderLive("/unifi-devices/e1");
    const down = within(await section());
    expect(down.getByText("Not working")).toBeInTheDocument();
    expect(down.getByText(/names are missing/)).toBeInTheDocument();
    expect(down.getByText(/Switch on Traffic Identification/)).toBeInTheDocument();
    second.unmount();

    view = null;
    renderLive("/unifi-devices/e1");
    await screen.findByText("Operational details");
    expect(screen.queryByRole("heading", { name: "Names of connections" })).not.toBeInTheDocument();
  });

  it("shows CLI/Core downgrade guidance without Install update button, plus held config, reverting, recovery_unavailable, unloaded parts, and dependency gaps (#1225, #1226)", async () => {
    let status = makeEdgeStatus({
      config_held: { reason: "over_budget", message: "Bundle memory exceeds 64 MiB budget" },
      release: { version: "1.1.0" },
      release_state: { core_version: "1.1.0", offered: "1.1.0", running: "1.2.0", relation: "edge_newer", next: "downgrade" },
      requests: [
        { kind: "install_now", provider: null, request_id: "req-upd-1", requested_at: T0, version: "1.1.0", pending: false, state: "retired", retired_reason: "release_not_offered", retired_at: T1 },
      ],
      update: { version: "1.2.1", outcome: "failed", stage: "verify", at: T0 },
      missing_heads: ["ads"],
      missing_secrets: ["upstream-secret"],
      secrets_waiting_for_key: true,
      activation: {
        target: "cfg-new-11111111",
        state: "reverting",
        since: T0,
        steps: { done: 2, total: 4 },
        failure: { component: "bundle", id: "ads", stage: "load", part: "shards/1", reason: "over memory budget", head: "head-bad-1", attempts: 3 },
        not_loaded: [{ component: "bundle", id: "cold-list", reason: "storage_unavailable" }],
      },
      versions: {
        config: "cfg-prev-00000000",
        bundles: { ads: { shards: { "0": "head-old-11111111", "1": "head-new-22222222" }, previous: "head-old-11111111" } },
      },
      rollout: {
        state: "failed",
        config: makeRolloutItem({ applied: "cfg-prev-00000000", state: "failed", pending_since: T0, reason: "reverting", detail: "rolling back ads" }),
        bundles: [makeRolloutItem({ kind: "bundle", target: "ads", published: "head-new-22222222", applied: "head-old-11111111", mixed: true, state: "failed", pending_since: T0, reason: "over_budget" })],
        verdict_sets: [],
        secrets: null,
      },
    });
    let alerts: Alert[] = [
      makeAlert({
        id: 77,
        kind: "recovery_unavailable",
        severity: "critical",
        title: "Recovery failed",
        details: { edge: "e1", target: "cfg-new-11111111", reason: "rollback helper timeout", tries: 3 },
      }),
    ];
    mockApi(makeGatewayRoutes({ status: () => status, alerts: () => alerts }));

    const view = renderLive("/unifi-devices/e1");
    expect(await screen.findByText("Explicit Core downgrade required")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /install update/i })).toBeNull();
    expect(screen.getByText(/no device-only downgrade/i)).toBeInTheDocument();
    expect(screen.getByText("Gateway update request retired")).toBeInTheDocument();
    expect(screen.getByText("Last software update failed")).toBeInTheDocument();
    expect(screen.getByText(/Newer configuration held back/)).toBeInTheDocument();
    expect(screen.getByText(/Bundle memory exceeds 64 MiB budget/)).toBeInTheDocument();
    expect(screen.getByText("Reverting failed activation")).toBeInTheDocument();
    expect(await screen.findByText("Recovery unavailable")).toBeInTheDocument();
    expect(screen.getByText(/rollback helper timeout/i)).toBeInTheDocument();
    expect(screen.getByText(/Recorded attempts: 3/i)).toBeInTheDocument();
    expect(screen.getByText(/Bundle cold-list: No usable SSD/)).toBeInTheDocument();
    expect(screen.getByText(/Missing bundle builds/)).toBeInTheDocument();
    expect(screen.getByText(/Missing secrets/)).toBeInTheDocument();
    expect(screen.getByText(/Waiting for the edge's key/)).toBeInTheDocument();
    expect(screen.getByText(/previous kept: head-old-1111111/)).toBeInTheDocument();

    // Clears cleanly once applied, alerts resolved, and healthy.
    status = makeEdgeStatus();
    alerts = [];
    view.unmount();
    renderLive("/unifi-devices/e1");
    expect(
      await screen.findByText(/All published configuration, bundles, verdict sets, and secrets are active/i),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Newer configuration held back/)).toBeNull();
  });

  it("bounds the recorded alert preview and opens the gateway’s open alerts with a removable filter", async () => {
    const alerts = Array.from({ length: 12 }, (_, i) =>
      makeAlert({ id: i + 1, kind: "dnssec_bogus", area: "traffic", type: "security", title: `Gateway alert ${i + 1}` }),
    );
    const api = mockApi(makeGatewayRoutes({ status: () => makeEdgeStatus(), alerts: () => alerts }));
    renderLive("/unifi-devices/e1");
    const title = await screen.findByText("Recorded open alerts (12)");
    const preview = within(title.closest("section")!);
    expect(preview.getAllByRole("link", { name: /Gateway alert / })).toHaveLength(6);
    fireEvent.click(preview.getByRole("link", { name: "All gateway alerts" }));
    await waitFor(() => expect(api.calls.some(({ path, query }) =>
      path === "/alerts" && query.get("state") === "open" && query.get("edge") === "e1",
    )).toBe(true));
    expect(await screen.findByText("Gateway alert 12")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear gateway filter Home gateway" }));
    await waitFor(() => expect(window.location.search).toBe("?state=open"));
  });

  it("preserves critical vs warning condition severities, separates recorded alerts, and renders operational stats and paginated events (#1227, #1328 check #2)", async () => {
    const events = Array.from({ length: 14 }, (_, i) => ({
      at: `2026-12-20T00:${String(59 - i).padStart(2, "0")}:00Z`,
      kind: i === 0 ? "activation_reverted" : "rules_repaired",
      detail: i === 0 ? { target: "cfg-rev-1234", reason: "helper busy" } : { count: i + 1 },
    }));
    const status = makeEdgeStatus({
      online: false,
      offline_since: T0,
      alert_after_s: 180,
      diag_log: { destination: "journal", reason: "unmounted", lost: 4 },
      conditions: [
        { kind: "unifi_assignment", key: "expired", since: T0, detail: { assignment: "asgn-1" }, severity: "critical" },
        { kind: "unifi_controller", key: "unauthorized", since: T0, detail: { detail: "API key refused" }, severity: "warning" },
        { kind: "unifi_assignment_conflict", key: "group:02:00:00:00:00:11", since: T0, detail: null, severity: "warning" },
        { kind: "unifi_nat", key: "conflict", since: T0, detail: { keys: ["lan:v4"] }, severity: "warning" },
      ],
      heartbeat: {
        metrics: { cache_hits: 900, cache_misses: 100, stale_served: 12, fw_ack_late: 3, fw_servfail: { set_full: 2, ack_timeout: 0 } },
        fw: { sets: { picket4: { entries: 850, max: 1000 } }, rejects: 5, mon_rejects: 1 },
        spool: { bytes: 2048, oldest_ts: T0 },
        logs: { dropped: { evicted: 7 } },
      },
      events,
    });
    const alerts: Alert[] = [
      makeAlert({
        id: 101,
        kind: "edge_unifi_assignment",
        severity: "critical",
        title: "Home gateway refuses UniFi-assigned DNS (expired)",
        details: { key: "expired" },
      }),
      makeAlert({
        id: 102,
        kind: "edge_offline",
        title: "Home gateway is offline",
      }),
    ];
    mockApi(makeGatewayRoutes({ status: () => status, alerts: () => alerts }));

    renderLive("/unifi-devices/e1");
    expect(await screen.findByText(/Gateway refuses UniFi-assigned DNS: assignment lease expired/)).toBeInTheDocument();
    const critNote = screen.getByText(/Gateway refuses UniFi-assigned DNS: assignment lease expired/).closest(".note");
    expect(critNote).toHaveClass("red");
    const ctrlNote = screen.getByText(/UniFi controller request failed: unauthorized/).closest(".note");
    expect(ctrlNote).toHaveClass("amber");
    expect(screen.getByText(/UniFi profile assignment conflict/)).toBeInTheDocument();
    expect(screen.getByText(/UniFi port-53 NAT redirect needs attention: conflicts with an existing rule/)).toBeInTheDocument();

    // Linked alert on condition vs separate recorded alert evidence section.
    expect(await screen.findByRole("link", { name: /Open alert #101/ })).toHaveAttribute("href", "/alerts/101");
    expect(screen.getByText("Recorded open alerts (1)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Home gateway is offline/ })).toHaveAttribute("href", "/alerts/102");

    // Operational details: offline timing, diag fallback & losses, cache/fw/spool counters, paginated events.
    expect(screen.getByText("Diagnostic log storage fallback")).toBeInTheDocument();
    expect(screen.getAllByText(/4 lines lost/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("3 minutes (180 s)")).toBeInTheDocument();
    expect(screen.getByText(/900 \/ 100 \(90% hit rate\)/)).toBeInTheDocument();
    expect(screen.getByText(/850 \/ 1,000 \(85%\)/)).toBeInTheDocument();
    expect(screen.getByText("2.0 KiB")).toBeInTheDocument();
    expect(screen.getByText(/evicted: 7/)).toBeInTheDocument();

    // Paging replaces the previous rows instead of extending the inspector.
    fireEvent.click(screen.getByText("Recent gateway events (14)"));
    expect(screen.getByText(/Reverted version cfg-rev-1234: helper busy/)).toBeInTheDocument();
    const eventsList = within(screen.getByText("Recent gateway events (14)").closest("details")!);
    fireEvent.click(eventsList.getByRole("button", { name: "Next page" }));
    expect(eventsList.getByText(/Showing 11–14 of 14 events/)).toBeInTheDocument();
    expect(eventsList.queryByText(/Reverted version/)).not.toBeInTheDocument();
  });

  it("confirms DNS cache flush, prevents duplicates across reload and offline transitions, handles failure/retry, acknowledgement, and retirement (#1228)", async () => {
    let status = makeEdgeStatus();
    let failFirstFlush = true;
    let flushPosts = 0;

    mockApi(
      makeGatewayRoutes({
        status: () => status,
        extraRoutes: [
          {
            method: "POST",
            path: "/edges/e1/flush",
            body: () => {
              flushPosts += 1;
              if (failFirstFlush) {
                failFirstFlush = false;
                return reply(503, { error: { code: "unavailable", message: "Core store busy" } });
              }
              status = makeEdgeStatus({
                requests: [
                  { kind: "flush_dns", provider: null, request_id: "fl-1", requested_at: T1, version: null, pending: true, state: "pending", retired_reason: null, retired_at: null },
                ],
              });
              return { request_id: "fl-1" };
            },
          },
        ],
      }),
    );

    const view = renderLive("/unifi-devices/e1");
    const flushTrigger = await screen.findByRole("button", { name: "Flush cache" });
    await expectHint("Flush cache", /^Forget this gateway’s stored DNS answers/);
    fireEvent.click(flushTrigger);

    // Confirmation modal explains gateway & scope; Cancel performs no write.
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Home gateway \(e1\)/)).toBeInTheDocument();
    expect(within(dialog).getByText(/Recorded queries and lookup provider caches are unchanged/i)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(flushPosts).toBe(0);

    // Confirm -> first submit fails -> inline error shown -> retry succeeds.
    fireEvent.click(screen.getByRole("button", { name: "Flush cache" }));
    const dialog2 = await screen.findByRole("dialog");
    fireEvent.click(within(dialog2).getByRole("button", { name: "Flush cache" }));
    expect(await within(dialog2).findByText(/Core store busy/)).toBeInTheDocument();
    expect(flushPosts).toBe(1);

    fireEvent.click(within(dialog2).getByRole("button", { name: "Flush cache" }));
    expect(await screen.findByText("DNS cache flush pending")).toBeInTheDocument();
    expect(flushPosts).toBe(2);
    expect(screen.getByRole("button", { name: /Flush cache pending/ })).toBeDisabled();

    // Reload while pending and offline -> still pending, offline-queued message, no duplicate allowed.
    status = makeEdgeStatus({ online: false, requests: status.requests });
    view.unmount();
    const view2 = renderLive("/unifi-devices/e1");
    expect(await screen.findByText(/Core keeps this flush queued until the gateway reconnects/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Flush cache pending/ })).toBeDisabled();

    // Acknowledged -> distinct from queued, Flush cache re-enabled when online.
    status = makeEdgeStatus({
      online: true,
      requests: [{ kind: "flush_dns", provider: null, request_id: "fl-1", requested_at: T1, version: null, pending: false, state: "applied", retired_reason: null, retired_at: null }],
    });
    view2.unmount();
    const view3 = renderLive("/unifi-devices/e1");
    expect(await screen.findByText("Acknowledged")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Flush cache" })).toBeEnabled();

    // Retired request renders warning with retired reason and allows a fresh flush.
    status = makeEdgeStatus({
      online: true,
      requests: [{ kind: "flush_dns", provider: null, request_id: "fl-2", requested_at: T1, version: null, pending: false, state: "retired", retired_reason: "release_not_offered", retired_at: T1 }],
    });
    view3.unmount();
    renderLive("/unifi-devices/e1");
    expect(await screen.findByText("DNS cache flush request retired")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Flush cache" })).toBeEnabled();
  });

  it("links both gateway Activity scopes and recent query records to Queries with exact filters, fallback, and expired-record handling (#1229)", async () => {
    const gwRecord = {
      id: "rec-gw-1",
      ts: T1,
      edge: "e1",
      source_addr: "192.0.2.1",
      qname: "gw-self.example",
      qtype: "A",
      decision: "allow",
      profile: "p-default",
    };
    const clientRecord = {
      id: "rec-cli-1",
      ts: T1,
      edge: "e1",
      source_addr: "192.0.2.50",
      qname: "client-app.example",
      qtype: "AAAA",
      decision: "block",
      profile: "p-kids",
    };
    let gatewayId: string | null = "gw-1";

    const api = mockApi(
      makeGatewayRoutes({
        status: () => makeEdgeStatus(),
        gatewayId: () => gatewayId,
        extraRoutes: [
          {
            method: "GET",
            path: "/logs/totals",
            pure: true,
            body: { total: 1, by_decision: { allow: 1 }, over_time: [], step_s: 300, complete: true, from: T0, to: T1, most: { names: [], blocked_names: [], profiles: [] } },
          },
          {
            method: "GET",
            path: "/logs",
            pure: true,
            body: ({ query }: { query: URLSearchParams }) => ({
              items: query.get("exclude_device") ? [clientRecord] : [gwRecord],
              next_cursor: null,
            }),
          },
          {
            method: "GET",
            path: "/logs/rec-cli-1",
            pure: true,
            body: () => reply(404, { error: { code: "not_found", message: "Record expired from query log retention" } }),
          },
          { method: "GET", path: "/logs/rec-gw-1", pure: true, body: { record: gwRecord, matches: [] } },
          { method: "GET", path: "/devices/known", pure: true, body: { items: [], next_cursor: null } },
          { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
          { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
        ],
      }),
    );

    const view = renderLive("/unifi-devices/e1/activity");
    const openLink = await screen.findByRole("link", { name: /View in Queries/i });
    const ownHref = openLink.getAttribute("href") ?? "";
    expect(ownHref).toContain("gateway=e1");
    expect(ownHref).toContain("device=gw-1");
    expect(ownHref).not.toContain("exclude_device=");
    // The last 24 hours are what Queries opens with, so the link does not name them.
    expect(ownHref).not.toContain("from=");

    const gwRowLink = await screen.findByRole("link", { name: /gw-self\.example/i });
    expect(gwRowLink.getAttribute("href")).toContain("/queries/rec-gw-1");
    expect(gwRowLink.getAttribute("href")).toContain("device=gw-1");

    // Clicking a decision filter carries decision= into View in Queries and recent query links.
    const decisionGroup = screen.getByRole("group", { name: "Filter by decision" });
    fireEvent.click(within(decisionGroup).getByRole("button", { name: /Blocked/i }));
    const filteredLink = screen.getByRole("link", { name: /View in Queries/i });
    expect(filteredLink.getAttribute("href")).toContain("decision=block");
    expect((await screen.findByRole("link", { name: /gw-self\.example/i })).getAttribute("href")).toContain("decision=block");
    fireEvent.click(within(decisionGroup).getByRole("button", { name: /Blocked/i }));

    // Switch to Client requests scope -> exclude_device=gw-1 and clicking expired record opens Queries cleanly.
    fireEvent.click(screen.getByRole("button", { name: "Client requests" }));
    const cliRowLink = await screen.findByRole("link", { name: /client-app\.example/i });
    const cliHref = cliRowLink.getAttribute("href") ?? "";
    expect(cliHref).toContain("/queries/rec-cli-1");
    expect(cliHref).toContain("gateway=e1");
    expect(cliHref).toContain("exclude_device=gw-1");

    fireEvent.click(cliRowLink);
    expect(await screen.findByRole("heading", { name: "Queries" })).toBeInTheDocument();
    expect(window.location.search).toContain("exclude_device=gw-1");
    await waitFor(() => {
      expect(api.calls.some((c) => c.path === "/logs" && c.query.get("exclude_device") === "gw-1")).toBe(true);
    });
    expect(await screen.findByText(/Record expired from query log retention|not found/i)).toBeInTheDocument();

    // Missing gateway_id fallback preserves edge=e1 without device or exclude_device.
    gatewayId = null;
    view.unmount();
    renderLive("/unifi-devices/e1/activity");
    const fallbackLink = await screen.findByRole("link", { name: /View in Queries/i });
    const fallbackHref = fallbackLink.getAttribute("href") ?? "";
    expect(fallbackHref).toContain("gateway=e1");
    expect(fallbackHref).not.toContain("device=");
    expect(fallbackHref).not.toContain("exclude_device=");
  });

  it("consolidates duplicate gateway Guard health, keeps independent checks and multiple APs visible, and never infers absence from stale reports (#1230)", async () => {
    let status = makeEdgeStatus({
      guard: {
        state: "repaired",
        installed: true,
        mode: "enforce",
        version: "0.4.0",
        checked_at: T1,
        summary: "repaired port-53 rule",
        repair_count: 1,
        last_repair_at: T1,
        repaired_issues: ["port53_nat"],
        failures: [],
      },
      external_health: [
        { name: "picket-unifi-guard", status: "repaired", version: "0.4.0", summary: "repaired port-53 rule", checked_at_unix: 1797728700, max_age_secs: 1800 },
        { name: "custom-bgp-check", status: "ok", version: "1.0.0", summary: "peer established", checked_at_unix: 1797728700, max_age_secs: 600 },
      ],
      ap_guard: {
        "02:00:00:00:00:11": { state: "deployed", version: "0.4.0", blake3: "11".repeat(32), at: T1, error: null },
        "02:00:00:00:00:22": { state: "failed", version: "0.3.9", at: T0, error: "ssh unreachable" },
      },
    });
    const apGuardAlert = makeAlert({
      id: 211,
      kind: "edge_external_health_failed",
      title: "picket-unifi-guard-ap-020000000011 failed",
      details: { key: "picket-unifi-guard-ap-020000000011" },
    });
    mockApi(makeGatewayRoutes({ status: () => status, alerts: () => [apGuardAlert] }));

    const view = renderLive("/unifi-devices/e1");
    await screen.findByText("Operational details");
    const guardSection = screen.getByText("Picket Guard").closest("details");
    expect(guardSection).not.toBeNull();
    // What is wrong is open, and what is well is closed.
    expect(screen.getByText("AP guard").closest("details")).toHaveAttribute("open");
    expect(screen.getByText("1 of 2 deployed")).toBeInTheDocument();
    expect(screen.getByText("External health checks").closest("details")).not.toHaveAttribute("open");
    // AP Guard alert must NOT be linked as the gateway's own Guard alert; it remains in Recorded open alerts.
    expect(within(guardSection as HTMLElement).queryByRole("link", { name: /Open alert/i })).toBeNull();
    expect(await screen.findByText("Recorded open alerts (1)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /picket-unifi-guard-ap-020000000011/i })).toHaveAttribute("href", "/alerts/211");
    // No duplicate "Guard health" section for picket-unifi-guard; independent checks are separate.
    expect(screen.queryByRole("heading", { name: "Guard health" })).toBeNull();
    expect(screen.getByText("custom-bgp-check")).toBeInTheDocument();
    expect(screen.getByText(/peer established/)).toBeInTheDocument();
    // Repaired state styling matches across list table and inspector (amber, non-attention).
    const repairedStates = screen.getAllByText("Repaired");
    expect(repairedStates.length).toBeGreaterThanOrEqual(2);
    for (const el of repairedStates) {
      expect(el).toHaveClass("amber");
    }
    // Multiple managed APs stay visible.
    expect(screen.getByText("02:00:00:00:00:11")).toBeInTheDocument();
    expect(screen.getByText("02:00:00:00:00:22")).toBeInTheDocument();
    expect(screen.getByText(/ssh unreachable/)).toBeInTheDocument();

    // Stale report with installed=true never claims Not installed.
    status = makeEdgeStatus({
      guard: { state: "unknown", installed: true, repaired_issues: [], failures: [] },
      external_health: [{ name: "picket-unifi-guard", status: "stale", checked_at_unix: 1797700000, max_age_secs: 900 }],
    });
    view.unmount();
    renderLive("/unifi-devices/e1");
    expect(await screen.findByText("Installation probe and report differ")).toBeInTheDocument();
    expect(screen.queryByText("Not installed")).toBeNull();
  });

  it("shows temporary access (active, pending, refused) on UniFi equipment with gateway and device identity together and supports revoke (#1328 check #3)", async () => {
    const swDevice: UnifiDeviceView = {
      edge: "e1",
      generation: "gen-1",
      id: "sw-1",
      mac: "02:00:00:00:00:aa",
      name: "Core Switch",
      model: "USW-Pro-24",
      type: "usw",
      ips: ["192.0.2.20"],
      connected: true,
      adoption: "adopted",
      is_gateway: false,
      last_seen: 1797728700,
      profiles: [],
      allowed: [],
      effective: [],
    };
    const allows: TempAllowView[] = [
      {
        edge: "e1",
        allow_id: "allow-sw-1",
        device: "02:00:00:00:00:aa",
        device_id: "sw-1",
        source_addr: "192.0.2.20",
        kind: "dns",
        target: "firmware.example",
        subdomains: true,
        profile: "p1",
        created_at: T0,
        expires_at: "2026-12-20T03:00:00Z",
        state: "active",
        revoke_pending: false,
      },
      {
        edge: "e1",
        allow_id: "allow-other",
        device: "02:00:00:00:00:bb",
        device_id: "ap-other",
        source_addr: "192.0.2.99",
        kind: "dns",
        target: "other-device.example",
        profile: "p1",
        created_at: T0,
        expires_at: "2026-12-20T03:00:00Z",
        state: "active",
        revoke_pending: false,
      },
    ];
    const grants: AllowGrant[] = [
      {
        id: "grant-pend-1",
        edge: "e1",
        record: "rec-pend-1",
        device: "02:00:00:00:00:aa",
        device_id: "sw-1",
        source_addr: "192.0.2.20",
        target: "telemetry.example",
        subdomains: false,
        state: "requested",
        requested_at: T1,
        expires_at: "2099-12-20T03:00:00Z",
      },
      {
        id: "grant-ref-1",
        edge: "e1",
        record: "rec-ref-1",
        device: "02:00:00:00:00:aa",
        device_id: "sw-1",
        source_addr: "192.0.2.20",
        target: "blocked.example",
        subdomains: false,
        state: "refused",
        refusal: "max_active",
        requested_at: T0,
        reported_at: T1,
        expires_at: "2099-12-20T03:00:00Z",
        alert_id: 301,
      },
    ];
    // The request behind the active allow, read before the gateway took it: the allow stands for it.
    grants.push({ ...grants[0]!, id: "allow-sw-1", target: "firmware.example" });
    const revoked: string[] = [];
    mockApi(
      makeGatewayRoutes({
        status: () => makeEdgeStatus({ online: false }),
        devices: () => [swDevice],
        tempAllows: () => allows,
        allowGrants: () => grants,
        extraRoutes: [
          {
            method: "POST",
            path: "/edges/e1/allows/allow-sw-1/revoke",
            body: () => {
              revoked.push("allow-sw-1");
              return {};
            },
          },
          {
            method: "POST",
            path: "/edges/e1/allows/grant-pend-1/revoke",
            body: () => {
              revoked.push("grant-pend-1");
              return {};
            },
          },
        ],
      }),
    );

    renderLive(`/unifi-devices/${encodeURIComponent("dev:e1:sw-1")}`);
    expect(await screen.findByText("Temporary access (3)")).toBeInTheDocument();
    expect(screen.getByText("firmware.example")).toBeInTheDocument();
    expect(screen.getByText("telemetry.example")).toBeInTheDocument();
    expect(screen.getByText("blocked.example")).toBeInTheDocument();
    expect(screen.queryByText("other-device.example")).toBeNull();
    // Both gateway identity and device identity appear together on every item.
    expect(screen.getAllByText("Home gateway (e1)").length).toBeGreaterThanOrEqual(3);
    expect(screen.getAllByText("Core Switch (02:00:00:00:00:aa)").length).toBeGreaterThanOrEqual(3);
    expect(screen.getByText(/Queued on Core while this gateway is offline/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "View alert" })).toHaveAttribute("href", "/alerts/301");

    // Revoke asks first, naming the gateway, client and scope; Cancel sends nothing.
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    let dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Revoke temporary access?")).toBeInTheDocument();
    expect(within(dialog).getByText("firmware.example")).toBeInTheDocument();
    expect(within(dialog).getByText("Home gateway")).toBeInTheDocument();
    expect(within(dialog).getByText("Core Switch (02:00:00:00:00:aa)")).toBeInTheDocument();
    expect(within(dialog).getByText("Domain and subdomains")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(revoked).toEqual([]);

    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Revoke access" }));
    expect(await screen.findByText("Temporary allow revoke requested")).toBeInTheDocument();
    expect(revoked).toEqual(["allow-sw-1"]);

    // A request still waiting for the gateway is cancelled, also after asking.
    fireEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("telemetry.example")).toBeInTheDocument();
    expect(within(dialog).getByText("Exact domain only")).toBeInTheDocument();
    expect(revoked).toEqual(["allow-sw-1"]);
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel request" }));
    expect(await screen.findByText("Pending temporary allow revoked")).toBeInTheDocument();
    expect(revoked).toEqual(["allow-sw-1", "grant-pend-1"]);
  });

  it("asks before revoking on the gateway page, and states an IP allow's scope and one the gateway never reported", async () => {
    const allow = (allow_id: string, overrides: Partial<TempAllowView>): TempAllowView => ({
      edge: "e1",
      allow_id,
      device: "02:00:00:00:00:cc",
      created_at: T0,
      expires_at: "2099-12-20T03:00:00Z",
      state: "active",
      revoke_pending: false,
      ...overrides,
    });
    const allows = [
      allow("allow-ip", { kind: "ip", target: "203.0.113.9", subdomains: null }),
      allow("allow-dns", { kind: "dns", target: "unscoped.example", subdomains: null }),
    ];
    const revoked: string[] = [];
    mockApi(
      makeGatewayRoutes({
        status: () => makeEdgeStatus(),
        tempAllows: () => allows,
        extraRoutes: [
          {
            method: "POST",
            path: "/edges/e1/allows/allow-dns/revoke",
            body: () => {
              revoked.push("allow-dns");
              return {};
            },
          },
        ],
      }),
    );

    renderLive("/unifi-devices/e1");
    const cardOf = async (target: string) => (await screen.findByText(target)).closest(".live-card") as HTMLElement;
    fireEvent.click(within(await cardOf("203.0.113.9")).getByRole("button", { name: "Revoke" }));
    let dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("IP address")).toBeInTheDocument();
    expect(within(dialog).getByText("02:00:00:00:00:cc")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(revoked).toEqual([]);

    fireEvent.click(within(await cardOf("unscoped.example")).getByRole("button", { name: "Revoke" }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Not reported by the gateway")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Revoke access" }));
    expect(await screen.findByText("Temporary allow revoke requested")).toBeInTheDocument();
    expect(revoked).toEqual(["allow-dns"]);
  });

  it("expires Online to Offline at Core's 90s threshold without manual reload or events and recovers on a fresh edge_status event (#1328 check #4)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const heard1 = new Date(Date.now() - 5_000).toISOString();
    let status = makeEdgeStatus({ online: true, last_seen: heard1 });

    mockApi(makeGatewayRoutes({ status: () => status }));

    renderLive("/unifi-devices/e1");
    openSocket();
    await waitFor(() => {
      expect(screen.getAllByText("Online").length).toBeGreaterThanOrEqual(2);
    });

    // Before 90s elapses (65s since heard1), gateway must still appear Online.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(screen.getAllByText("Online").length).toBeGreaterThanOrEqual(2);

    // Disconnect immediately after heartbeat with NO WebSocket events; Core marks offline once >90s elapses.
    status = makeEdgeStatus({ online: false, last_seen: heard1, offline_since: new Date(Date.now() + 25_000).toISOString() });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    await waitFor(() => {
      expect(screen.getAllByText("Offline").length).toBeGreaterThanOrEqual(2);
    });

    // Fresh report arrives over WebSocket edge_status event -> recovers cleanly back to Online.
    const heard2 = new Date(Date.now()).toISOString();
    status = makeEdgeStatus({ online: true, last_seen: heard2, offline_since: null });
    act(() => {
      socket().emit({ type: "edge_status", data: { edge: "e1", event: "heartbeat" } });
    });
    await waitFor(() => {
      expect(screen.getAllByText("Online").length).toBeGreaterThanOrEqual(2);
    });
  });
});
