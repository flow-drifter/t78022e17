import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function edgeSettingsRoutes(policiesBody: Route["body"], extra: Route[] = []): Route[] {
  return [
    {
      method: "GET",
      path: "/edges",
      body: {
        items: [
          {
            id: "e1",
            name: "Home gateway",
            key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            status: {
              edge: "e1",
              online: true,
              last_seen: "2026-12-19T05:00:00Z",
              conditions: [],
              alert_after_s: 300,
              edge_version: "0.9.0",
            },
          },
        ],
        next_cursor: null,
      },
    },
    {
      method: "GET",
      path: "/edges/e1/status",
      body: {
        edge: "e1",
        name: "Home gateway",
        online: true,
        last_seen: "2026-12-19T05:00:00Z",
        conditions: [],
        alert_after_s: 300,
        release_state: { running: "0.9.0", offered: "0.9.0", next: "none" },
        requests: [],
        events: [],
      },
    },
    { method: "GET", path: "/unifi/controllers", body: [] },
    { method: "GET", path: "/unifi/status", body: { edges: [] } },
    { method: "GET", path: "/unifi/devices", body: [] },
    { method: "GET", path: "/unifi/writes", body: [] },
    { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/unifi/network-policies", body: policiesBody },
    ...extra,
  ];
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("gateway NAT cleanup dismissal guard (#1171)", () => {
  it("hides dismissal for Core-owned rules and requires confirmation for unproven and released rules", async () => {
    const dismissed = new Set<string>();
    const policies = [
      {
        edge: "e1",
        network: "lan",
        name: "Home LAN",
        policy: { network: "lan", destination: "off" },
        redirect: false,
        suspended: null,
        status: null,
        status_at: null,
        nat: [
          {
            state: "cleanup_pending",
            key: "lan:ipv4",
            generation: "g1",
            family: "ipv4",
            marker: "m-auto-remove",
            error: {
              code: "remove_pending",
              detail: "its network has no DNS profile any more: its edge removes it",
            },
          },
          {
            state: "cleanup_pending",
            key: "lan:ipv6",
            generation: "g1",
            family: "ipv6",
            marker: "m-auto-retry",
            error: {
              code: "unreachable",
              detail: "controller connection refused",
            },
          },
        ],
        generation: "g1",
        editable: true,
        off_only: false,
        reason: null,
      },
      {
        edge: "e1",
        network: "iot",
        name: "IoT VLAN",
        policy: { network: "iot", destination: "off" },
        redirect: false,
        suspended: null,
        status: null,
        status_at: null,
        nat: [
          {
            state: "cleanup_pending",
            key: "iot:ipv4",
            generation: "g0",
            family: "ipv4",
            marker: "m-unproven",
            rule_description: "PicketEdge:DNS:IoT:IPv4",
            error: {
              code: "unproven",
              detail: "created under another controller connection and not found on this one",
            },
          },
        ],
        generation: "g1",
        editable: true,
        off_only: false,
        reason: null,
      },
      {
        edge: "e1",
        network: "guest",
        name: "Guest",
        policy: { network: "guest", destination: "off" },
        redirect: false,
        suspended: null,
        status: null,
        status_at: null,
        nat: [
          {
            state: "cleanup_pending",
            key: "guest:ipv6",
            generation: "g1",
            family: "ipv6",
            marker: "m-released",
            rule_description: "PicketEdge:DNS:Guest:IPv6",
            error: {
              code: "released",
              detail: "changed outside Picket: Picket no longer changes or removes it",
            },
          },
        ],
        generation: "g1",
        editable: true,
        off_only: false,
        reason: null,
      },
    ];

    const api = mockApi(
      edgeSettingsRoutes(
        () =>
          policies.map((p) => ({
            ...p,
            nat: p.nat.filter((n) => !dismissed.has(n.marker)),
          })),
        [
          {
            method: "DELETE",
            path: /^\/unifi\/network-policies\/cleanup\/([^/]+)$/,
            status: 204,
            body: (c: Call) => {
              const marker = decodeURIComponent(c.path.split("/").pop() ?? "");
              dismissed.add(marker);
              return undefined;
            },
          },
        ],
      ),
    );

    renderLive("/unifi-devices/e1/settings");
    const heading = await screen.findByRole("heading", { name: "Pending NAT cleanup" });
    const cleanupSection = heading.closest("section");
    expect(cleanupSection).not.toBeNull();

    const cards = Array.from(cleanupSection!.querySelectorAll<HTMLElement>(".live-card"));
    expect(cards).toHaveLength(4);

    // Core-owned automatic cleanup items (remove_pending & controller retry error): no Dismiss button.
    const autoRemoveCard = cards.find((c) => c.textContent.includes("Home LAN") && c.textContent.includes("IPV4"));
    const autoRetryCard = cards.find((c) => c.textContent.includes("Home LAN") && c.textContent.includes("IPV6"));
    expect(autoRemoveCard).toBeDefined();
    expect(autoRetryCard).toBeDefined();
    for (const card of [autoRemoveCard!, autoRetryCard!]) {
      expect(within(card).getByText("Removing automatically")).toBeInTheDocument();
      expect(within(card).getByText(/Picket still owns this rule and will remove it automatically/i)).toBeInTheDocument();
      expect(within(card).queryByRole("button", { name: /dismiss/i })).not.toBeInTheDocument();
      expect(within(card).getByRole("link", { name: "Home LAN" })).toHaveAttribute("href", "/networks/lan");
    }
    expect(within(autoRemoveCard!).getByText(/its edge removes it/i)).toBeInTheDocument();
    expect(within(autoRetryCard!).getByText(/controller connection refused/i)).toBeInTheDocument();

    // Eligible manual cleanup items (unproven & released): badge + confirmation dialog.
    const unprovenCard = cards.find((c) => c.textContent.includes("IoT VLAN"));
    const releasedCard = cards.find((c) => c.textContent.includes("Guest"));
    expect(unprovenCard).toBeDefined();
    expect(releasedCard).toBeDefined();
    expect(within(unprovenCard!).getByText("Manual cleanup")).toBeInTheDocument();
    expect(within(unprovenCard!).getByRole("link", { name: "IoT VLAN" })).toHaveAttribute("href", "/networks/iot");
    expect(within(releasedCard!).getByText("Manual cleanup")).toBeInTheDocument();
    expect(within(releasedCard!).getByRole("link", { name: "Guest" })).toHaveAttribute("href", "/networks/guest");

    // Clicking trigger opens confirmation dialog without sending DELETE.
    fireEvent.click(within(unprovenCard!).getByRole("button", { name: "Dismiss cleanup record" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Dismiss NAT cleanup record?")).toBeInTheDocument();
    expect(within(dialog).getByText(/in UniFi if it is still present/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/PicketEdge:DNS:IoT:IPv4/)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "DELETE")).toHaveLength(0);

    // Cancel sends nothing and closes the dialog.
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(api.calls.filter((c) => c.method === "DELETE")).toHaveLength(0);

    // Confirm sends DELETE once for the unproven marker.
    fireEvent.click(within(unprovenCard!).getByRole("button", { name: "Dismiss cleanup record" }));
    const confirmDialog = await screen.findByRole("dialog");
    fireEvent.click(within(confirmDialog).getByRole("button", { name: "Dismiss record" }));
    await waitFor(() =>
      expect(
        api.calls.filter((c) => c.method === "DELETE" && c.path === "/unifi/network-policies/cleanup/m-unproven"),
      ).toHaveLength(1),
    );
    await waitFor(() => expect(screen.queryByText("IoT VLAN")).not.toBeInTheDocument());

    // Confirm also works for the released marker.
    const remainingReleasedCard = Array.from(cleanupSection!.querySelectorAll<HTMLElement>(".live-card")).find((c) =>
      c.textContent.includes("Guest"),
    );
    expect(remainingReleasedCard).toBeDefined();
    fireEvent.click(within(remainingReleasedCard!).getByRole("button", { name: "Dismiss cleanup record" }));
    const releasedDialog = await screen.findByRole("dialog");
    fireEvent.click(within(releasedDialog).getByRole("button", { name: "Dismiss record" }));
    await waitFor(() =>
      expect(
        api.calls.filter((c) => c.method === "DELETE" && c.path === "/unifi/network-policies/cleanup/m-released"),
      ).toHaveLength(1),
    );
    await waitFor(() => expect(screen.queryByText("Guest")).not.toBeInTheDocument());
  });

  it("displays ownership-change error on 409 still_owned and refreshes state to automatic removal", async () => {
    let ownedAgain = false;

    const api = mockApi(
      edgeSettingsRoutes(
        () => [
          {
            edge: "e1",
            network: "lan",
            name: "Home LAN",
            policy: { network: "lan", destination: "off" },
            redirect: false,
            suspended: null,
            status: null,
            status_at: null,
            nat: [
              {
                state: "cleanup_pending",
                key: "lan:ipv4",
                generation: "g1",
                family: "ipv4",
                marker: "m-race",
                error: ownedAgain
                  ? {
                      code: "remove_pending",
                      detail: "its network has no DNS profile any more: its edge removes it",
                    }
                  : {
                      code: "unproven",
                      detail: "ownership has not been verified on the current controller",
                    },
              },
            ],
            generation: "g1",
            editable: true,
            off_only: false,
            reason: null,
          },
        ],
        [
          {
            method: "DELETE",
            path: "/unifi/network-policies/cleanup/m-race",
            refuses: true,
            body: () => {
              ownedAgain = true;
              return reply(409, {
                error: {
                  code: "still_owned",
                  message: "Picket proves this rule its own under the controller in force",
                },
              });
            },
          },
        ],
      ),
    );

    renderLive("/unifi-devices/e1/settings");
    const trigger = await screen.findByRole("button", { name: "Dismiss cleanup record" });
    fireEvent.click(trigger);

    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Dismiss record" }));

    expect(
      await within(dialog).findByText(
        /Picket now owns this rule again under the current controller and will remove it automatically/i,
      ),
    ).toBeInTheDocument();
    expect(
      api.calls.filter((c) => c.method === "DELETE" && c.path === "/unifi/network-policies/cleanup/m-race"),
    ).toHaveLength(1);

    // Closing the dialog reveals the refreshed automatic-removal status without a Dismiss button.
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(await screen.findByText("Removing automatically")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Dismiss cleanup record" })).not.toBeInTheDocument();
  });
});

describe("alert inspector network navigation (#1174)", () => {
  function baseAlertRoutes(alert: Record<string, unknown>, networks: Record<string, unknown>[] = []): Route[] {
    return [
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            { id: "e1", name: "Home gateway" },
            { id: "e2", name: "Office gateway" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/unifi/networks", body: networks },
      {
        method: "GET",
        path: `/alerts/${String(alert.id)}`,
        body: {
          alert,
          history: [{ at: "2026-12-19T05:01:00Z", change: "raised", detail: null }],
          history_dropped: 0,
        },
      },
    ];
  }

  const sharedInventory = [
    { edge: "e1", generation: "g1", id: "lan", name: "Home LAN", enabled: true, vlan: 1, subnets: [], bindings: [] },
    { edge: "e2", generation: "g2", id: "lan", name: "Office LAN", enabled: true, vlan: 1, subnets: [], bindings: [] },
    { edge: "e1", generation: "g1", id: "iot", name: "IoT VLAN", enabled: true, vlan: 20, subnets: [], bindings: [] },
  ];

  function makeAlert(fields: Record<string, unknown>) {
    return {
      type: "operational",
      area: "health",
      severity: "warning",
      edge: "e1",
      first_seen: "2026-12-19T05:01:00Z",
      last_seen: "2026-12-19T05:01:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      ...fields,
    };
  }

  it("links dns_redirect_exposure and dns_redirect_repaired to distinct gateway:network routes for identical IDs", async () => {
    mockApi(
      baseAlertRoutes(
        makeAlert({
          id: 501,
          kind: "dns_redirect_exposure",
          dedupe_key: "dns_redirect_exposure:e1:lan:ipv4:2026-12-19T05:00:00Z",
          title: "Home gateway · DNS protection interrupted (IPV4)",
          type: "security",
          details: {
            family: "ipv4",
            network: "lan",
            rule: "PicketEdge:DNS:Home:IPv4",
            detected_at: "2026-12-19T05:00:00Z",
            unprotected_from: "2026-12-19T05:00:00Z",
            protected_at: "2026-12-19T05:01:00Z",
            uninterrupted_protection: false,
            steps: ["Detected missing rule"],
          },
        }),
        sharedInventory,
      ),
    );

    const first = renderLive("/alerts/501");
    const homeLink = await screen.findByRole("link", { name: /Home LAN.*Network/i });
    expect(homeLink).toHaveAttribute("href", "/networks/lan");
    expect(screen.queryByRole("link", { name: /Office LAN/i })).not.toBeInTheDocument();
    first.unmount();

    mockApi(
      baseAlertRoutes(
        makeAlert({
          id: 502,
          kind: "dns_redirect_repaired",
          dedupe_key: "dns_redirect_repaired:e2:lan:ipv6:2026-12-19T05:00:00Z",
          title: "Office gateway · IPV6 DNS redirect restored",
          severity: "info",
          edge: "e2",
          state: "resolved",
          details: {
            family: "ipv6",
            network: "lan",
            rule: "PicketEdge:DNS:Office:IPv6",
            detected_at: "2026-12-19T05:00:00Z",
            verified_at: "2026-12-19T05:01:00Z",
            uninterrupted_protection: true,
            steps: ["Recreated IPv6 DNAT redirect rule"],
          },
        }),
        sharedInventory,
      ),
    );

    renderLive("/alerts/502");
    const officeLink = await screen.findByRole("link", { name: /Office LAN.*Network/i });
    expect(officeLink).toHaveAttribute("href", "/networks/lan");
    expect(screen.queryByRole("link", { name: /Home LAN/i })).not.toBeInTheDocument();
  });

  it("shows network, family, reason, and network link on network_cleanup_failed alerts", async () => {
    mockApi(
      baseAlertRoutes(
        makeAlert({
          id: 503,
          kind: "network_cleanup_failed",
          dedupe_key: "network_cleanup_failed:e1:iot:ipv6",
          title: "Home gateway couldn't remove an obsolete IPV6 DNS redirect",
          details: {
            edge: "e1",
            network: "iot",
            family: "ipv6",
            reason: "controller returned 403 forbidden",
            steps: ["Verify UniFi controller write permissions for Home gateway."],
          },
        }),
        sharedInventory,
      ),
    );

    renderLive("/alerts/503");
    const cleanupHeading = await screen.findByRole("heading", { name: "Network cleanup" });
    const cleanupSection = cleanupHeading.closest("section");
    expect(cleanupSection).not.toBeNull();
    expect(within(cleanupSection!).getByText("controller returned 403 forbidden")).toBeInTheDocument();
    expect(within(cleanupSection!).getByText("IPv6")).toBeInTheDocument();
    expect(await within(cleanupSection!).findByText("IoT VLAN")).toBeInTheDocument();

    const networkLink = await screen.findByRole("link", { name: /IoT VLAN.*Network/i });
    expect(networkLink).toHaveAttribute("href", "/networks/iot");
  });

  it("links edge_redirect_missing alerts with details.network and falls back cleanly when network is absent from inventory", async () => {
    const api1 = mockApi(
      baseAlertRoutes(
        makeAlert({
          id: 504,
          kind: "edge_redirect_missing",
          dedupe_key: "edge_redirect_missing:e1:ipv4",
          title: "Home gateway: ipv4 DNS protection unverified after redirect gap",
          severity: "critical",
          details: {
            edge: "e1",
            network: "lan",
            family: "ipv4",
            rule: "PicketEdge:DNS:Home:IPv4",
          },
        }),
        sharedInventory,
      ),
    );

    const first = renderLive("/alerts/504");
    const lanLink = await screen.findByRole("link", { name: /Home LAN.*Network/i });
    expect(lanLink).toHaveAttribute("href", "/networks/lan");
    expect(api1.calls.filter((c) => c.path === "/unifi/networks").every((c) => !c.query.has("edge"))).toBe(true);
    first.unmount();

    // Fallback when network is missing from inventory (e.g. deleted edge or removed network).
    const api2 = mockApi(
      baseAlertRoutes(
        makeAlert({
          id: 505,
          kind: "network_cleanup_failed",
          dedupe_key: "network_cleanup_failed:e-gone:net-removed:ipv4",
          title: "Old gateway couldn't remove an obsolete IPV4 DNS redirect",
          edge: "e-gone",
          details: {
            edge: "e-gone",
            network: "net-removed",
            family: "ipv4",
            reason: "edge removed before cleanup completed",
          },
        }),
        [],
      ),
    );

    renderLive("/alerts/505");
    const fallbackLink = await screen.findByRole("link", { name: /net-removed.*Network/i });
    expect(fallbackLink).toHaveAttribute("href", "/networks/net-removed");
    expect(api2.calls.filter((c) => c.path === "/unifi/networks").every((c) => !c.query.has("edge"))).toBe(true);

    // Clicking the fallback link navigates to the composite network route.
    fireEvent.click(fallbackLink);
    await waitFor(() => expect(window.location.pathname).toBe("/networks/net-removed"));
  });

  it("does not query UniFi networks or render a Network link for alerts without details.network", async () => {
    const api = mockApi(
      baseAlertRoutes(
        makeAlert({
          id: 506,
          kind: "guard_missing",
          dedupe_key: "guard_missing:e1",
          title: "Picket Guard is not installed on Home gateway",
          details: {},
        }),
        sharedInventory,
      ),
    );

    renderLive("/alerts/506");
    expect(await screen.findByText(/Picket Guard installation was confirmed absent/i)).toBeInTheDocument();
    const relatedSection = screen.getByRole("heading", { name: "Related" }).closest("section");
    expect(relatedSection).not.toBeNull();
    expect(within(relatedSection!).getByRole("link", { name: /Home gateway.*Gateway/i })).toHaveAttribute(
      "href",
      "/unifi-devices/e1",
    );
    expect(within(relatedSection!).queryByRole("link", { name: /Network/i })).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.path === "/unifi/networks")).toBe(false);
  });
});

describe("lookup alerts, recovery actions, and provider attribution (#1189)", () => {
  function lookupAlert(overrides: Record<string, unknown>) {
    return {
      id: 601,
      type: "health",
      severity: "warning",
      area: "health",
      kind: "lookup_self_test_failed",
      dedupe_key: "lookup_self_test_failed:prov-live",
      title: "Lookup self-test failed",
      first_seen: "2026-12-19T05:00:00Z",
      last_seen: "2026-12-19T05:01:00Z",
      count: 2,
      state: "open",
      edge: null,
      details: {},
      ...overrides,
    };
  }

  function alertDetailRoute(alert: Record<string, unknown>, extra: Route[] = []): Route[] {
    return [
      { method: "GET", path: "/alerts", pure: true, body: { items: [alert], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        pure: true,
        body: {
          items: [
            { id: "e1", name: "Home gateway" },
            { id: "e2", name: "Branch gateway" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: `/alerts/${String(alert.id)}`,
        pure: true,
        body: {
          alert,
          history: [{ at: "2026-12-19T05:01:00Z", change: "raised", detail: null }],
          history_dropped: 0,
          device_context: null,
          device_id: null,
        },
      },
      ...extra,
    ];
  }

  it("renders lookup_self_test_failed with confirmed flush when offered (including resolved alerts), unavailable flush on deleted/no-offer alerts, and separated live status", async () => {
    let flushCalls = 0;
    const providers = [
      { id: "prov-live", name: "Quad9 Intel", module: "http_json", category: "security", config: {} },
    ];
    const liveStatus = {
      provider: "prov-live",
      module: "http_json",
      cache_generation: "gen-1",
      state: "active",
      retry_at: null,
      breaker: "closed",
      paused_until: null,
      calls: 12,
      errors: 0,
      timeouts: 0,
      rejected: 0,
      refused: 0,
      auth_errors: 0,
      cache_hits: 10,
      cache_misses: 2,
      error_rate: 0,
      latency_ms: null,
      queue: 0,
      queue_by_reason: {},
      verdicts: 5,
      tombstones: 0,
      blocks: 1,
      verdict_set: null,
      last_self_test: { at: "2026-12-19T05:10:00Z", result: "pass", why: "recovered" },
      self_test: { name: "bad.example", expect: "block", cron: "0 */6 * * *" },
      open_alert_id: 601,
      open_alerts: [],
      flush_state: "confirmed",
      flush_history: [],
      limits: { max_inflight: 64, rps: 50, burst: 300 },
      instances: [],
    };

    // 1. Open alert WITH details.flush and existing provider -> shows alert-time details, live status, and confirmed flush.
    const activeFlushAlert = lookupAlert({
      id: 601,
      details: {
        provider: "prov-live",
        provider_name: "Quad9 Intel",
        name: "bad.example",
        expect: "block",
        result: "fail",
        verdict: "clean",
        reason: "score below threshold",
        why: "expected block, got clean",
        detail: "upstream returned\u0007unexpected score",
        flush: { action: "lookup-providers/prov-live/flush", label: "Flush cached verdicts" },
      },
    });
    mockApi(
      alertDetailRoute(activeFlushAlert, [
        { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
        { method: "GET", path: "/lookup-providers/prov-live/status", pure: true, body: liveStatus },
        {
          method: "POST",
          path: "/lookup-providers/prov-live/flush",
          body: () => {
            flushCalls += 1;
            return {
              provider: "prov-live",
              cache_generation: "gen-2",
              confirmed: false,
              pending_edges: ["e1"],
            };
          },
        },
      ]),
    );

    const view1 = renderLive("/alerts/601");
    expect(await screen.findByRole("heading", { name: /Self-test failure \(recorded when alert fired\)/i })).toBeInTheDocument();
    expect(screen.getByText("expected block, got clean")).toBeInTheDocument();
    expect(screen.getByText(/upstream returned.*unexpected score/)).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Current live self-test status" })).toBeInTheDocument();
    expect(screen.getByText("recovered")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Quad9 Intel.*Lookup provider/i })).toHaveAttribute("href", "/lookup-providers/prov-live");

    // Flush requires confirmation dialog before POSTing.
    fireEvent.click(screen.getByRole("button", { name: "Flush cached verdicts" }));
    expect(flushCalls).toBe(0);
    const dialog = await screen.findByRole("dialog", { name: /Flush cached verdicts for Quad9 Intel/i });
    fireEvent.click(within(dialog).getByRole("button", { name: "Flush cached verdicts" }));
    expect(await screen.findByText("Cache flush requested")).toBeInTheDocument();
    expect(screen.getByText(/waiting on Home gateway/i)).toBeInTheDocument();
    expect(flushCalls).toBe(1);
    view1.unmount();

    // 2. Open alert WITHOUT details.flush (call error, not stale cache) explains flush was not offered.
    const noFlushAlert = lookupAlert({
      id: 602,
      details: {
        provider: "prov-live",
        name: "bad.example",
        expect: "block",
        result: "error",
        why: "upstream timeout",
      },
    });
    mockApi(
      alertDetailRoute(noFlushAlert, [
        { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
        { method: "GET", path: "/lookup-providers/prov-live/status", pure: true, body: liveStatus },
      ]),
    );
    const view2 = renderLive("/alerts/602");
    expect(await screen.findByText(/Core did not offer a cached-verdict flush/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Flush cached verdicts" })).not.toBeInTheDocument();
    view2.unmount();

    // 3. Resolved alert still offers confirmed flush when Core retains details.flush and the provider exists.
    const resolvedAlert = lookupAlert({
      id: 603,
      state: "resolved",
      details: {
        provider: "prov-live",
        name: "bad.example",
        expect: "block",
        result: "fail",
        flush: { action: "lookup-providers/prov-live/flush", label: "Flush cached verdicts" },
      },
    });
    const apiResolved = mockApi(
      alertDetailRoute(resolvedAlert, [
        { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
        { method: "GET", path: "/lookup-providers/prov-live/status", pure: true, body: liveStatus },
        {
          method: "POST",
          path: "/lookup-providers/prov-live/flush",
          body: { provider: "prov-live", cache_generation: "gen-3", confirmed: true, pending_edges: [] },
        },
      ]),
    );
    const view3 = renderLive("/alerts/603");
    expect(await screen.findByRole("link", { name: /Quad9 Intel.*Lookup provider/i })).toHaveAttribute(
      "href",
      "/lookup-providers/prov-live",
    );
    const resolvedFlushBtn = screen.getByRole("button", { name: "Flush cached verdicts" });
    expect(resolvedFlushBtn).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(resolvedFlushBtn);
    const resolvedDialog = await screen.findByRole("dialog");
    fireEvent.click(within(resolvedDialog).getByRole("button", { name: "Flush cached verdicts" }));
    await waitFor(() =>
      expect(apiResolved.calls.filter((c) => c.method === "POST" && c.path === "/lookup-providers/prov-live/flush")).toHaveLength(1),
    );
    view3.unmount();

    // 4. Deleted provider disables flush, shows safe deleted notice, and skips guaranteed-404 /status fetch.
    const deletedAlert = lookupAlert({
      id: 604,
      details: {
        provider: "prov-gone",
        provider_name: "Old Intel",
        name: "bad.example",
        expect: "block",
        result: "fail",
        flush: { action: "lookup-providers/prov-gone/flush", label: "Flush cached verdicts" },
      },
    });
    const apiDeleted = mockApi(
      alertDetailRoute(deletedAlert, [
        { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
      ]),
    );
    const view4 = renderLive("/alerts/604");
    expect(await screen.findByText("Lookup provider deleted")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Old Intel/i })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Flush cached verdicts" })).toHaveAttribute("aria-disabled", "true");
    expect(apiDeleted.calls.some((c) => c.path === "/lookup-providers/prov-gone/status")).toBe(false);
    view4.unmount();
  });

  it("renders lookup_provider_auth_failed and lookup_provider_down with refused senders, gateway names, separated live sender status, and missing-details fallback", async () => {
    const providers = [
      { id: "prov-http", name: "Threat API", module: "http_json", category: "security", config: {} },
    ];
    const statusBody = {
      provider: "prov-http",
      module: "http_json",
      cache_generation: "gen-1",
      state: "invalid_credentials",
      retry_at: "2026-12-19T06:00:00Z",
      breaker: "closed",
      paused_until: null,
      calls: 10,
      errors: 3,
      timeouts: 0,
      rejected: 0,
      refused: 1,
      auth_errors: 3,
      cache_hits: 0,
      cache_misses: 10,
      error_rate: 0.3,
      latency_ms: null,
      queue: 0,
      queue_by_reason: {},
      verdicts: 0,
      tombstones: 0,
      blocks: 0,
      verdict_set: null,
      last_self_test: null,
      self_test: null,
      open_alert_id: 610,
      open_alerts: [],
      flush_state: "confirmed",
      flush_history: [],
      limits: { max_inflight: 64, rps: 50, burst: 300 },
      instances: [
        {
          where: "core",
          online: true,
          state: "invalid_credentials",
          breaker_open: false,
          flush_state: "confirmed",
          calls: 10,
          errors: 3,
          timeouts: 0,
          rejected: 0,
          refused: 0,
          auth_errors: 3,
          paused: 0,
          cache_hits: 0,
          cache_misses: 10,
          set_hits: 0,
          in_flight: 0,
          cache_generation: "gen-1",
          reported_at: "2026-12-19T05:05:00Z",
          retry_at: null,
        },
        {
          where: "e2",
          online: true,
          state: "active",
          breaker_open: false,
          flush_state: "confirmed",
          calls: 4,
          errors: 0,
          timeouts: 0,
          rejected: 0,
          refused: 0,
          auth_errors: 0,
          paused: 0,
          cache_hits: 4,
          cache_misses: 0,
          set_hits: 0,
          in_flight: 0,
          cache_generation: "gen-1",
          reported_at: "2026-12-19T05:05:00Z",
          retry_at: null,
        },
      ],
    };

    // 1. lookup_provider_auth_failed
    const authAlert = lookupAlert({
      id: 610,
      kind: "lookup_provider_auth_failed",
      dedupe_key: "lookup_provider_auth_failed:prov-http",
      title: "Threat API authentication failed",
      details: {
        provider: "prov-http",
        failed_on_core: true,
        failed_on_edges: ["e1", "e2"],
        retry_at: "2026-12-19T06:00:00Z",
      },
    });
    mockApi(
      alertDetailRoute(authAlert, [
        { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
        { method: "GET", path: "/lookup-providers/prov-http/status", pure: true, body: statusBody },
      ]),
    );
    const v1 = renderLive("/alerts/610");
    expect(await screen.findByRole("heading", { name: /Authentication failure \(recorded when alert fired\)/i })).toBeInTheDocument();
    expect(screen.getByText("Home gateway, Branch gateway")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Current live sender status" })).toBeInTheDocument();
    expect(screen.getByText(/3 auth errors/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Threat API.*Lookup provider/i })).toHaveAttribute("href", "/lookup-providers/prov-http");
    v1.unmount();

    // 2. lookup_provider_down with refused_on_core and refused_on_edges
    const downAlert = lookupAlert({
      id: 611,
      kind: "lookup_provider_down",
      dedupe_key: "lookup_provider_down:prov-http",
      title: "Threat API refusing requests",
      details: {
        provider: "prov-http",
        breaker_open_on_core: false,
        breaker_open_on_edges: [],
        paused_on_core: false,
        paused_on_edges: ["e1"],
        refused_on_core: true,
        refused_on_edges: ["e2"],
        paused_until: "2026-12-19T05:30:00Z",
        retry_at: "2026-12-19T06:00:00Z",
        plugin_error: "it ended with\u202e exit code 1",
      },
    });
    mockApi(
      alertDetailRoute(downAlert, [
        { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
        { method: "GET", path: "/lookup-providers/prov-http/status", pure: true, body: statusBody },
      ]),
    );
    const v2 = renderLive("/alerts/611");
    expect(await screen.findByRole("heading", { name: /Lookup provider outage \(recorded when alert fired\)/i })).toBeInTheDocument();
    expect(screen.getByText("Refusing requests")).toBeInTheDocument();
    expect(screen.getByText("Gateways refusing requests").nextElementSibling).toHaveTextContent("Branch gateway");
    expect(screen.getByText("Paused gateways").nextElementSibling).toHaveTextContent("Home gateway");
    expect(screen.getByText("Plugin error").nextElementSibling).toHaveTextContent(String.raw`it ended with\u{202e} exit code 1`);
    expect(await screen.findByRole("heading", { name: "Current live sender status" })).toBeInTheDocument();
    v2.unmount();

    // 3. Missing details on auth_failed renders gracefully without crashing.
    const bareAuth = lookupAlert({
      id: 612,
      kind: "lookup_provider_auth_failed",
      dedupe_key: "lookup_provider_auth_failed:none",
      title: "Auth failure",
      details: {},
    });
    mockApi(alertDetailRoute(bareAuth));
    const v3 = renderLive("/alerts/612");
    expect(await screen.findByText(/No structured authentication details were recorded/i)).toBeInTheDocument();
    v3.unmount();
  });

  it("renders provider attribution for category_blocked/category_answered and evidence lookup links, while leaving feed-based alerts untouched", async () => {
    const providers = [
      { id: "prov-a", name: "Provider Alpha", module: "http_json", category: "security", config: {} },
    ];

    // 1. Multi-provider category_blocked (1 live provider, 1 deleted provider) + Recorded evidence lookup details/links.
    const multiBlocked = lookupAlert({
      id: 620,
      type: "security",
      area: "traffic",
      kind: "category_blocked",
      dedupe_key: "category_blocked:phish.example",
      title: "Blocked phish.example",
      edge: "e1",
      details: {
        name: "phish.example",
        domain: "phish.example",
        edge: "e1",
        profile: "home",
        providers: [
          {
            provider: "prov-a",
            category: "security",
            score: 9.5,
            reason: "$.score >= 7",
            detail: { tag: "phishing" },
            cached: false,
          },
          {
            provider: "prov-deleted",
            category: "security",
            score: 8.0,
            reason: "malicious",
            detail: null,
            cached: true,
          },
        ],
      },
    });
    const evidenceCopy = {
      id: "2026121905:e1:b1:1",
      ts: "2026-12-19T05:00:00Z",
      edge: "e1",
      listener: "lan",
      proto: "udp",
      source_addr: "192.0.2.5",
      device: null,
      device_id: null,
      profile: "home",
      qname: "phish.example",
      qtype: "A",
      rcode: "NXDOMAIN",
      decision: "block",
      reason: { step: 4, kind: "lookup", provider: "prov-a", stage: "query" },
      answers: [],
      cname: [],
      targets: [],
      tc: false,
      do: false,
      truncated: false,
      answer_missing: false,
      incomplete: false,
      cold_unchecked: [],
      versions: {},
      lookups: [
        {
          provider: "prov-a",
          verdict: "block",
          score: 9.5,
          reason: "$.score >= 7",
          detail: { tag: "phishing" },
          cached: false,
          gen: "g1",
          ms: 18,
          timed_out: false,
          retry: false,
          rejected: false,
          obtained_at: "2026-12-19T05:00:00Z",
        },
        {
          provider: "prov-deleted",
          verdict: "timeout",
          score: null,
          reason: null,
          detail: null,
          cached: false,
          gen: "g1",
          ms: 250,
          timed_out: true,
          retry: true,
          rejected: null,
          obtained_at: null,
        },
      ],
    };
    const evidenceView = {
      items: [evidenceCopy],
      answers: [],
      next_cursor: null,
      total: 1,
      examples: [],
      counts: { name: { "phish.example": 1 } },
      incomplete: false,
      rule: { domain: "phish.example" },
    };

    mockApi(
      alertDetailRoute(multiBlocked, [
        { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
        { method: "GET", path: "/alerts/620/evidence", pure: true, body: evidenceView },
        {
          method: "GET",
          path: "/alerts/620/evidence/2026121905%3Ae1%3Ab1%3A1",
          pure: true,
          body: { item: evidenceCopy, answers: [] },
        },
        {
          method: "GET",
          path: "/alerts/620/evidence/2026121905:e1:b1:1",
          pure: true,
          body: { item: evidenceCopy, answers: [] },
        },
        { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
        { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
        { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      ]),
    );
    const v1 = renderLive("/alerts/620");
    expect(await screen.findByRole("heading", { name: "Lookup provider verdicts" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Provider Alpha.*Lookup provider/i })).toHaveAttribute("href", "/lookup-providers/prov-a");
    expect(screen.getByText("Live lookup")).toBeInTheDocument();
    expect(screen.getByText("Cached verdict")).toBeInTheDocument();
    expect(screen.getByText(/Deleted lookup provider \(prov-deleted\)/i)).toBeInTheDocument();

    // Open Recorded evidence tab -> click copy -> verifies linked deciding provider & rich lookup verdicts with deleted fallback.
    fireEvent.click(screen.getByRole("link", { name: "Recorded evidence" }));
    const evidencePanel = await screen.findByRole("tabpanel", { name: "Recorded evidence" });
    fireEvent.click(await within(evidencePanel).findByRole("link", { name: /phish\[\.\]example/i }));
    expect(await within(evidencePanel).findByText("Lookup verdicts (2)")).toBeInTheDocument();
    const alphaEvidenceLinks = within(evidencePanel).getAllByRole("link", { name: "Provider Alpha" });
    expect(alphaEvidenceLinks.length).toBeGreaterThanOrEqual(2);
    expect(alphaEvidenceLinks[0]).toHaveAttribute("href", "/lookup-providers/prov-a");
    expect(within(evidencePanel).getByText(/score 9\.5/i)).toBeInTheDocument();
    expect(within(evidencePanel).getByText(/timed out, retry/i)).toBeInTheDocument();
    expect(within(evidencePanel).getByText(/prov-deleted/i)).toBeInTheDocument();
    expect(within(evidencePanel).getByText(/\(deleted provider\)/i)).toBeInTheDocument();
    expect(within(evidencePanel).queryByRole("link", { name: /prov-deleted/i })).not.toBeInTheDocument();
    v1.unmount();

    // 2. Provider-attributed category_answered shows attribution details and verified provider link.
    const answeredByProvider = lookupAlert({
      id: 621,
      type: "security",
      area: "traffic",
      kind: "category_answered",
      dedupe_key: "category_answered:late.example",
      title: "Answered late.example flagged by lookup provider",
      edge: "e1",
      details: {
        by: "provider",
        provider: "prov-a",
        provider_name: "Provider Alpha",
        name: "late.example",
        domain: "late.example",
        score: 8.8,
        reason: "after-answer block verdict",
        detail: "classified malicious",
        obtained_at: "2026-12-19T05:00:30Z",
        block_source: "after_answer",
        answers: 3,
        unrecorded_answers: 0,
        evidence_retained: true,
      },
    });
    mockApi(
      alertDetailRoute(answeredByProvider, [
        { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
      ]),
    );
    const v2 = renderLive("/alerts/621");
    expect(await screen.findByRole("heading", { name: "Lookup provider attribution" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Provider Alpha.*Lookup provider/i })).toHaveAttribute("href", "/lookup-providers/prov-a");
    expect(screen.getByText("after-answer block verdict")).toBeInTheDocument();
    expect(screen.getByText("Matching answers")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(screen.getByText("after_answer")).toBeInTheDocument();
    v2.unmount();

    // 3. Feed-based category_blocked alert makes zero /lookup-providers calls and shows no lookup attribution section.
    const feedBlocked = lookupAlert({
      id: 622,
      type: "security",
      area: "traffic",
      kind: "category_blocked",
      dedupe_key: "category_blocked:feed.example",
      title: "Blocked feed.example",
      edge: "e1",
      details: {
        name: "feed.example",
        domain: "feed.example",
        feeds: [{ feed: "hagezi", category: "security" }],
      },
    });
    const apiFeed = mockApi(alertDetailRoute(feedBlocked));
    const v3 = renderLive("/alerts/622");
    expect(await screen.findByRole("heading", { name: "Security finding" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Lookup provider verdicts" })).not.toBeInTheDocument();
    expect(apiFeed.calls.some((c) => c.path === "/lookup-providers")).toBe(false);
    v3.unmount();
  });
});
