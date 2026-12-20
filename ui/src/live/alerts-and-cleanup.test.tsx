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
        policy: { network: "lan", ipv6: "reject", destination: "off" },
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
        policy: { network: "iot", ipv6: "reject", destination: "off" },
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
        policy: { network: "guest", ipv6: "reject", destination: "off" },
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

    renderLive("/unifi/e1/settings");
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
      expect(within(card).getByRole("link", { name: "Home LAN" })).toHaveAttribute("href", "/networks/e1%3Alan");
    }
    expect(within(autoRemoveCard!).getByText(/its edge removes it/i)).toBeInTheDocument();
    expect(within(autoRetryCard!).getByText(/controller connection refused/i)).toBeInTheDocument();

    // Eligible manual cleanup items (unproven & released): badge + confirmation dialog.
    const unprovenCard = cards.find((c) => c.textContent.includes("IoT VLAN"));
    const releasedCard = cards.find((c) => c.textContent.includes("Guest"));
    expect(unprovenCard).toBeDefined();
    expect(releasedCard).toBeDefined();
    expect(within(unprovenCard!).getByText("Manual cleanup")).toBeInTheDocument();
    expect(within(unprovenCard!).getByRole("link", { name: "IoT VLAN" })).toHaveAttribute("href", "/networks/e1%3Aiot");
    expect(within(releasedCard!).getByText("Manual cleanup")).toBeInTheDocument();
    expect(within(releasedCard!).getByRole("link", { name: "Guest" })).toHaveAttribute("href", "/networks/e1%3Aguest");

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
            policy: { network: "lan", ipv6: "reject", destination: "off" },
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

    renderLive("/unifi/e1/settings");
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

  it("links dns_redirect_exposure and dns_redirect_repaired to distinct gateway:network routes for identical IDs", async () => {
    mockApi(
      baseAlertRoutes(
        {
          id: 501,
          kind: "dns_redirect_exposure",
          dedupe_key: "dns_redirect_exposure:e1:lan:ipv4:2026-12-19T05:00:00Z",
          title: "Home gateway · DNS protection interrupted (IPV4)",
          type: "security",
          area: "health",
          severity: "warning",
          edge: "e1",
          first_seen: "2026-12-19T05:01:00Z",
          last_seen: "2026-12-19T05:01:00Z",
          count: 1,
          state: "open",
          resolved_by_hand: false,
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
        },
        sharedInventory,
      ),
    );

    const first = renderLive("/alerts/501");
    const homeLink = await screen.findByRole("link", { name: /Home LAN.*Network/i });
    expect(homeLink).toHaveAttribute("href", "/networks/e1%3Alan");
    expect(screen.queryByRole("link", { name: /Office LAN/i })).not.toBeInTheDocument();
    first.unmount();

    mockApi(
      baseAlertRoutes(
        {
          id: 502,
          kind: "dns_redirect_repaired",
          dedupe_key: "dns_redirect_repaired:e2:lan:ipv6:2026-12-19T05:00:00Z",
          title: "Office gateway · IPV6 DNS redirect restored",
          type: "operational",
          area: "health",
          severity: "info",
          edge: "e2",
          first_seen: "2026-12-19T05:01:00Z",
          last_seen: "2026-12-19T05:01:00Z",
          count: 1,
          state: "resolved",
          resolved_by_hand: false,
          details: {
            family: "ipv6",
            network: "lan",
            rule: "PicketEdge:DNS:Office:IPv6",
            detected_at: "2026-12-19T05:00:00Z",
            verified_at: "2026-12-19T05:01:00Z",
            uninterrupted_protection: true,
            steps: ["Recreated IPv6 DNAT redirect rule"],
          },
        },
        sharedInventory,
      ),
    );

    renderLive("/alerts/502");
    const officeLink = await screen.findByRole("link", { name: /Office LAN.*Network/i });
    expect(officeLink).toHaveAttribute("href", "/networks/e2%3Alan");
    expect(screen.queryByRole("link", { name: /Home LAN/i })).not.toBeInTheDocument();
  });

  it("shows network, family, reason, and network link on network_cleanup_failed alerts", async () => {
    mockApi(
      baseAlertRoutes(
        {
          id: 503,
          kind: "network_cleanup_failed",
          dedupe_key: "network_cleanup_failed:e1:iot:ipv6",
          title: "Home gateway couldn't remove an obsolete IPV6 DNS redirect",
          type: "operational",
          area: "health",
          severity: "warning",
          edge: "e1",
          first_seen: "2026-12-19T05:01:00Z",
          last_seen: "2026-12-19T05:01:00Z",
          count: 1,
          state: "open",
          resolved_by_hand: false,
          details: {
            edge: "e1",
            network: "iot",
            family: "ipv6",
            reason: "controller returned 403 forbidden",
            steps: ["Verify UniFi controller write permissions for Home gateway."],
          },
        },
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
    expect(networkLink).toHaveAttribute("href", "/networks/e1%3Aiot");
  });

  it("links edge_redirect_missing alerts with details.network and falls back cleanly when network is absent from inventory", async () => {
    const api1 = mockApi(
      baseAlertRoutes(
        {
          id: 504,
          kind: "edge_redirect_missing",
          dedupe_key: "edge_redirect_missing:e1:ipv4",
          title: "Home gateway: ipv4 DNS protection unverified after redirect gap",
          type: "operational",
          area: "health",
          severity: "critical",
          edge: "e1",
          first_seen: "2026-12-19T05:01:00Z",
          last_seen: "2026-12-19T05:01:00Z",
          count: 1,
          state: "open",
          resolved_by_hand: false,
          details: {
            edge: "e1",
            network: "lan",
            family: "ipv4",
            rule: "PicketEdge:DNS:Home:IPv4",
          },
        },
        sharedInventory,
      ),
    );

    const first = renderLive("/alerts/504");
    const lanLink = await screen.findByRole("link", { name: /Home LAN.*Network/i });
    expect(lanLink).toHaveAttribute("href", "/networks/e1%3Alan");
    expect(api1.calls.filter((c) => c.path === "/unifi/networks").every((c) => !c.query.has("edge"))).toBe(true);
    first.unmount();

    // Fallback when network is missing from inventory (e.g. deleted edge or removed network).
    const api2 = mockApi(
      baseAlertRoutes(
        {
          id: 505,
          kind: "network_cleanup_failed",
          dedupe_key: "network_cleanup_failed:e-gone:net-removed:ipv4",
          title: "Old gateway couldn't remove an obsolete IPV4 DNS redirect",
          type: "operational",
          area: "health",
          severity: "warning",
          edge: "e-gone",
          first_seen: "2026-12-19T05:01:00Z",
          last_seen: "2026-12-19T05:01:00Z",
          count: 1,
          state: "open",
          resolved_by_hand: false,
          details: {
            edge: "e-gone",
            network: "net-removed",
            family: "ipv4",
            reason: "edge removed before cleanup completed",
          },
        },
        [],
      ),
    );

    renderLive("/alerts/505");
    const fallbackLink = await screen.findByRole("link", { name: /net-removed.*Network/i });
    expect(fallbackLink).toHaveAttribute("href", "/networks/e-gone%3Anet-removed");
    expect(api2.calls.filter((c) => c.path === "/unifi/networks").every((c) => !c.query.has("edge"))).toBe(true);

    // Clicking the fallback link navigates to the composite network route.
    fireEvent.click(fallbackLink);
    await waitFor(() => expect(window.location.pathname).toBe("/networks/e-gone%3Anet-removed"));
  });

  it("does not query UniFi networks or render a Network link for alerts without details.network", async () => {
    const api = mockApi(
      baseAlertRoutes(
        {
          id: 506,
          kind: "guard_missing",
          dedupe_key: "guard_missing:e1",
          title: "Picket Guard is not installed on Home gateway",
          type: "operational",
          area: "health",
          severity: "warning",
          edge: "e1",
          first_seen: "2026-12-19T05:01:00Z",
          last_seen: "2026-12-19T05:01:00Z",
          count: 1,
          state: "open",
          resolved_by_hand: false,
          details: {},
        },
        sharedInventory,
      ),
    );

    renderLive("/alerts/506");
    expect(await screen.findByText(/Picket Guard installation was confirmed absent/i)).toBeInTheDocument();
    const relatedSection = screen.getByRole("heading", { name: "Related items" }).closest("section");
    expect(relatedSection).not.toBeNull();
    expect(within(relatedSection!).getByRole("link", { name: /Home gateway.*Gateway/i })).toHaveAttribute(
      "href",
      "/unifi/e1",
    );
    expect(within(relatedSection!).queryByRole("link", { name: /Network/i })).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.path === "/unifi/networks")).toBe(false);
  });
});
