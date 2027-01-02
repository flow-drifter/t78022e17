import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { openSocket, socket } from "@/test/sockets";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function baseRoutes(overrides: {
  networks?: () => unknown;
  bindings?: () => unknown;
  policies?: () => unknown;
  status?: () => unknown;
  edges?: () => unknown;
  profiles?: () => unknown;
  clients?: () => unknown;
  alerts?: () => unknown;
  settings?: () => unknown;
  extra?: Route[];
}): Route[] {
  return [
    { method: "GET", path: "/unifi/networks", pure: true, body: overrides.networks ?? (() => []) },
    { method: "GET", path: "/unifi/bindings", pure: true, body: overrides.bindings ?? (() => []) },
    { method: "GET", path: "/unifi/network-policies", pure: true, body: overrides.policies ?? (() => []) },
    { method: "GET", path: "/unifi/status", pure: true, body: overrides.status ?? (() => ({ edges: [] })) },
    {
      method: "GET",
      path: "/edges",
      pure: true,
      body: overrides.edges ?? (() => ({ items: [{ id: "e1", name: "Home Gateway" }], next_cursor: null })),
    },
    {
      method: "GET",
      path: "/profiles",
      pure: true,
      body:
        overrides.profiles ??
        (() => ({
          items: [
            { id: "p-home", name: "Family Filter", upstream_group: "cf" },
            { id: "p-kids", name: "Kids Bedtime", upstream_group: "cf" },
            { id: "p-work", name: "Work Shield", upstream_group: "cf" },
          ],
          next_cursor: null,
        })),
    },
    { method: "GET", path: "/unifi/clients", pure: true, body: overrides.clients ?? (() => []) },
    {
      method: "GET",
      path: "/alerts",
      pure: true,
      body: overrides.alerts ?? (() => ({ items: [], next_cursor: null })),
    },
    {
      method: "GET",
      path: "/settings",
      pure: true,
      body:
        overrides.settings ??
        (() => ({
          version: "s1",
          stored: [],
          release_keys: [],
          settings: { firewall: { grace_s: 120 } },
          lanca: { zones: [], fingerprint: "", clock_synced: true, listeners: [] },
        })),
    },
    ...(overrides.extra ?? []),
  ];
}

describe("live Networks restrictions, cleanup, verification, global grace reference & navigation (#1171-#1174)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows no value of Settings on Overview, and links to the shared grace only while the firewall is on", async () => {
    const policy = { network: "lan", destination: "off", add_entries: true, granularity: "per_device", on_full: "reply_anyway", confirm_before_answer: false };
    let destination = "off";
    mockApi(baseRoutes({
      networks: () => [{ edge: "e1", id: "lan", name: "Home", generation: "g1", enabled: true, bindings: [] }],
      policies: () => [{ edge: "e1", network: "lan", name: "Home", generation: "g1", policy: { ...policy, destination }, redirect: false, nat: [], editable: true, off_only: false }],
    }));
    const { qc } = renderLive("/networks/e1%3Alan");
    const facts = (await screen.findByRole("heading", { name: "Network details" })).closest("section")!;
    for (const label of ["Default profile", "Additional profiles", "Destination firewall"]) {
      expect(within(facts).queryByText(label)).not.toBeInTheDocument();
    }
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    await screen.findByRole("combobox", { name: "Destination firewall" });
    expect(screen.queryByRole("link", { name: /Grace after DNS expiry/ })).not.toBeInTheDocument();
    destination = "enforce";
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    expect(await screen.findByRole("link", { name: /Grace after DNS expiry/ })).toHaveAttribute("href", "/settings/firewall");
  });

  it("enforces WAN, disabled, routed, read-only, off-only and eligible cleanup dismissal with still_owned handling (#1171)", async () => {
    let policies: Array<{
      edge: string;
      network: string;
      name: string;
      generation: string | null;
      policy: Record<string, unknown>;
      redirect: boolean;
      nat: Array<Record<string, unknown>>;
      editable: boolean;
      off_only: boolean;
      reason: string;
    }> = [
      {
        edge: "e1",
        network: "vpn-1",
        name: "WireGuard VPN",
        generation: "g1",
        policy: {
          network: "vpn-1",
          destination: "monitor",
          add_entries: true,
          granularity: "per_device",
          on_full: "reply_anyway",
          confirm_before_answer: false,
        },
        redirect: false,
        nat: [],
        editable: true,
        off_only: true,
        reason: "Picket can't limit the destinations of a VPN network: its policy can only be turned off",
      },
      {
        edge: "e1",
        network: "disabled-1",
        name: "Guest Disabled",
        generation: "g1",
        policy: {
          network: "disabled-1",
          destination: "off",
          add_entries: true,
          granularity: "per_device",
          on_full: "reply_anyway",
          confirm_before_answer: false,
        },
        redirect: false,
        nat: [],
        editable: false,
        off_only: false,
        reason: "the network is disabled in UniFi",
      },
      {
        edge: "e-removed",
        network: "old-lan",
        name: "Retired LAN",
        generation: null,
        policy: {
          network: "old-lan",
          destination: "off",
          add_entries: true,
          granularity: "per_device",
          on_full: "reply_anyway",
          confirm_before_answer: false,
        },
        redirect: false,
        nat: [
          {
            key: "e-removed:old-lan:ipv4",
            generation: "g0",
            family: "ipv4",
            network: "old-lan",
            state: "cleanup_pending",
            rule_description: "PicketEdge:DNS:Old:IPv4",
            marker: "m-owned",
            error: { code: "remove_pending", detail: "Edge is removing this rule." },
            at: 1_766_100_000,
          },
          {
            key: "e-removed:old-lan:ipv6",
            generation: "g0",
            family: "ipv6",
            network: "old-lan",
            state: "cleanup_pending",
            rule_description: "PicketEdge:DNS:Old:IPv6",
            marker: "m-manual",
            error: { code: "unproven", detail: "Picket cannot prove this rule is gone." },
            at: 1_766_100_000,
          },
        ],
        editable: false,
        off_only: false,
        reason: "outstanding cleanup: no edge redirects this network now",
      },
    ];
    let firstDismissStillOwned = true;
    let policyReadFailed = false;
    const putPolicyCalls: unknown[] = [];
    const dismissCalls: string[] = [];

    mockApi(
      baseRoutes({
        networks: () => [
          {
            edge: "e1",
            generation: "g1",
            id: "wan-1",
            name: "Primary WAN",
            purpose: "wan",
            enabled: true,
            subnets: [],
            ipv6_pd: false,
            bindings: [],
          },
          {
            edge: "e1",
            generation: "g1",
            id: "lan-1",
            name: "Untagged LAN",
            purpose: "corporate",
            enabled: true,
            vlan: null,
            subnets: ["192.168.1.1/24"],
            ipv6_pd: false,
            bindings: [],
          },
          {
            edge: "e1",
            generation: "g1",
            id: "disabled-1",
            name: "Guest Disabled",
            purpose: "guest",
            enabled: false,
            vlan: 30,
            subnets: ["192.168.30.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
          {
            edge: "e1",
            generation: "g1",
            id: "vpn-1",
            name: "WireGuard VPN",
            purpose: "remote-user-vpn",
            vpn: "wireguard_server",
            enabled: true,
            subnets: ["10.99.0.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
          {
            edge: "e1",
            generation: "g1",
            id: "vpn-2",
            name: "OpenVPN",
            purpose: "remote-user-vpn",
            enabled: true,
            subnets: ["10.98.0.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
        ],
        policies: () => policyReadFailed ? reply(503, { error: { code: "unavailable", message: "Unavailable" } }) : policies,
        extra: [
          {
            method: "PUT",
            path: "/unifi/network-policies",
            body: (c: Call) => {
              putPolicyCalls.push(c.body);
              policies = policies.map((p) =>
                p.network === "vpn-1"
                  ? {
                      ...p,
                      policy: {
                        network: "vpn-1",
                        destination: "off",
                        add_entries: true,
                        granularity: "per_device",
                        on_full: "reply_anyway",
                        confirm_before_answer: false,
                      },
                      editable: false,
                      off_only: false,
                    }
                  : p,
              );
              return policies[0];
            },
          },
          {
            method: "DELETE",
            path: "/unifi/network-policies/cleanup/m-manual",
            refuses: true,
            body: () => {
              dismissCalls.push("m-manual");
              if (firstDismissStillOwned) {
                firstDismissStillOwned = false;
                return reply(409, { error: { code: "still_owned", message: "Rule is still owned." } });
              }
              policies = policies.map((p) =>
                p.network === "old-lan" ? { ...p, nat: p.nat.filter((n) => n.marker !== "m-manual") } : p,
              );
              return { dismissed: true };
            },
          },
        ],
      }),
    );

    // Only the untagged LAN is on the default VLAN.
    for (const [id, vlan] of [["wan-1", "—"], ["vpn-1", "—"], ["disabled-1", "30"], ["lan-1", "Default"]]) {
      const overview = renderLive(`/networks/e1%3A${id}`);
      expect((await screen.findByText("VLAN", { selector: "dt" })).nextElementSibling).toHaveTextContent(new RegExp(`^${vlan}$`));
      overview.unmount();
    }

    // 1. WAN network cannot be assigned.
    const v1 = renderLive("/networks/e1%3Awan-1/settings");
    expect(await screen.findByText("WAN network cannot be assigned")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Default profile" })).toBeDisabled();
    v1.unmount();

    // 2. Disabled network explains limitation separately and disables read-only policy inputs.
    const v2 = renderLive("/networks/e1%3Adisabled-1/settings");
    expect(await screen.findByText("Disabled network cannot be assigned")).toBeInTheDocument();
    expect(screen.getByText("Policy read-only")).toBeInTheDocument();
    expect(screen.getByText("the network is disabled in UniFi")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Destination firewall" })).toBeDisabled();
    v2.unmount();

    // 3. A VPN network says what it can't have, and allows turning off-only policy off.
    const other = renderLive("/networks/e1%3Avpn-2/settings");
    expect(await screen.findByText(/doesn't redirect the DNS of this kind of VPN/)).toBeInTheDocument();
    other.unmount();
    const v3 = renderLive("/networks/e1%3Avpn-1/settings");
    expect(await screen.findByText(/The default profile applies to the whole VPN network/)).toBeInTheDocument();
    expect(screen.getByText(/UniFi can delete this VPN only once/)).toBeInTheDocument();
    expect(screen.getByText("Policy can only be turned off")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Destination firewall" })).toBeDisabled();
    policyReadFailed = true;
    await v3.qc.invalidateQueries({ queryKey: ["unifi"] });
    await screen.findByText("Showing last loaded network policy");
    expect(screen.getByRole("button", { name: "Turn policy off" })).toBeEnabled();
    policyReadFailed = false;
    fireEvent.click(screen.getByRole("button", { name: "Turn policy off" }));
    expect(await screen.findByText("Network policy turned off")).toBeInTheDocument();
    expect(putPolicyCalls[0]).toMatchObject({
      edge: "e1",
      generation: "g1",
      policy: { network: "vpn-1", destination: "off" },
    });
    v3.unmount();

    // 4. Removed gateway cleanup stays reachable in /networks and inspector; owned rule has no Dismiss,
    //    eligible rule requires confirmation, handles 409 still_owned, then succeeds on retry.
    renderLive("/networks");
    expect(await screen.findByText("Retired LAN")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: /Retired LAN/i }));

    expect(await screen.findByText("UniFi controller NAT rules")).toBeInTheDocument();
    expect(screen.getByText("Removing automatically")).toBeInTheDocument();
    // Only ONE Dismiss button (for m-manual; NOT for m-owned!).
    const dismissButtons = screen.getAllByRole("button", { name: "Dismiss cleanup rule" });
    expect(dismissButtons).toHaveLength(1);

    // Clicking opens confirmation dialog without sending DELETE yet.
    fireEvent.click(dismissButtons[0]!);
    expect(await screen.findByText("Dismiss manual cleanup rule?")).toBeInTheDocument();
    expect(dismissCalls).toHaveLength(0);

    // First confirm encounters 409 still_owned (ownership changed during action).
    const dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Dismiss cleanup rule" }));
    expect(await within(dialog).findByText(/Core still owns this rule/i)).toBeInTheDocument();
    expect(dismissCalls).toHaveLength(1);

    // Retry succeeds cleanly.
    fireEvent.click(within(dialog).getByRole("button", { name: "Dismiss cleanup rule" }));
    expect(await screen.findByText("Cleanup rule dismissed")).toBeInTheDocument();
    expect(dismissCalls).toHaveLength(2);
  });

  it("keeps inactive primary & additional bindings reachable without network/policy/NAT, handles stale preview, removal & reload (#1171 additional check #1)", async () => {
    let bindings = [
      {
        id: "b-prim",
        edge: "e1",
        object: "old-vlan",
        profile: "p-home",
        additional: false,
        name: null,
        name_at_bind: "Old VLAN",
        renamed: false,
        state: "controller_changed",
        created_at: "2026-12-19T01:00:00Z",
        updated_at: "2026-12-19T01:00:00Z",
      },
      {
        id: "b-extra",
        edge: "e1",
        object: "old-vlan",
        profile: "p-kids",
        additional: true,
        name: null,
        name_at_bind: "Old VLAN",
        renamed: false,
        state: "controller_changed",
        created_at: "2026-12-19T01:00:00Z",
        updated_at: "2026-12-19T01:00:00Z",
      },
    ];
    let firstSaveStale = true;
    let refreshFailed = false;
    const unavailable = () => reply(503, { error: { code: "unavailable", message: "Unavailable" } });
    const deletedPayloads: unknown[] = [];

    mockApi(
      baseRoutes({
        // No current network, no policy row, no NAT row, and controller has no complete read yet.
        networks: () => refreshFailed ? unavailable() : [],
        policies: () => [],
        bindings: () => refreshFailed ? unavailable() : bindings,
        status: () => ({
          edges: [
            {
              edge: "e1",
              name: "Home Gateway",
              controller: { edge: "e1", url: "https://192.168.1.1", generation: "g-new" },
              ready: false,
              last_complete_read: null,
              state: "missing",
              site: { freshness: "missing", clients_left_out: 0 },
            },
          ],
        }),
        extra: [
          {
            method: "POST",
            path: "/unifi/bindings",
            refuses: true,
            body: (c: Call) => {
              if (firstSaveStale) {
                firstSaveStale = false;
                return reply(409, { error: { code: "snapshot_changed", message: "Changed." } });
              }
              deletedPayloads.push(c.body);
              bindings = [];
              return [];
            },
          },
        ],
      }),
    );

    const view = renderLive("/networks");
    expect(await screen.findByText("Old VLAN")).toBeInTheDocument();
    expect(screen.getByText("Not in inventory")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: /Old VLAN/i }));
    expect(await screen.findByText("Not in current UniFi inventory")).toBeInTheDocument();
    expect(screen.queryByText("Network not found")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const cleanupSection = within(
      (await screen.findByText("Inactive network assignments")).closest("section") as HTMLElement,
    );
    expect(cleanupSection.getByText("Family Filter")).toBeInTheDocument();
    expect(cleanupSection.getByText("Kids Bedtime")).toBeInTheDocument();
    // Reconfirmation is kept separate — no Confirm assignment button while network is absent.
    expect(screen.queryByRole("button", { name: /Confirm assignment/i })).not.toBeInTheDocument();

    // It works while the inventory can't be read. A 409 snapshot_changed asks to try again, then both go together.
    refreshFailed = true;
    await view.qc.invalidateQueries({ queryKey: ["unifi"] });
    await screen.findByText("Showing last loaded network inventory");
    await within(screen.getByRole("tabpanel", { name: "Settings" })).findByText("Showing last loaded network assignments");
    expect(screen.getByRole("button", { name: "Remove assignments" })).toBeEnabled();
    refreshFailed = false;
    fireEvent.click(screen.getByRole("button", { name: "Remove assignments" }));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByRole("button", { name: "Remove assignments" }));
    expect(await dialog.findByText(/changed during the save/)).toBeInTheDocument();
    fireEvent.click(dialog.getByRole("button", { name: "Remove assignments" }));
    expect(await screen.findByText("Inactive network assignments removed")).toBeInTheDocument();
    expect(deletedPayloads).toEqual([{ base: { "b-extra": expect.any(String) as string, "b-prim": expect.any(String) as string }, upsert: [], delete: ["b-extra", "b-prim"] }]);

    // Reloading /networks shows the removed orphan row is gone.
    view.unmount();
    renderLive("/networks");
    expect(await screen.findByText(/No UniFi networks reported yet/i)).toBeInTheDocument();
  });

  it("reports helper verification separately from NAT rules, flags conflicts/missing IPv6/failures, and refreshes on edge_status (#1172)", async () => {
    let ipv6Verified = false;
    let policiesFail = false;

    mockApi(
      baseRoutes({
        networks: () => [
          {
            edge: "e1",
            generation: "g1",
            id: "lan-v6",
            name: "Dual Stack LAN",
            purpose: "corporate",
            enabled: true,
            vlan: 10,
            subnets: ["192.168.10.0/24", "fd00:10::/64"],
            ipv6_pd: true,
            bindings: [],
          },
          {
            edge: "e1",
            generation: "g1",
            id: "lan-conflict",
            name: "Conflict LAN",
            purpose: "corporate",
            enabled: true,
            vlan: 20,
            subnets: ["192.168.20.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
          {
            edge: "e1",
            generation: "g1",
            id: "lan-helper-fail",
            name: "Helper Fail LAN",
            purpose: "corporate",
            enabled: true,
            vlan: 30,
            subnets: ["192.168.30.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
        ],
        policies: () => {
          if (policiesFail) {
            return reply(503, { error: { code: "unavailable", message: "Policies unavailable" } });
          }
          return [
            {
              edge: "e1",
              network: "lan-v6",
              name: "Dual Stack LAN",
              generation: "g1",
              policy: {
                network: "lan-v6",
                destination: "off",
                add_entries: true,
                granularity: "per_device",
                on_full: "reply_anyway",
                confirm_before_answer: false,
              },
              redirect: true,
              status: {
                network: "lan-v6",
                interface: "br10",
                families: [
                  { family: "ipv4", dns: "redirect", target: "192.168.10.1:5353", destination: "off" },
                  ...(ipv6Verified
                    ? [{ family: "ipv6", dns: "reject", destination: "off" }]
                    : []),
                ],
              },
              status_at: "2026-12-19T12:00:00Z",
              nat: [
                {
                  key: "e1:lan-v6:ipv4",
                  generation: "g1",
                  family: "ipv4",
                  state: "verified",
                  target: "192.168.10.1:5353",
                  at: 1_766_145_600,
                },
              ],
              editable: true,
              off_only: false,
            },
            {
              edge: "e1",
              network: "lan-conflict",
              name: "Conflict LAN",
              generation: "g1",
              policy: {
                network: "lan-conflict",
                destination: "off",
                add_entries: true,
                granularity: "per_device",
                on_full: "reply_anyway",
                confirm_before_answer: false,
              },
              redirect: true,
              status: null,
              status_at: null,
              nat: [
                {
                  key: "e1:lan-conflict:ipv4",
                  generation: "g1",
                  family: "ipv4",
                  state: "conflict",
                  conflicts: ["admin-nat-1"],
                  drift: true,
                  at: 1_766_145_600,
                },
              ],
              editable: true,
              off_only: false,
            },
            {
              edge: "e1",
              network: "lan-helper-fail",
              name: "Helper Fail LAN",
              generation: "g1",
              policy: {
                network: "lan-helper-fail",
                destination: "off",
                add_entries: true,
                granularity: "per_device",
                on_full: "reply_anyway",
                confirm_before_answer: false,
              },
              redirect: true,
              status: {
                network: "lan-helper-fail",
                interface: "br30",
                families: [
                  { family: "ipv4", dns: "missing", dns_reason: "DNAT jump missing in nftables", destination: "off" },
                ],
              },
              status_at: "2026-12-19T12:00:00Z",
              nat: [
                {
                  key: "e1:lan-helper-fail:ipv4",
                  generation: "g1",
                  family: "ipv4",
                  state: "verified",
                  at: 1_766_145_600,
                },
              ],
              editable: true,
              off_only: false,
            },
          ];
        },
      }),
    );

    renderLive("/networks");
    openSocket();

    // Missing IPv6 verification MUST NOT show green Verified; Conflict stays distinct from Failed;
    // NAT-verified + helper-missing shows Helper failed.
    const v6Row = (await screen.findByText(/Dual Stack LAN/)).closest("tr") as HTMLElement;
    expect(within(v6Row).getByText("IPv6 unverified")).toBeInTheDocument();
    const conflictRow = screen.getByText(/Conflict LAN/).closest("tr") as HTMLElement;
    expect(within(conflictRow).getByText("Conflict")).toBeInTheDocument();
    const helperFailRow = screen.getByText(/Helper Fail LAN/).closest("tr") as HTMLElement;
    expect(within(helperFailRow).getByText("Helper failed")).toBeInTheDocument();

    // Opening Conflict LAN shows conflicting rule IDs and drift.
    fireEvent.click(within(conflictRow).getByRole("link", { name: /Conflict LAN/i }));
    expect(await screen.findByText("admin-nat-1")).toBeInTheDocument();
    expect(screen.getByText("Controller rule drifted")).toBeInTheDocument();

    // External edge_status event updates open view once IPv6 verification arrives.
    ipv6Verified = true;
    act(() => socket().emit({ type: "edge_status", data: { edge: "e1", event: "heartbeat" } }));
    await waitFor(() => {
      const updated = screen.getByText(/Dual Stack LAN/).closest("tr") as HTMLElement;
      expect(within(updated).getByText("Verified")).toBeInTheDocument();
    });

    // Subsequent policy read failure keeps stale data visible with Retry banner.
    policiesFail = true;
    act(() => socket().emit({ type: "edge_status", data: { edge: "e1", event: "heartbeat" } }));
    expect(await screen.findByText("Showing last loaded network policies")).toBeInTheDocument();
  });

  it("shows a guest network UniFi answers before sign-in as verified after sign-in", async () => {
    mockApi(
      baseRoutes({
        policies: () => [
          {
            edge: "e1",
            network: "guest",
            name: "Guest LAN",
            generation: "g1",
            policy: {
              network: "guest",
              destination: "off",
              add_entries: true,
              granularity: "per_device",
              on_full: "reply_anyway",
              confirm_before_answer: false,
            },
            redirect: true,
            status: {
              network: "guest",
              interface: "br20",
              families: [
                {
                  family: "ipv4",
                  dns: "redirect_after_sign_in",
                  dns_reason: "UniFi's own resolver answers guests who haven't signed in at the hotspot portal",
                  destination: "off",
                },
                { family: "ipv6", dns: "reject", destination: "off" },
              ],
            },
            status_at: "2026-12-19T12:00:00Z",
            nat: [{ key: "e1:guest:ipv4", generation: "g1", family: "ipv4", state: "verified", at: 1_766_145_600 }],
            editable: true,
            off_only: false,
          },
        ],
      }),
    );
    renderLive("/networks");
    const row = (await screen.findByText(/Guest LAN/)).closest("tr") as HTMLElement;
    expect(within(row).getByText("Verified after sign-in")).toBeInTheDocument();
    fireEvent.click(within(row).getByRole("link", { name: /Guest LAN/i }));
    expect(await screen.findByText(/Redirected to Picket after sign-in · UniFi's own resolver/)).toBeInTheDocument();
  });

  it("doesn't call a redirect verified while the gateway is offline", async () => {
    const policy = (network: string, name: string, redirect: boolean) => ({
      edge: "e1",
      network,
      name,
      generation: "g1",
      policy: {
        network,
        destination: "off",
        add_entries: true,
        granularity: "per_device",
        on_full: "reply_anyway",
        confirm_before_answer: false,
      },
      redirect,
      status: {
        network,
        interface: "br10",
        families: [
          { family: "ipv4", dns: redirect ? "redirect" : "off", destination: "off" },
          { family: "ipv6", dns: redirect ? "reject" : "off", destination: "off" },
        ],
      },
      status_at: "2026-12-19T12:00:00Z",
      nat: redirect ? [{ key: "e1:lan:ipv4", generation: "g1", family: "ipv4", state: "verified", at: 1_766_145_600 }] : [],
      editable: true,
      off_only: false,
    });
    mockApi(
      baseRoutes({
        edges: () => ({ items: [{ id: "e1", name: "Home Gateway", status: { online: false } }], next_cursor: null }),
        policies: () => [policy("lan", "Main LAN", true), policy("lab", "Lab LAN", false)],
      }),
    );
    renderLive("/networks");
    const row = (await screen.findByText(/Main LAN/)).closest("tr") as HTMLElement;
    expect(await within(row).findByText("Verified (gateway offline)")).toBeInTheDocument();
    // Off is Core's own setting: that needs no report.
    const off = screen.getByText(/Lab LAN/).closest("tr") as HTMLElement;
    expect(within(off).queryByText(/gateway offline/)).not.toBeInTheDocument();
    fireEvent.click(within(row).getByRole("link", { name: /Main LAN/i }));
    expect(await screen.findByRole("heading", { name: "Gateway helper verification" })).toBeInTheDocument();
    expect(screen.getAllByText("Verified (gateway offline)").length).toBeGreaterThan(1);
  });

  it("never reports Network not found when initial inventory read fails (#1172)", async () => {
    mockApi(
      baseRoutes({
        networks: () => reply(503, { error: { code: "unavailable", message: "Core unreachable" } }),
        bindings: () => reply(503, { error: { code: "unavailable", message: "Core unreachable" } }),
        policies: () => reply(503, { error: { code: "unavailable", message: "Core unreachable" } }),
      }),
    );

    renderLive("/networks/e1%3Alan");
    expect(await screen.findByText("Could not load network details")).toBeInTheDocument();
    expect(screen.queryByText("Network not found")).not.toBeInTheDocument();
  });

  it("searches primary/additional profile display names, sorts by displayed state, surfaces renames and links related resources across gateways (#1174)", async () => {
    mockApi(
      baseRoutes({
        edges: () => ({
          items: [
            { id: "e1", name: "Alpha Gateway" },
            { id: "e2", name: "Beta Gateway" },
          ],
          next_cursor: null,
        }),
        networks: () => [
          {
            edge: "e1",
            generation: "g1",
            id: "lan",
            name: "Main Office",
            purpose: "corporate",
            enabled: true,
            vlan: 10,
            subnets: ["192.168.10.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
          {
            edge: "e2",
            generation: "g2",
            id: "lan",
            name: "Branch Office",
            purpose: "corporate",
            enabled: true,
            vlan: 20,
            subnets: ["192.168.20.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
        ],
        bindings: () => [
          {
            id: "b1",
            edge: "e1",
            object: "lan",
            profile: "p-home",
            additional: false,
            name: "Main Office",
            name_at_bind: "Original LAN",
            renamed: true,
            state: "active",
            created_at: "2026-12-19T01:00:00Z",
            updated_at: "2026-12-19T01:00:00Z",
          },
          {
            id: "b2",
            edge: "e1",
            object: "lan",
            profile: "p-kids",
            additional: true,
            name: "Main Office",
            name_at_bind: "Original LAN",
            renamed: true,
            state: "active",
            created_at: "2026-12-19T01:00:00Z",
            updated_at: "2026-12-19T01:00:00Z",
          },
        ],
        clients: () => [
          {
            edge: "e1",
            generation: "g1",
            id: "cli-1",
            mac: "aa:bb:cc:dd:ee:11",
            name: "Reception Desk",
            ips: ["192.168.10.50"],
            network_id: "lan",
            active: true,
            wired: true,
            groups: [],
            profiles: [],
            allowed: [],
            effective: [],
          },
        ],
        alerts: () => ({
          items: [
            {
              id: 88,
              kind: "dns_redirect_exposure",
              dedupe_key: "dns_redirect_exposure:e1:lan",
              title: "Alpha Gateway · IPv4 DNS exposure on Main Office",
              type: "security",
              area: "health",
              severity: "warning",
              edge: "e1",
              first_seen: "2026-12-19T05:00:00Z",
              last_seen: "2026-12-19T05:00:00Z",
              count: 1,
              state: "open",
              resolved_by_hand: false,
              details: { network: "lan", family: "ipv4" },
            },
            {
              id: 89,
              kind: "category_blocked",
              dedupe_key: "category_blocked:e1:bad.example",
              title: "Reception Desk was blocked from bad.example",
              type: "security",
              area: "traffic",
              severity: "critical",
              edge: "e1",
              first_seen: "2026-12-19T05:00:00Z",
              last_seen: "2026-12-19T05:00:00Z",
              count: 1,
              state: "open",
              resolved_by_hand: false,
              details: { network: "lan" },
            },
            // The same network ID behind the other gateway, and another network of this one.
            ...[
              { id: 90, edge: "e2", network: "lan" },
              { id: 91, edge: "e1", network: "guests" },
            ].map(({ id, edge, network }) => ({
              id,
              kind: "dns_redirect_exposure",
              dedupe_key: `dns_redirect_exposure:${edge}:${network}`,
              title: `IPv4 DNS exposure on another network (${id})`,
              type: "security",
              area: "health",
              severity: "warning",
              edge,
              first_seen: "2026-12-19T05:00:00Z",
              last_seen: "2026-12-19T05:00:00Z",
              count: 1,
              state: "open",
              resolved_by_hand: false,
              details: { network, family: "ipv4" },
            })),
          ],
          next_cursor: null,
        }),
      }),
    );

    renderLive("/networks");
    expect(await screen.findByText(/Main Office/)).toBeInTheDocument();
    expect(screen.getByText(/Branch Office/)).toBeInTheDocument();

    // Both identical network IDs ("lan") on different gateways have distinct gateway+network links.
    expect(screen.getByRole("link", { name: /Main Office/i })).toHaveAttribute("href", "/networks/lan");
    expect(screen.getByRole("link", { name: /Branch Office/i })).toHaveAttribute("href", "/networks/lan");

    // Sort by Default profile: Unmanaged ("Branch Office") comes before "Family Filter" ("Main Office").
    fireEvent.click(screen.getByRole("button", { name: "Default profile" }));
    const bodyRowsAsc = Array.from(screen.getByRole("table", { name: "Networks" }).querySelectorAll("tbody tr"));
    expect(bodyRowsAsc[0]?.textContent).toContain("Branch Office");
    expect(bodyRowsAsc[1]?.textContent).toContain("Main Office");

    // The global search finds it by its additional profile's display name (differs from ID "p-kids").
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    fireEvent.change(await screen.findByLabelText("Search everywhere"), { target: { value: "Kids Bedtime" } });
    const finder = within(screen.getByRole("dialog", { name: "Search Picket" }));
    const found = await finder.findByRole("link", { name: /Main Office/ });
    expect(finder.queryByRole("link", { name: /Branch Office/ })).not.toBeInTheDocument();

    // Open Main Office: shows rename notice + readable gateway, default profile, additional profile, client & alert links.
    fireEvent.click(found);
    expect(await screen.findByText("Network renamed in UniFi")).toBeInTheDocument();
    expect(screen.getByText("Original LAN")).toBeInTheDocument();
    const related = within(screen.getByText("Related").closest("section") as HTMLElement);
    expect(related.getByRole("link", { name: /^Alpha Gateway\s*Gateway$/i })).toHaveAttribute("href", "/unifi-devices/e1");
    expect(related.getByRole("link", { name: /Family Filter/i })).toHaveAttribute("href", "/profiles/p-home");
    expect(related.getByRole("link", { name: /Kids Bedtime/i })).toHaveAttribute("href", "/profiles/p-kids");
    expect(await related.findByRole("link", { name: /Reception Desk/i })).toHaveAttribute("href", "/client-devices/cli-1");
    // Its own alerts come first. One about a device's query isn't the network's.
    const alerts = within((await screen.findByText("Open alerts")).closest("section") as HTMLElement);
    expect(alerts.getByRole("link")).toHaveAttribute("href", "/alerts/88");
    expect(screen.queryByText(/was blocked from bad\.example/)).not.toBeInTheDocument();
  });

  it("filters the networks by assignment, attention, gateway and any of their profiles", async () => {
    const network = (edge: string, id: string, name: string) => ({
      edge, id, name, generation: "g1", purpose: "corporate", enabled: true, subnets: [], ipv6_pd: false, bindings: [],
    });
    const binding = (id: string, object: string, profile: string, additional: boolean, state = "active") => ({
      id, edge: "e1", object, profile, additional, state, name: object, name_at_bind: object, renamed: false,
      created_at: "2026-12-19T01:00:00Z", updated_at: "2026-12-19T01:00:00Z",
    });
    mockApi(
      baseRoutes({
        edges: () => ({ items: [{ id: "e1", name: "Alpha Gateway" }, { id: "e2", name: "Beta Gateway" }], next_cursor: null }),
        networks: () => [network("e1", "lan", "Office"), network("e1", "kids", "Playroom"), network("e2", "iot", "Sensors")],
        bindings: () => [
          binding("b1", "lan", "p-home", false),
          binding("b2", "lan", "p-kids", true),
          binding("b3", "kids", "p-kids", false, "controller_changed"),
        ],
      }),
    );
    const expectShown = async (filter: string, expected: string[]) => {
      const view = renderLive(`/networks?${filter}`);
      const shown = () => {
        const links = within(screen.getByRole("table", { name: "Networks" })).getAllByRole("link");
        return ["Office", "Playroom", "Sensors"].filter((name) => links.some((link) => link.textContent.includes(name)));
      };
      await waitFor(() => expect(shown()).toEqual(expected));
      view.unmount();
    };
    await expectShown("", ["Office", "Playroom", "Sensors"]);
    await expectShown("state=assigned", ["Office", "Playroom"]);
    await expectShown("state=unassigned", ["Sensors"]);
    await expectShown("state=attention", ["Playroom"]);
    await expectShown("gateway=e2", ["Sensors"]);
    await expectShown("profile=p-home", ["Office"]);
    await expectShown("profile=p-kids", ["Office", "Playroom"]);
  });

  it("never treats failed network reads as absent inventory, requires IPv6 reject proof, and surfaces expired gateway leases", async () => {
    // 1) When /unifi/networks fails while bindings/policies load, active assignments must NOT be offered for cleanup.
    mockApi(
      baseRoutes({
        networks: () => reply(500, { code: "internal", message: "Inventory store unavailable" }),
        bindings: () => [
          {
            id: "b-live",
            edge: "e1",
            object: "lan-live",
            profile: "p-home",
            additional: false,
            name: "Live LAN",
            name_at_bind: "Live LAN",
            renamed: false,
            state: "active",
            created_at: "2026-12-19T00:00:00Z",
            updated_at: "2026-12-19T00:00:00Z",
          },
        ],
        policies: () => [
          {
            edge: "e1",
            network: "lan-live",
            name: "Live LAN",
            generation: "g1",
            policy: {
              network: "lan-live",
              destination: "off",
              add_entries: true,
              granularity: "per_device",
              on_full: "reply_anyway",
              confirm_before_answer: false,
            },
            redirect: true,
            status: {
              network: "lan-live",
              generation: "g1",
              redirect: true,
              destination: "off",
              interface: "br0",
              // IPv6 family erroneously reports "redirect" instead of "reject" — must NOT verify as green.
              families: [
                { family: "ipv4", dns: "redirect", destination: "off" },
                { family: "ipv6", dns: "redirect", destination: "off" },
              ],
            },
            status_at: "2026-12-19T06:00:00Z",
            nat: [{ key: "e1:lan-live:v4", family: "ipv4", state: "verified" }],
            editable: true,
            off_only: false,
          },
        ],
        status: () => ({
          edges: [
            {
              edge: "e1",
              name: "Alpha Gateway",
              controller: { edge: "e1", url: "https://192.168.1.1", generation: "g1" },
              ready: true,
              state: "expired",
              site: { freshness: "fresh", clients_left_out: 0 },
            },
          ],
        }),
      }),
    );

    const view = renderLive("/networks");
    expect(await screen.findByText("Live LAN")).toBeInTheDocument();
    // Table must NOT show "Not in inventory" when networks failed to load.
    expect(screen.queryByText("Not in inventory")).not.toBeInTheDocument();
    // Expired gateway lease and unverified IPv6 reject must both surface in table.
    expect(screen.getByText("Assignment expired")).toBeInTheDocument();
    expect(screen.getByText("IPv6 unverified")).toBeInTheDocument();

    // Open inspector: Overview must show Inventory unavailable + ReadErrorNote + expired lease warning, NOT absent notice.
    fireEvent.click(screen.getByRole("link", { name: /Live LAN/i }));
    expect(await screen.findByText("Inventory unavailable")).toBeInTheDocument();
    expect(screen.getByText("Gateway assignment lease expired")).toBeInTheDocument();
    expect(screen.queryByText("Not in current UniFi inventory")).not.toBeInTheDocument();

    // Settings must show ReadErrorNote and MUST NOT render InactiveBindingCleanupEditor ("Remove assignments").
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText("Could not load network inventory")).toBeInTheDocument();
    expect(screen.queryByText("Inactive network assignments")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove assignments" })).not.toBeInTheDocument();
    view.unmount();
  });
});
