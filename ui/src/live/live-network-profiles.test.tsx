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

describe("live console #997 and #998 flows", () => {
  it("shows gateway Guard status, DNS endpoints, pending keys, and excludes APs from Guard", async () => {
    const api = mockApi([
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
                guard: { state: "not_installed", installed: false, failures: [], repaired_issues: [] },
                dns_endpoints: [
                  { id: "dns", proto: "dns", bind: "192.168.1.1:5353", addresses: ["192.168.1.1:5353"], bound: true },
                ],
              },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges/pending",
        body: {
          items: [
            {
              key: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
              key_path: "pending",
              addr: "192.168.1.2:41234",
              claimed_name: "Garage",
              first_seen: "2026-12-19T04:00:00Z",
              last_seen: "2026-12-19T05:00:00Z",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/devices",
        body: [
          {
            edge: "e1",
            generation: "g1",
            id: "ap-1",
            mac: "aa:bb:cc:dd:ee:01",
            name: "Hallway AP",
            model: "U6-Pro",
            type: "uap",
            is_gateway: false,
            connected: true,
            adoption: "adopted",
            ips: ["192.168.1.10"],
            profiles: [],
            allowed: [],
            effective: [
              {
                ordinary: { profile: null, selected: null, refusal: "device_untagged" },
                named: { profiles: [], sources: [] },
              },
            ],
          },
        ],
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
          guard: { state: "not_installed", installed: false, failures: [], repaired_issues: [] },
          dns_endpoints: [
            { id: "dns", proto: "dns", bind: "192.168.1.1:5353", addresses: ["192.168.1.1:5353"], bound: true },
          ],
          release_state: { running: "0.9.0", offered: "0.9.0", next: "none" },
          requests: [],
          events: [],
        },
      },
      { method: "GET", path: "/unifi/controllers", body: [] },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/network-policies", body: [] },
      {
        method: "GET",
        path: "/alerts",
        body: {
          items: [
            {
              id: 42,
              kind: "guard_missing",
              dedupe_key: "guard_missing:e1",
              title: "Picket Guard is not installed on Home gateway",
              type: "operational",
              area: "health",
              severity: "warning",
              edge: "e1",
              first_seen: "2026-12-19T05:00:00Z",
              last_seen: "2026-12-19T05:00:00Z",
              count: 1,
              state: "open",
              resolved_by_hand: false,
              details: {},
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/unifi");
    expect(await screen.findByText("Home gateway")).toBeInTheDocument();
    expect(await screen.findByText("Hallway AP")).toBeInTheDocument();
    expect(screen.getByText(/1 pending gateway key awaiting approval/i)).toBeInTheDocument();

    // AP row has "—" in Guard column (excluded from Guard health).
    const apRow = screen.getByText("Hallway AP").closest("tr");
    expect(apRow?.textContent).toContain("—");

    // Inspect gateway: shows Guard not installed + Open alert link + DNS endpoint.
    fireEvent.click(screen.getByRole("link", { name: /Home gateway/i }));
    expect(await screen.findByText(/this gateway refuses all DNS queries/)).toBeInTheDocument();
    expect(await screen.findByText("Picket Guard · Not installed")).toBeInTheDocument();
    expect(screen.getByText("192.168.1.1:5353")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Open alert/i })).toHaveAttribute("href", "/alerts/42");
    expect(api.calls.some((c) => c.path === "/edges/e1/status")).toBe(true);
  });

  it("enforces single-network preview token and preserves draft on 409 snapshot_changed", async () => {
    let firstSave = true;
    const api = mockApi([
      {
        method: "GET",
        path: "/unifi/networks",
        body: [
          {
            edge: "e1",
            generation: "g1",
            id: "lan",
            name: "Home LAN",
            purpose: "corporate",
            enabled: true,
            vlan: 10,
            subnets: ["192.168.10.0/24"],
            ipv6_pd: false,
            bindings: [],
          },
        ],
      },
      { method: "GET", path: "/unifi/bindings", body: [] },
      {
        method: "GET",
        path: "/unifi/network-policies",
        body: [
          {
            edge: "e1",
            network: "lan",
            name: "Home LAN",
            generation: "g1",
            policy: {
              network: "lan",
              destination: "off",
              add_entries: true,
              granularity: "per_device",
              on_full: "reply_anyway",
              confirm_before_answer: false,
            },
            redirect: false,
            nat: [],
            editable: true,
            off_only: false,
          },
        ],
      },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/edges", body: { items: [{ id: "e1", name: "Home gateway" }], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [{ id: "kids", name: "Kids", upstream_group: "cf" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/settings",
        body: { version: "s1", stored: [], release_keys: [], settings: { firewall: { grace_s: 120 } }, lanca: { zones: [], fingerprint: "", clock_synced: true, listeners: [] } },
      },
      {
        method: "POST",
        path: "/unifi/preview",
        body: () => ({
          bindings: [],
          edges: [
            {
              edge: "e1",
              read_id: "r1",
              token: firstSave ? "e1:lan:tok1" : "e1:lan:tok2",
              before: null,
              after: "lease2",
              changes: [],
              truncated: false,
            },
          ],
        }),
      },
      {
        method: "POST",
        path: "/unifi/bindings",
        refuses: true,
        body: (c: Call) => {
          if (firstSave) {
            firstSave = false;
            return reply(409, {
              error: { code: "snapshot_changed", message: "The inventory or the assignments have changed." },
            });
          }
          expect(c.query.get("token")).toBe("e1:lan:tok2");
          return [];
        },
      },
    ]);

    renderLive("/networks/e1%3Alan/settings");
    expect(await screen.findByRole("heading", { name: "Profiles" })).toBeInTheDocument();

    // Select "Kids" as Default profile via Choice combobox.
    const combo = screen.getByRole("combobox", { name: /Default profile/i });
    fireEvent.click(combo);
    const kidsOption = await screen.findByRole("option", { name: "Kids" });
    fireEvent.pointerDown(kidsOption);
    fireEvent.mouseUp(kidsOption);
    fireEvent.click(kidsOption);

    await waitFor(() => expect(screen.getByRole("button", { name: "Preview changes" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    expect(await screen.findByText(/Preview ready/i)).toBeInTheDocument();

    // First save hits 409 snapshot_changed: draft is kept and stale banner prompts fresh preview.
    fireEvent.click(screen.getByRole("button", { name: "Apply assignment" }));
    expect(await screen.findByText("Preview out of date")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply assignment" })).toBeDisabled();

    // Preview again and save succeeds cleanly.
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));
    expect(await screen.findByText(/Preview ready/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply assignment" }));
    expect(await screen.findByText("Network assignment saved")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/unifi/bindings")).toHaveLength(2);
  });

  it("renders clients with active allows, refused grant alert link, and profile creation rejecting reserved none", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          {
            edge: "e1",
            generation: "g1",
            id: "c1",
            mac: "aa:bb:cc:dd:ee:10",
            name: "Family tablet",
            hostname: "tablet",
            ips: ["192.168.10.20"],
            network_id: "lan",
            active: true,
            wired: false,
            groups: [],
            profiles: [],
            allowed: ["kids"],
            effective: [
              {
                ordinary: { profile: "default", selected: "network_profile", refusal: null },
                named: { profiles: ["default", "kids"], sources: [] },
              },
            ],
          },
        ],
      },
      {
        method: "GET",
        path: "/devices",
        body: {
          items: [
            {
              key: "192.168.10.99",
              edge: "e1",
              mac: null,
              macs: [],
              addresses: ["192.168.10.99"],
              queries: 12,
              blocked: 3,
              last_seen: "2026-12-19T05:00:00Z",
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/edges", body: { items: [{ id: "e1", name: "Home gateway" }], next_cursor: null } },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/writes", body: [] },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [{ id: "default", name: "Default", upstream_group: "cf" }], next_cursor: null },
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      {
        method: "GET",
        path: "/temp-allows",
        body: {
          items: [
            {
              edge: "e1",
              allow_id: "a1",
              device: "aa:bb:cc:dd:ee:10",
              device_id: "c1",
              source_addr: "192.168.10.20",
              kind: "dns",
              target: "allowed.example",
              profile: "default",
              state: "active",
              revoke_pending: false,
              expires_at: "2026-12-19T06:00:00Z",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/allow-grants",
        body: {
          items: [
            {
              id: "g1",
              edge: "e1",
              record: "r1",
              source_addr: "192.168.10.20",
              device: "aa:bb:cc:dd:ee:10",
              target: "blocked.example",
              subdomains: false,
              requested_at: "2026-12-19T05:00:00Z",
              expires_at: "2026-12-19T06:00:00Z",
              state: "refused",
              refusal: "bypass_off",
              alert_id: 99,
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/clients");
    expect(await screen.findByText("Family tablet")).toBeInTheDocument();
    // The query log has this address, but no client of UniFi has it.
    expect(await screen.findByText(/^Showing 1 client /)).toBeInTheDocument();
    expect(screen.queryByText("192.168.10.99")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: /Family tablet/i }));
    expect(await screen.findByText("allowed.example")).toBeInTheDocument();
    expect(screen.getByText("Refused")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "View alert" })).toHaveAttribute("href", "/alerts/99");

    // Navigate to Profiles -> New profile and verify reserved "none" ID is rejected.
    fireEvent.click(screen.getByRole("link", { name: "Profiles" }));
    fireEvent.click(await screen.findByRole("link", { name: /New profile/i }));
    fireEvent.change(await screen.findByLabelText("Profile name"), { target: { value: "None" } });
    fireEvent.change(screen.getByLabelText("Profile ID"), { target: { value: "none" } });
    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    expect(await screen.findByText(/reserved/i)).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST" && c.path === "/profiles")).toBe(false);
  });

  it("renders dns_redirect_exposure details and escaped steps in live Alert inspector", async () => {
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [{ id: "e1", name: "Home gateway" }], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/55",
        body: {
          alert: {
            id: 55,
            kind: "dns_redirect_exposure",
            dedupe_key: "dns_redirect_exposure:e1:lan:ipv4:2026-12-19T05:00:00Z",
            title: "Home gateway · Possible IPv4 DNS exposure",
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
              steps: ["Detected missing rule", "Recreated IPv4 DNAT rule"],
            },
          },
          history: [{ at: "2026-12-19T05:01:00Z", change: "raised", detail: null }],
          history_dropped: 0,
        },
      },
    ]);

    renderLive("/alerts/55");
    expect(await screen.findByText(/after 60 seconds without verified uninterrupted gateway firewall protection/i)).toBeInTheDocument();
    expect(screen.getByText("Recorded steps")).toBeInTheDocument();
    expect(screen.getByText("Detected missing rule")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText("Recreated IPv4 DNAT rule")).toBeInTheDocument());
  });

  it("preserves stored intent and detects revision drift when editing profiles and gateways, and passes controller revision", async () => {
    let profileRevision = "p-rev-1";
    let profileStored: Record<string, unknown> = {
      id: "home",
      name: "Home",
      dns_name: "home",
      colour: "teal",
      upstream_group: "cf",
      block: [],
      allow: [],
      ttl: { min: 30, max: 600 },
    };
    const putProfileCalls: { body: unknown; baseRevision: string | null }[] = [];
    const putEdgeCalls: { body: unknown; baseRevision: string | null }[] = [];
    const putControllerCalls: { revision: string | null }[] = [];

    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: () => ({
          items: [
            {
              ...profileStored,
              query_log: "all",
              block_response: { type: "null_ip", ttl: 10 },
              temporary_allows: { self_service: false, ips: false, max_duration: "1d" },
            },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/profiles/home/resolved",
        body: () => ({
          stored: profileStored,
          effective: {
            ...profileStored,
            query_log: "all",
            block_response: { type: "null_ip", ttl: 10 },
            temporary_allows: { self_service: false, ips: false, max_duration: "1d" },
          },
          inherited: { query_log: "all", block_response: { type: "null_ip", ttl: 10 } },
          revision: profileRevision,
        }),
      },
      {
        method: "PUT",
        path: "/profiles/home",
        body: (c: Call) => {
          putProfileCalls.push({ body: c.body, baseRevision: c.query.get("base_revision") });
          profileStored = c.body as Record<string, unknown>;
          profileRevision = "p-rev-2";
          return { ok: true };
        },
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e1",
              name: "Home gateway",
              key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
              auto_update: true,
              firewall: { ack_wait_ms: 20 },
              status: { edge: "e1", online: true, last_seen: "2026-12-19T05:00:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges/e1/status",
        body: { edge: "e1", name: "Home gateway", online: true, last_seen: "2026-12-19T05:00:00Z", conditions: [] },
      },
      {
        method: "GET",
        path: "/edges/e1/resolved",
        body: {
          stored: { id: "e1", name: "Home gateway", key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
          effective: {
            id: "e1",
            name: "Home gateway",
            key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            auto_update: true,
            firewall: { ack_wait_ms: 20 },
          },
          inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
          revision: "e-rev-1",
        },
      },
      {
        method: "PUT",
        path: "/edges/e1",
        body: (c: Call) => {
          putEdgeCalls.push({ body: c.body, baseRevision: c.query.get("base_revision") });
          return { ok: true };
        },
      },
      {
        method: "GET",
        path: "/unifi/controllers",
        body: [
          {
            edge: "e1",
            generation: "gen-7",
            updated_at: "2026-12-19T05:00:00Z",
            url: "https://192.168.1.1",
            api_key_secret: "unifi-key",
            trust_store: null,
            pin_sha256: null,
            refresh_s: 300,
            max_age_s: 86400,
          },
        ],
      },
      {
        method: "PUT",
        path: "/unifi/controllers/e1",
        body: (c: Call) => {
          putControllerCalls.push({ revision: c.query.get("revision") });
          return { ok: true };
        },
      },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/network-policies", body: [] },
      { method: "GET", path: "/secrets", body: { items: [{ name: "unifi-key" }] } },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
    ]);

    // 1. Profile rename preserves stored overrides (ttl) without pinning inherited query_log/block_response/temporary_allows.
    renderLive("/profiles/home/settings");
    const nameInput = await screen.findByLabelText("Profile name");
    fireEvent.change(nameInput, { target: { value: "Main Home" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(putProfileCalls).toHaveLength(1);
    expect(putProfileCalls[0]?.baseRevision).toBe("p-rev-1");
    const sentProfile = putProfileCalls[0]?.body as Record<string, unknown>;
    expect(sentProfile.name).toBe("Main Home");
    expect(sentProfile.ttl).toEqual({ min: 30, max: 600 });
    expect(sentProfile.query_log).toBeUndefined();
    expect(sentProfile.block_response).toBeUndefined();
    expect(sentProfile.temporary_allows).toBeUndefined();

    // 2. Concurrent profile change triggers conflict warning before overwriting.
    profileRevision = "p-rev-other";
    profileStored = { ...profileStored, ttl: { min: 60, max: 600 } };
    fireEvent.change(await screen.findByLabelText("Profile name"), { target: { value: "Home 2" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile changed elsewhere")).toBeInTheDocument();
    expect(putProfileCalls).toHaveLength(1);
    // Cancel the conflicted draft so we can navigate cleanly to UniFi Devices.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // 3. Gateway rename sends only stored intent with base_revision, and controller save sends generation@updated_at.
    fireEvent.click(screen.getByRole("link", { name: "UniFi Devices" }));
    fireEvent.click(await screen.findByRole("link", { name: /Home gateway/i }));
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    const gwName = await screen.findByLabelText("Gateway name");
    fireEvent.change(gwName, { target: { value: "Primary gateway" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(putEdgeCalls).toHaveLength(1);
    expect(putEdgeCalls[0]?.baseRevision).toBe("e-rev-1");
    const sentEdge = putEdgeCalls[0]?.body as Record<string, unknown>;
    expect(sentEdge.name).toBe("Primary gateway");
    expect(sentEdge.auto_update).toBeUndefined();
    expect(sentEdge.firewall).toBeUndefined();

    const urlInput = screen.getByLabelText("Console URL");
    fireEvent.change(urlInput, { target: { value: "https://192.168.1.2" } });
    fireEvent.click(screen.getByRole("button", { name: "Save controller" }));
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    expect(await screen.findByText("UniFi controller saved")).toBeInTheDocument();
    expect(putControllerCalls).toEqual([{ revision: "gen-7@2026-12-19T05:00:00Z" }]);
  });

  it("isolates allows by device identity, guards conflicting defaults, and renders temporary_allow_refused name", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          {
            edge: "e1",
            generation: "g1",
            id: "c1",
            mac: "aa:bb:cc:dd:ee:01",
            name: "Device A",
            hostname: "dev-a",
            ips: ["10.0.0.5"],
            network_id: "lan",
            active: true,
            wired: false,
            groups: [],
            profiles: ["home", "kids"],
            allowed: [],
            effective: [
              {
                ordinary: { profile: null, selected: null, refusal: "conflicting_device_profiles" },
                named: { profiles: [], sources: [] },
              },
            ],
          },
        ],
      },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [{ id: "e1", name: "Home gateway" }], next_cursor: null } },
      { method: "GET", path: "/unifi/networks", body: [] },
      {
        method: "GET",
        path: "/unifi/status",
        body: {
          edges: [
            {
              edge: "e1",
              name: "Home gateway",
              controller: { edge: "e1", url: "https://unifi.example", site: "default", generation: "g1" },
              ready: true,
              state: "active",
              site: { freshness: "fresh", clients_left_out: 0 },
              last_complete_read: {
                at: "2026-12-19T05:00:00Z",
                capabilities: { groups: true, tags: true },
              },
            },
          ],
        },
      },
      { method: "GET", path: "/unifi/writes", body: [] },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            { id: "home", name: "Home", upstream_group: "cf" },
            { id: "kids", name: "Kids", upstream_group: "cf" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/temp-allows",
        body: {
          items: [
            {
              edge: "e1",
              allow_id: "allow-other",
              device: "aa:bb:cc:dd:ee:99",
              device_id: "c-other",
              source_addr: "10.0.0.5",
              kind: "dns",
              target: "other-device.example",
              profile: "home",
              state: "active",
              revoke_pending: false,
              expires_at: "2026-12-19T06:00:00Z",
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/77",
        body: {
          alert: {
            id: 77,
            kind: "temporary_allow_refused",
            dedupe_key: "temporary_allow_refused:e1:g77",
            title: "Temporary allow refused",
            type: "operational",
            area: "health",
            severity: "warning",
            edge: "e1",
            first_seen: "2026-12-19T05:00:00Z",
            last_seen: "2026-12-19T05:00:00Z",
            count: 1,
            state: "open",
            resolved_by_hand: false,
            details: { name: "blocked-name.example", reason: "self-service off", device: "aa:bb:cc:dd:ee:01" },
          },
          history: [],
          history_dropped: 0,
        },
      },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/clients/e1%7Cc1");
    expect(await screen.findByText("No active temporary allows or recent grants.")).toBeInTheDocument();
    expect(screen.queryByText("other-device.example")).not.toBeInTheDocument();

    // Settings tab flags conflicting default profiles and blocks saving until resolved.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText("Conflicting default profiles")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("combobox", { name: "Additional profiles" }));
    const home = await screen.findByRole("option", { name: "Home" });
    fireEvent.pointerDown(home);
    fireEvent.click(home);
    expect(home).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(home, { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "Queue UniFi change" }));
    expect(await screen.findByText(/Choose a single default profile/i)).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST" && c.path === "/unifi/writes")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // Refused allow alert renders details.name emitted by Core.
    window.history.pushState(null, "", "/alerts/77");
    window.dispatchEvent(new PopStateEvent("popstate"));
    expect(await screen.findByText("blocked-name.example")).toBeInTheDocument();
  });

  describe("live gateway creation route and legal edge ID 'new' (#1064)", () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });

    it("registers, opens, edits, reloads, and navigates Back with gateway ID 'new' without colliding with /new/unifi", async () => {
      const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
      const existingKey = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
      const newKey = "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=";
      const edgesById = new Map<string, Record<string, unknown>>([
        [
          "e1",
          {
            id: "e1",
            name: "Home gateway",
            key: existingKey,
            auto_update: true,
            firewall: { ack_wait_ms: 20 },
            status: { edge: "e1", online: true, last_seen: "2026-12-19T05:00:00Z", conditions: [] },
          },
        ],
      ]);
      const revisionById = new Map<string, string>([["e1", "e-rev-1"]]);
      const putCalls: { id: string; body: Record<string, unknown>; baseRevision: string | null }[] = [];

      const routes: Route[] = [
        {
          method: "GET",
          path: "/edges",
          pure: true,
          body: () => ({ items: Array.from(edgesById.values()), next_cursor: null }),
        },
        {
          method: "GET",
          path: "/edges/pending",
          pure: true,
          body: {
            items: [
              {
                key: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                key_path: "pending",
                addr: "192.168.1.2:41234",
                claimed_name: "Garage",
                first_seen: "2026-12-19T04:00:00Z",
                last_seen: "2026-12-19T05:00:00Z",
              },
            ],
            next_cursor: null,
          },
        },
        {
          method: "POST",
          path: "/edges",
          body: (c: Call) => {
            const body = c.body as Record<string, unknown>;
            const saved = {
              id: "new",
              name: body.name,
              key: body.key,
              auto_update: true,
              firewall: body.firewall ?? { ack_wait_ms: 20 },
              status: { edge: "new", online: true, last_seen: "2026-12-19T05:00:00Z", conditions: [] },
            };
            edgesById.set("new", saved);
            revisionById.set("new", "new-rev-1");
            return reply(201, { id: "new", entity: saved, warnings: [] });
          },
        },
        {
          method: "GET",
          path: /^\/edges\/([^/]+)\/status$/,
          pure: true,
          body: (c: Call) => {
            const id = decodeURIComponent(c.path.slice("/edges/".length, -"/status".length));
            const edge = edgesById.get(id);
            if (!edge) return reply(404, { error: { code: "not_found", message: "not found" } });
            return {
              edge: id,
              name: edge.name,
              online: true,
              last_seen: "2026-12-19T05:00:00Z",
              conditions: [],
              alert_after_s: 300,
              release_state: { running: "0.9.0", offered: "0.9.0", next: "none" },
              requests: [],
              events: [],
            };
          },
        },
        {
          method: "GET",
          path: /^\/edges\/([^/]+)\/resolved$/,
          pure: true,
          body: (c: Call) => {
            const id = decodeURIComponent(c.path.slice("/edges/".length, -"/resolved".length));
            const edge = edgesById.get(id);
            if (!edge) return reply(404, { error: { code: "not_found", message: "not found" } });
            return {
              stored: { id, name: edge.name, key: edge.key },
              effective: edge,
              inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
              revision: revisionById.get(id) ?? "rev-1",
            };
          },
        },
        {
          method: "PUT",
          path: /^\/edges\/([^/]+)$/,
          body: (c: Call) => {
            const id = decodeURIComponent(c.path.slice("/edges/".length));
            const body = c.body as Record<string, unknown>;
            putCalls.push({ id, body, baseRevision: c.query.get("base_revision") });
            const cur = edgesById.get(id) ?? {};
            edgesById.set(id, { ...cur, ...body });
            revisionById.set(id, `${id}-rev-${putCalls.length + 1}`);
            return { ok: true };
          },
        },
        { method: "GET", path: "/unifi/devices", pure: true, body: [] },
        { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
        { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
        { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
        { method: "GET", path: "/unifi/writes", pure: true, body: [] },
        { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
        { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
        { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
        { method: "GET", path: "/allow-grants", pure: true, body: { items: [], next_cursor: null } },
        { method: "GET", path: "/secrets", pure: true, body: { items: [] } },
        { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
        {
          method: "GET",
          path: "/settings",
          pure: true,
          body: { version: "s1", stored: [], release_keys: [], settings: { edge_api: { port: 7443 } }, lanca: { zones: [], fingerprint: "", clock_synced: true, listeners: [] } },
        },
      ];

      mockApi(routes);
      const first = renderLive("/unifi");
      expect(await screen.findByText("Home gateway")).toBeInTheDocument();

      // PendingKeysBanner "Review keys" opens /new/unifi (not /unifi/new).
      fireEvent.click(screen.getByRole("button", { name: "Review keys" }));
      await waitFor(() => expect(window.location.pathname).toBe("/new/gateway"));
      let inspector = await screen.findByRole("complementary", { name: "Details" });
      expect(within(inspector).getByText("New gateway", { selector: "strong" })).toBeInTheDocument();
      fireEvent.click(within(inspector).getByRole("button", { name: "Close details" }));
      await waitFor(() => expect(window.location.pathname).toBe("/unifi"));

      // Click "New gateway" -> /new/unifi, register gateway receiving ID "new".
      fireEvent.click(screen.getByRole("link", { name: /New gateway/i }));
      await waitFor(() => expect(window.location.pathname).toBe("/new/gateway"));
      inspector = await screen.findByRole("complementary", { name: "Details" });
      const registerSection = within(inspector)
        .getByRole("heading", { name: "Register by fingerprint" })
        .closest("section")!;
      fireEvent.change(within(registerSection).getByLabelText("Gateway name"), { target: { value: "New" } });
      fireEvent.change(within(registerSection).getByLabelText("Key fingerprint"), { target: { value: newKey } });
      fireEvent.click(within(registerSection).getByRole("button", { name: "Register gateway" }));

      expect(await screen.findByText("Gateway registered")).toBeInTheDocument();
      await waitFor(() => expect(window.location.pathname).toBe("/unifi/new"));

      // Opens saved gateway "new" (Overview tab with Gateway ID "new"), NOT the registration form.
      inspector = await screen.findByRole("complementary", { name: "Details" });
      expect(await within(inspector).findByRole("heading", { name: "New" })).toBeInTheDocument();
      expect(within(inspector).getByText("Gateway ID").nextElementSibling).toHaveTextContent("new");
      expect(within(inspector).queryByText("Register by fingerprint")).not.toBeInTheDocument();

      // Edit gateway "new" on Settings tab.
      fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
      await waitFor(() => expect(window.location.pathname).toBe("/unifi/new/settings"));
      const gwNameInput = await within(inspector).findByLabelText<HTMLInputElement>("Gateway name");
      expect(gwNameInput.value).toBe("New");
      fireEvent.change(gwNameInput, { target: { value: "New Gateway Renamed" } });
      fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
      expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
      expect(putCalls).toHaveLength(1);
      expect(putCalls[0]?.id).toBe("new");
      expect(putCalls[0]?.baseRevision).toBe("new-rev-1");

      const stepBackTo = async (expectedPath: string) => {
        window.history.back();
        await waitFor(() => expect(window.location.pathname).toBe(expectedPath));
      };

      // Navigate Back to /new/unifi (registration form) and Back to /unifi (closed).
      await stepBackTo("/new/gateway");
      inspector = await screen.findByRole("complementary", { name: "Details" });
      expect(await within(inspector).findByText("New gateway", { selector: "strong" })).toBeInTheDocument();
      const gatewaysTable = screen.getByRole("table", { name: "UniFi Devices" });
      const renamedRow = within(gatewaysTable).getByRole("link", { name: "New Gateway Renamed" });
      expect(renamedRow).toHaveAttribute("href", "/unifi/new");
      expect(renamedRow.closest("tr")).not.toHaveAttribute("aria-selected", "true");

      await stepBackTo("/unifi");
      await waitFor(() => expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument());
      expect(confirmSpy).not.toHaveBeenCalled();

      // Open gateway "new" from list, switch to Home gateway, then press Back to return to saved gateway "new".
      fireEvent.click(renamedRow);
      await waitFor(() => expect(window.location.pathname).toBe("/unifi/new"));
      inspector = await screen.findByRole("complementary", { name: "Details" });
      expect(await within(inspector).findByRole("heading", { name: "New Gateway Renamed" })).toBeInTheDocument();
      expect(within(inspector).getByText("Gateway ID").nextElementSibling).toHaveTextContent("new");

      fireEvent.click(within(gatewaysTable).getByRole("link", { name: "Home gateway" }));
      await waitFor(() => expect(window.location.pathname).toBe("/unifi/e1"));
      expect(await within(inspector).findByRole("heading", { name: "Home gateway" })).toBeInTheDocument();

      await stepBackTo("/unifi/new");
      inspector = await screen.findByRole("complementary", { name: "Details" });
      expect(await within(inspector).findByRole("heading", { name: "New Gateway Renamed" })).toBeInTheDocument();
      expect(within(inspector).queryByText("Register by fingerprint")).not.toBeInTheDocument();
      first.unmount();

      // Reload at /unifi/new and /unifi/new/settings reopens the saved gateway, not the registration form.
      mockApi(routes);
      const reloaded = renderLive("/unifi/new");
      inspector = await screen.findByRole("complementary", { name: "Details" });
      expect(await within(inspector).findByRole("heading", { name: "New Gateway Renamed" })).toBeInTheDocument();
      expect(within(inspector).getByText("Gateway ID").nextElementSibling).toHaveTextContent("new");
      expect(within(inspector).queryByText("Register by fingerprint")).not.toBeInTheDocument();
      reloaded.unmount();

      mockApi(routes);
      const reloadedSettings = renderLive("/unifi/new/settings");
      inspector = await screen.findByRole("complementary", { name: "Details" });
      expect((await within(inspector).findByLabelText<HTMLInputElement>("Gateway name")).value).toBe(
        "New Gateway Renamed",
      );
      expect(within(inspector).queryByText("Register by fingerprint")).not.toBeInTheDocument();
      reloadedSettings.unmount();

      // Direct load/reload of /new/unifi opens the registration form even when a gateway with ID "new" exists.
      mockApi(routes);
      const reloadedCreate = renderLive("/new/gateway");
      inspector = await screen.findByRole("complementary", { name: "Details" });
      expect(await within(inspector).findByText("New gateway", { selector: "strong" })).toBeInTheDocument();
      expect(within(inspector).getByRole("heading", { name: "Register by fingerprint" })).toBeInTheDocument();
      reloadedCreate.unmount();
    });
  });
});
