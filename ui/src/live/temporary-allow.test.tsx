import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeBlockedDetail(overrides: Record<string, unknown> = {}) {
  return {
    id: "2026121910_e-home_boot1_7",
    ts: "2026-12-19T10:00:00Z",
    edge: "e-home",
    boot: "boot1",
    seq: 7,
    listener: "lan",
    proto: "udp",
    source_addr: "192.0.2.20",
    device: "aa:bb:cc:dd:ee:01",
    device_id: "c-tablet",
    device_key: "mac:aa:bb:cc:dd:ee:01",
    mac: "aa:bb:cc:dd:ee:01",
    network: "lan",
    profile: "home",
    selected: "network_profile",
    assignment: "asgn-1",
    refusal: null,
    qname: "ads.example",
    qtype: "A",
    rcode: "NOERROR",
    decision: "block",
    reason: { step: 3, bundle: "block-common", key: "ads.example", kind: "exact", stage: "query", block_id: "blk-7" },
    answers: ["0.0.0.0"],
    targets: [],
    cname: [],
    tc: false,
    do: false,
    truncated: false,
    answer_missing: false,
    incomplete: false,
    answer_id: null,
    cold_unchecked: [],
    context: {
      profile_selection: { listener: "lan", reason: "network_profile" },
      policy: { edge_config: "cfg-1", edge_config_recorded: "cfg-1", bundles: {} },
      since: { profile_changed: false, bundle_changed: [], complete: true },
    },
    device_context: { name: "Family tablet" },
    temporary_allow: {
      eligible: true,
      governing_profiles: [{ id: "home", name: "Home", max_duration_s: 72 * 3600 }],
      max_duration_s: 72 * 3600,
    },
    response: { incomplete: false, approximate: false, records: ["ads.example. 10 IN A 0.0.0.0"], decoded: null },
    answer: null,
    attribution: null,
    would_blocks: [],
    lookups: [],
    trace: null,
    async_waterfall: null,
    ...overrides,
  };
}

async function selectChoiceOption(comboName: RegExp | string, optionName: RegExp | string) {
  const combo = screen.getByRole("combobox", { name: comboName });
  fireEvent.click(combo);
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}

describe("live temporary allows from blocked queries (#1059)", () => {
  it("requests a bounded temporary allow from Core eligibility without fetching gateway temp-allows and marks it pending", async () => {
    const detail = makeBlockedDetail({
      temporary_allow: {
        eligible: true,
        governing_profiles: [
          { id: "home", name: "Home", max_duration_s: 72 * 3600 },
          { id: "kids", name: "Kids", max_duration_s: 3600 },
        ],
        max_duration_s: 3600,
        limiting_profile: "kids",
        limiting_profile_name: "Kids",
      },
    });
    const postCalls: unknown[] = [];
    let tempAllowsCalls = 0;
    let grants: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-12-19T10:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            {
              id: "home",
              name: "Home",
              upstream_group: "cf",
              temporary_allows: { self_service: true, ips: true, max_duration: "72h" },
            },
            {
              id: "kids",
              name: "Kids",
              upstream_group: "cf",
              temporary_allows: { self_service: true, ips: false, max_duration: "1h" },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/temp-allows",
        body: () => {
          tempAllowsCalls += 1;
          return { items: [], next_cursor: null };
        },
      },
      { method: "GET", path: "/allow-grants", body: () => ({ items: grants, next_cursor: null }) },
      {
        method: "POST",
        path: "/edges/e-home/allows",
        body: (c: Call) => {
          postCalls.push(c.body);
          const body = c.body as { record: string; duration_s: number; subdomains?: boolean };
          const grant = {
            id: "g-0123456789ab",
            edge: "e-home",
            record: body.record,
            source_addr: "192.0.2.20",
            device: "aa:bb:cc:dd:ee:01",
            device_id: "c-tablet",
            target: "ads.example",
            subdomains: Boolean(body.subdomains),
            block_id: "blk-7",
            profile: "home",
            requested_at: "2026-12-19T10:05:00Z",
            expires_at: "2099-01-01T00:00:00Z",
            state: "requested",
            refusal: null,
            reported_at: null,
          };
          grants = [grant];
          return { grant, created: true };
        },
      },
    ]);

    renderLive(`/queries/${detail.id}`);
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Allow temporarily" })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: "Allow temporarily" }));

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Home, Kids \(max 1h\)/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/Limited to 1 hour by Kids/i)).toBeInTheDocument();

    // Duration dropdown is bounded by the strictest governing profile (1 hour).
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Duration" }));
    expect(await screen.findByRole("option", { name: "1 hour" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "4 hours" })).not.toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "72 hours" })).not.toBeInTheDocument();
    const thirtyMin = screen.getByRole("option", { name: "30 minutes" });
    fireEvent.pointerDown(thirtyMin);
    fireEvent.mouseUp(thirtyMin);
    fireEvent.click(thirtyMin);

    fireEvent.click(within(dialog).getByRole("checkbox", { name: /Also allow subdomains/i }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Allow temporarily" }));

    expect(await screen.findByText(/Temporary allow requested; awaiting gateway confirmation/i)).toBeInTheDocument();
    expect(postCalls).toEqual([{ record: detail.id, duration_s: 1800, subdomains: true }]);
    expect(tempAllowsCalls).toBe(0);

    // After refetch, the pending grant appears and the quick action switches to pending/unavailable.
    expect(await screen.findByText("g-0123456789ab")).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Temporary allow pending" })).toHaveAttribute("aria-disabled", "true");
  });

  it("distinguishes pending, refused, acknowledged, revoke-pending, ended, expired, and revoked states and links refusal alert", async () => {
    const detail = makeBlockedDetail();
    mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-12-19T10:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            {
              id: "home",
              name: "Home Profile",
              upstream_group: "cf",
              temporary_allows: { self_service: true, ips: true, max_duration: "72h" },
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
              id: "g-pending",
              edge: "e-home",
              record: detail.id,
              source_addr: "192.0.2.20",
              device: "aa:bb:cc:dd:ee:01",
              target: "ads.example",
              subdomains: false,
              profile: "home",
              requested_at: "2026-12-19T10:05:00Z",
              expires_at: "2099-01-01T00:00:00Z",
              state: "requested",
            },
            {
              id: "g-refused",
              edge: "e-home",
              record: detail.id,
              source_addr: "192.0.2.20",
              device: "aa:bb:cc:dd:ee:01",
              target: "ads.example",
              subdomains: false,
              profile: "home",
              requested_at: "2026-12-19T10:04:00Z",
              expires_at: "2099-01-01T00:00:00Z",
              reported_at: "2026-12-19T10:04:05Z",
              state: "refused",
              refusal: "bypass_off",
              alert_id: 412,
            },
            {
              id: "g-ack-active",
              edge: "e-home",
              record: detail.id,
              source_addr: "192.0.2.20",
              device: "aa:bb:cc:dd:ee:01",
              target: "ads.example",
              subdomains: false,
              profile: "home",
              requested_at: "2026-12-19T10:03:00Z",
              expires_at: "2099-01-01T00:00:00Z",
              reported_at: "2026-12-19T10:03:02Z",
              state: "made",
              allow_state: "active",
            },
            {
              id: "g-ack-revpending",
              edge: "e-home",
              record: detail.id,
              source_addr: "192.0.2.20",
              device: "aa:bb:cc:dd:ee:01",
              target: "ads.example",
              subdomains: false,
              profile: "home",
              requested_at: "2026-12-19T10:02:30Z",
              expires_at: "2099-01-01T00:00:00Z",
              reported_at: "2026-12-19T10:02:32Z",
              state: "made",
              allow_state: "revoke_pending",
            },
            {
              id: "g-ack-ended",
              edge: "e-home",
              record: detail.id,
              source_addr: "192.0.2.20",
              device: "aa:bb:cc:dd:ee:01",
              target: "ads.example",
              subdomains: false,
              profile: "home",
              requested_at: "2026-12-19T10:01:00Z",
              expires_at: "2099-01-01T00:00:00Z",
              reported_at: "2026-12-19T10:01:02Z",
              state: "made",
              allow_state: "ended",
            },
            {
              id: "g-expired",
              edge: "e-home",
              record: detail.id,
              source_addr: "192.0.2.20",
              device: "aa:bb:cc:dd:ee:01",
              target: "ads.example",
              subdomains: false,
              profile: "home",
              requested_at: "2026-12-19T09:00:00Z",
              expires_at: "2026-12-19T09:15:00Z",
              state: "expired",
            },
            {
              id: "g-revoked",
              edge: "e-home",
              record: detail.id,
              source_addr: "192.0.2.20",
              device: "aa:bb:cc:dd:ee:01",
              target: "ads.example",
              subdomains: false,
              profile: "home",
              requested_at: "2026-12-19T08:00:00Z",
              expires_at: "2026-12-19T08:15:00Z",
              state: "revoked",
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive(`/queries/${detail.id}`);
    expect(await screen.findByText("g-pending")).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();
    expect(screen.getByText("Refused")).toBeInTheDocument();
    expect(screen.getByText("Acknowledged")).toBeInTheDocument();
    expect(screen.getByText("Acknowledged · Revoke pending")).toBeInTheDocument();
    expect(screen.getByText("Ended")).toBeInTheDocument();
    expect(screen.getByText("Expired")).toBeInTheDocument();
    expect(screen.getByText("Revoked")).toBeInTheDocument();
    expect(screen.getAllByText("Home Profile").length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: /Refused temporary allow alert #412/i })).toHaveAttribute(
      "href",
      "/alerts/412",
    );
    // Only Pending and Acknowledged (active) rows offer Revoke.
    expect(screen.getAllByRole("button", { name: "Revoke" })).toHaveLength(2);
  });

  it("queues and revokes a temporary allow while the gateway is offline, and surfaces stale record 404 refusals", async () => {
    const detail = makeBlockedDetail({ id: "2026121910_e-off_boot1_9", edge: "e-off" });
    let failStale = false;
    let grants: Record<string, unknown>[] = [];
    const revoked: string[] = [];

    mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-off",
              name: "Branch gateway",
              status: { edge: "e-off", online: false, last_seen: "2026-12-19T09:00:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            {
              id: "home",
              name: "Home",
              upstream_group: "cf",
              temporary_allows: { self_service: true, ips: true, max_duration: "72h" },
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/allow-grants", body: () => ({ items: grants, next_cursor: null }) },
      {
        method: "POST",
        path: "/edges/e-off/allows",
        refuses: true,
        body: () => {
          if (failStale) {
            return reply(404, {
              error: {
                code: "not_found",
                message: "no such record (it may be past the query log's retention)",
              },
            });
          }
          const grant = {
            id: "g-offline-001",
            edge: "e-off",
            record: detail.id,
            source_addr: "192.0.2.20",
            device: "aa:bb:cc:dd:ee:01",
            target: "ads.example",
            subdomains: false,
            block_id: "blk-7",
            profile: "home",
            requested_at: "2026-12-19T10:05:00Z",
            expires_at: "2099-01-01T00:00:00Z",
            state: "requested",
          };
          grants = [grant];
          return { grant, created: true };
        },
      },
      {
        method: "POST",
        path: "/edges/e-off/allows/g-offline-001/revoke",
        body: () => {
          revoked.push("g-offline-001");
          grants = grants.map((g) => ({ ...g, state: "revoked" }));
          return { request_id: "req-rev-1" };
        },
      },
    ]);

    renderLive(`/queries/${detail.id}`);
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Allow temporarily" })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: "Allow temporarily" }));

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Gateway offline")).toBeInTheDocument();
    await selectChoiceOption("Duration", "72 hours");
    fireEvent.click(within(dialog).getByRole("button", { name: "Allow temporarily" }));

    expect(await screen.findByText(/Temporary allow queued \(gateway offline\)/i)).toBeInTheDocument();
    expect(await screen.findByText(/Queued on Core while this gateway is offline/i)).toBeInTheDocument();

    // Revoke the pending grant while the gateway is still offline.
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("Pending temporary allow revoked")).toBeInTheDocument();
    expect(revoked).toEqual(["g-offline-001"]);
    expect(await screen.findByText("Revoked")).toBeInTheDocument();

    // Now the record aged out of retention: Core returns 404 and the dialog stays open with the error.
    failStale = true;
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Allow temporarily" })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: "Allow temporarily" }));
    const retryDialog = await screen.findByRole("dialog");
    fireEvent.click(within(retryDialog).getByRole("button", { name: "Allow temporarily" }));
    expect(await within(retryDialog).findByText(/past the query log's retention/i)).toBeInTheDocument();
  });

  it("blocks requesting when Core marks temporary_allow ineligible", async () => {
    const noMacDetail = makeBlockedDetail({
      id: "2026121910_e-home_boot1_11",
      mac: null,
      device: null,
      temporary_allow: {
        eligible: false,
        reason: "the blocked query has no verified device MAC address under this gateway's UniFi controller",
        governing_profiles: [],
      },
    });
    mockApi([
      { method: "GET", path: `/logs/${noMacDetail.id}`, body: noMacDetail },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e-home", name: "Home gateway", status: { edge: "e-home", online: true, conditions: [] } }], next_cursor: null },
      },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
    ]);

    renderLive(`/queries/${noMacDetail.id}`);
    const allowBtn = await screen.findByRole("button", { name: "Allow temporarily" });
    expect(allowBtn).toHaveAttribute("aria-disabled", "true");
    fireEvent.focus(allowBtn);
    expect(
      await screen.findByText(/no verified device MAC address under this gateway's UniFi controller/i),
    ).toBeInTheDocument();
  });

  it("revokes pending grants in client inspector, shows revoke_pending without Revoke, and hides revoked/ended made grants", async () => {
    let grants: Record<string, unknown>[] = [
      {
        id: "g-client-pend",
        edge: "e-off",
        record: "2026121910_e-off_boot1_9",
        source_addr: "192.0.2.20",
        device: "aa:bb:cc:dd:ee:01",
        device_id: "c1",
        target: "ads.example",
        subdomains: false,
        profile: "home",
        requested_at: "2026-12-19T10:05:00Z",
        expires_at: "2099-01-01T00:00:00Z",
        state: "requested",
      },
      {
        id: "g-client-revpending",
        edge: "e-off",
        record: "2026121910_e-off_boot1_10",
        source_addr: "192.0.2.20",
        device: "aa:bb:cc:dd:ee:01",
        device_id: "c1",
        target: "revpending.example",
        subdomains: false,
        profile: "home",
        requested_at: "2026-12-19T10:04:00Z",
        expires_at: "2099-01-01T00:00:00Z",
        state: "made",
        allow_state: "revoke_pending",
      },
      {
        id: "g-client-already-revoked",
        edge: "e-off",
        record: "2026121910_e-off_boot1_11",
        source_addr: "192.0.2.20",
        device: "aa:bb:cc:dd:ee:01",
        device_id: "c1",
        target: "already-revoked.example",
        subdomains: false,
        profile: "home",
        requested_at: "2026-12-19T10:03:00Z",
        expires_at: "2099-01-01T00:00:00Z",
        state: "made",
        allow_state: "revoked",
      },
      {
        id: "g-client-ended",
        edge: "e-off",
        record: "2026121910_e-off_boot1_12",
        source_addr: "192.0.2.20",
        device: "aa:bb:cc:dd:ee:01",
        device_id: "c1",
        target: "already-ended.example",
        subdomains: false,
        profile: "home",
        requested_at: "2026-12-19T10:02:00Z",
        expires_at: "2099-01-01T00:00:00Z",
        state: "made",
        allow_state: "ended",
      },
    ];
    const revoked: string[] = [];

    mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-off",
              name: "Branch gateway",
              status: { edge: "e-off", online: false, last_seen: "2026-12-19T09:00:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          {
            edge: "e-off",
            generation: "g1",
            id: "c1",
            mac: "aa:bb:cc:dd:ee:01",
            name: "Workshop tablet",
            hostname: "tablet",
            ips: ["192.0.2.20"],
            network_id: "lan",
            active: true,
            wired: false,
            groups: [],
            profiles: [],
            allowed: [],
            effective: [
              {
                ordinary: { profile: "home", selected: "network_profile", refusal: null },
                named: { profiles: ["home"], sources: [] },
              },
            ],
          },
        ],
      },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/writes", body: [] },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [{ id: "home", name: "Home", upstream_group: "cf" }], next_cursor: null },
      },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: () => ({ items: grants, next_cursor: null }) },
      {
        method: "POST",
        path: "/edges/e-off/allows/g-client-pend/revoke",
        body: () => {
          revoked.push("g-client-pend");
          grants = grants.map((g) => (g.id === "g-client-pend" ? { ...g, state: "revoked" } : g));
          return { request_id: "req-rev-2" };
        },
      },
    ]);

    renderLive("/clients/e-off%7Cc1");
    expect(await screen.findByText("Temporary allow pending")).toBeInTheDocument();
    expect(screen.getByText(/Queued on Core while this gateway is offline/i)).toBeInTheDocument();
    expect(screen.getByText("Temporary allow revoke pending")).toBeInTheDocument();
    expect(screen.queryByText("already-revoked.example")).not.toBeInTheDocument();
    expect(screen.queryByText("already-ended.example")).not.toBeInTheDocument();
    // Only the pending grant offers Revoke; revoke_pending does not.
    expect(screen.getAllByRole("button", { name: "Revoke" })).toHaveLength(1);

    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("Pending temporary allow revoked")).toBeInTheDocument();
    expect(revoked).toEqual(["g-client-pend"]);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument());
  });
});

describe("single-switch profile temporary allows reconciliation (#1059)", () => {
  it("uses one switch for names and IP addresses up to 72h while preserving stricter API policies on unrelated edits", async () => {
    let rev = "rev-1";
    let stored: Record<string, unknown> = {
      id: "home",
      name: "Home",
      dns_name: "home",
      colour: "teal",
      upstream_group: "cf",
      block: [],
      allow: [],
      temporary_allows: { self_service: true, ips: false, max_duration: "1h" },
    };
    const puts: Record<string, unknown>[] = [];

    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: () => ({
          items: [
            {
              ...stored,
              temporary_allows: stored.temporary_allows ?? { self_service: false, ips: false, max_duration: "1d" },
            },
            {
              id: "zero-denied",
              name: "Zero Denied",
              dns_name: "zero-denied",
              upstream_group: "cf",
              temporary_allows: { self_service: true, ips: true, max_duration: "0s" },
            },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/profiles/home/resolved",
        body: () => ({
          stored,
          effective: {
            ...stored,
            temporary_allows: stored.temporary_allows ?? { self_service: false, ips: false, max_duration: "1d" },
          },
          inherited: { temporary_allows: { self_service: false, ips: false, max_duration: "1d" } },
          revision: rev,
        }),
      },
      {
        method: "PUT",
        path: "/profiles/home",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          puts.push(body);
          stored = body;
          rev = `rev-${puts.length + 1}`;
          return { ok: true };
        },
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
    ]);

    renderLive("/profiles/home/settings");

    // Table shows accurate Core policy: 1h names only for Home, Off for 0s-denied profile.
    expect(await screen.findByText("Up to 1h (names only)")).toBeInTheDocument();
    const zeroRow = screen.getByText("Zero Denied").closest("tr");
    expect(zeroRow?.textContent).toContain("Off");

    // Single switch only: no separate IP toggle or max duration input.
    const toggle = await screen.findByRole("switch", { name: "Temporary allows" });
    expect(toggle).toHaveAttribute("aria-checked", "true");
    expect(screen.queryByRole("switch", { name: /IP address/i })).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Maximum temporary allow duration/i)).not.toBeInTheDocument();
    expect(screen.getByText("Custom temporary allow limits active")).toBeInTheDocument();

    // 1. Renaming the profile without toggling the switch preserves stricter API policy verbatim.
    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "Home Strict" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(puts[0]?.temporary_allows).toEqual({ self_service: true, ips: false, max_duration: "1h" });

    // 2. Toggling the single switch OFF removes temporary_allows (disables on Core).
    fireEvent.click(screen.getByRole("switch", { name: "Temporary allows" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts).toHaveLength(2));
    expect(puts[1]?.temporary_allows).toBeUndefined();

    // 3. Toggling the single switch ON writes names + IP addresses up to 72h.
    await waitFor(() =>
      expect(screen.getByRole("switch", { name: "Temporary allows" })).toHaveAttribute("aria-checked", "false"),
    );
    fireEvent.click(screen.getByRole("switch", { name: "Temporary allows" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts).toHaveLength(3));
    expect(puts[2]?.temporary_allows).toEqual({ self_service: true, ips: true, max_duration: "72h" });
  });
});
