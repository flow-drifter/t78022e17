import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { applyEvent } from "@/api/events";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { saveEnded } from "@/test/save-bar";
import { LiveApp } from "./app";
import { unifiClientRowId } from "./unifi-identity";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeEdge(id: string, name: string, online: boolean) {
  return {
    id,
    name,
    status: {
      edge: id,
      online,
      last_seen: online ? "2026-12-19T10:05:00Z" : "2026-12-19T09:00:00Z",
      conditions: [],
    },
  };
}

function makeProfile(
  id: string,
  name: string,
  temporary_allows: Record<string, unknown> = { self_service: true, ips: true, max_duration: "72h" },
) {
  return { id, name, upstream_group: "cf", temporary_allows };
}

function makeGrant(id: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    edge: "e-home",
    record: "2026121910_e-home_boot1_7",
    source_addr: "192.0.2.20",
    device: "aa:bb:cc:dd:ee:01",
    target: "ads.example",
    subdomains: false,
    profile: "home",
    requested_at: "2026-12-19T10:05:00Z",
    expires_at: "2099-01-01T00:00:00Z",
    state: "requested",
    ...overrides,
  };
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
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-home", "Home gateway", true)], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            makeProfile("home", "Home"),
            makeProfile("kids", "Kids", { self_service: true, ips: false, max_duration: "1h" }),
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
          const grant = makeGrant("g-0123456789ab", {
            record: body.record,
            device_id: "c-tablet",
            subdomains: Boolean(body.subdomains),
            block_id: "blk-7",
            refusal: null,
            reported_at: null,
          });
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

    expect(await screen.findByText("g-0123456789ab")).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Temporary allow pending" })).toHaveAttribute("aria-disabled", "true");
  });

  it("distinguishes pending, refused, acknowledged, revoke-pending, ended, expired, and revoked states and links refusal alert", async () => {
    const detail = makeBlockedDetail();
    mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-home", "Home gateway", true)], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home Profile")], next_cursor: null } },
      {
        method: "GET",
        path: "/allow-grants",
        body: {
          items: [
            makeGrant("g-pending", { state: "requested" }),
            makeGrant("g-refused", {
              requested_at: "2026-12-19T10:04:00Z",
              reported_at: "2026-12-19T10:04:05Z",
              state: "refused",
              refusal: "bypass_off",
              alert_id: 412,
            }),
            makeGrant("g-ack-active", {
              requested_at: "2026-12-19T10:03:00Z",
              reported_at: "2026-12-19T10:03:02Z",
              state: "made",
              allow_state: "active",
            }),
            makeGrant("g-ack-revpending", {
              requested_at: "2026-12-19T10:02:30Z",
              reported_at: "2026-12-19T10:02:32Z",
              state: "made",
              allow_state: "revoke_pending",
            }),
            makeGrant("g-ack-ended", {
              requested_at: "2026-12-19T10:01:00Z",
              reported_at: "2026-12-19T10:01:02Z",
              state: "made",
              allow_state: "ended",
            }),
            makeGrant("g-expired", {
              requested_at: "2026-12-19T09:00:00Z",
              expires_at: "2026-12-19T09:15:00Z",
              state: "expired",
            }),
            makeGrant("g-revoked", {
              requested_at: "2026-12-19T08:00:00Z",
              expires_at: "2026-12-19T08:15:00Z",
              state: "revoked",
            }),
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive(`/queries/${detail.id}`);
    expect(await screen.findByText("g-pending")).toBeInTheDocument();
    for (const label of [
      "Pending",
      "Refused",
      "Acknowledged",
      "Acknowledged · Revoke pending",
      "Ended",
      "Expired",
      "Revoked",
    ]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
    expect(screen.getAllByText("Home Profile").length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "View alert" })).toHaveAttribute(
      "href",
      "/alerts/412",
    );
    expect(screen.getAllByRole("button", { name: "Revoke" })).toHaveLength(1);
    expect(screen.getAllByRole("button", { name: "Cancel request" })).toHaveLength(1);
  });

  it("queues and revokes a temporary allow while the gateway is offline, and surfaces stale record 404 refusals", async () => {
    const detail = makeBlockedDetail({ id: "2026121910_e-off_boot1_9", edge: "e-off" });
    let failStale = false;
    let grants: Record<string, unknown>[] = [];
    const revoked: string[] = [];

    mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-off", "Branch gateway", false)], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home")], next_cursor: null } },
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
          const grant = makeGrant("g-offline-001", { edge: "e-off", record: detail.id, block_id: "blk-7" });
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

    fireEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    const revokeDialog = await screen.findByRole("dialog");
    expect(within(revokeDialog).getByText("Cancel pending temporary allow?")).toBeInTheDocument();
    expect(within(revokeDialog).getByText(/Branch gateway is currently offline/i)).toBeInTheDocument();
    fireEvent.click(within(revokeDialog).getByRole("button", { name: "Cancel request" }));
    expect(await screen.findByText("Pending temporary allow revoked")).toBeInTheDocument();
    expect(revoked).toEqual(["g-offline-001"]);
    expect(await screen.findByText("Revoked")).toBeInTheDocument();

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
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-home", "Home gateway", true)], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
    ]);

    renderLive(`/queries/${noMacDetail.id}`);
    const allowBtn = await screen.findByRole("button", { name: "Allow temporarily" });
    expect(allowBtn).toHaveAttribute("aria-disabled", "true");
    act(() => allowBtn.focus());
    expect(
      await screen.findByText(/no verified device MAC address under this gateway's UniFi controller/i),
    ).toBeInTheDocument();
  });

  it("revokes pending grants in client inspector, shows revoke_pending without Revoke, and hides revoked/ended made grants", async () => {
    let grants: Record<string, unknown>[] = [
      makeGrant("g-client-pend", { edge: "e-off", record: "2026121910_e-off_boot1_9", device_id: "c1" }),
      makeGrant("g-client-revpending", {
        edge: "e-off",
        record: "2026121910_e-off_boot1_10",
        device_id: "c1",
        target: "revpending.example",
        requested_at: "2026-12-19T10:04:00Z",
        state: "made",
        allow_state: "revoke_pending",
      }),
      makeGrant("g-client-already-revoked", {
        edge: "e-off",
        record: "2026121910_e-off_boot1_11",
        device_id: "c1",
        target: "already-revoked.example",
        requested_at: "2026-12-19T10:03:00Z",
        state: "made",
        allow_state: "revoked",
      }),
      makeGrant("g-client-ended", {
        edge: "e-off",
        record: "2026121910_e-off_boot1_12",
        device_id: "c1",
        target: "already-ended.example",
        requested_at: "2026-12-19T10:02:00Z",
        state: "made",
        allow_state: "ended",
      }),
    ];
    const revoked: string[] = [];

    mockApi([
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-off", "Branch gateway", false)], next_cursor: null } },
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
      { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home")], next_cursor: null } },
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

    renderLive("/client-devices/e-off%7Cc1");
    expect(await screen.findByText("Pending")).toBeInTheDocument();
    expect(screen.getByText(/Queued on Core while this gateway is offline/i)).toBeInTheDocument();
    expect(screen.getByText("Acknowledged · Revoke pending")).toBeInTheDocument();
    expect(screen.queryByText("already-revoked.example")).not.toBeInTheDocument();
    expect(screen.queryByText("already-ended.example")).not.toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Cancel request" })).toHaveLength(1);

    // Cancelling the confirmation dialog sends nothing; confirming cancels once.
    fireEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    const cancelDialog = await screen.findByRole("dialog");
    expect(cancelDialog).toHaveTextContent("Cancel pending temporary allow request?");
    fireEvent.click(within(cancelDialog).getByRole("button", { name: "Cancel" }));
    expect(revoked).toEqual([]);

    fireEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    const confirmDialog = await screen.findByRole("dialog");
    fireEvent.click(within(confirmDialog).getByRole("button", { name: "Cancel request" }));
    expect(await screen.findByText("Pending temporary allow request cancelled")).toBeInTheDocument();
    expect(revoked).toEqual(["g-client-pend"]);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Cancel request" })).not.toBeInTheDocument());
  });

  it("treats failed grant reads as unknown, provides retry, and recovers to either available or active state (#1331)", async () => {
    const detail = makeBlockedDetail();
    let failGrants = true;
    let grants: Record<string, unknown>[] = [];

    const api = mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-home", "Home gateway", true)], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home")], next_cursor: null } },
      {
        method: "GET",
        path: "/allow-grants",
        refuses: true,
        body: () =>
          failGrants
            ? reply(503, { error: { code: "unavailable", message: "grant store busy" } })
            : { items: grants, next_cursor: null },
      },
    ]);

    const { qc } = renderLive(`/queries/${detail.id}`);
    expect(await screen.findByText("Could not load temporary allow requests")).toBeInTheDocument();
    expect(screen.getByText(/Existing temporary allow status is unknown: grant store busy/i)).toBeInTheDocument();

    const allowBtn = screen.getByRole("button", { name: "Allow temporarily" });
    expect(allowBtn).toHaveAttribute("aria-disabled", "true");
    act(() => allowBtn.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(
      /Existing temporary allow status is unknown \(grant store busy\)/i,
    );
    fireEvent.click(allowBtn);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Retry recovers when Core returns no active grants.
    failGrants = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Allow temporarily" })).not.toHaveAttribute("aria-disabled", "true"),
    );

    // Opening the dialog and hitting a background refresh failure disables submit and offers in-dialog Retry.
    fireEvent.click(screen.getByRole("button", { name: "Allow temporarily" }));
    const dialog = await screen.findByRole("dialog");
    failGrants = true;
    await qc.invalidateQueries({ queryKey: ["allow-grants"] });
    expect(await within(dialog).findByText("Could not verify existing temporary allows")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Allow temporarily" })).toBeDisabled();

    // Retry inside the dialog discovers a newly active grant and transitions the action cleanly.
    failGrants = false;
    grants = [makeGrant("g-existing-active", { state: "made", allow_state: "active" })];
    fireEvent.click(within(dialog).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("button", { name: "Temporarily allowed" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByText("g-existing-active")).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("explains when Core returns an existing grant instead of applying the selected duration and subdomain choice (#1331)", async () => {
    const detail = makeBlockedDetail();
    const existingGrant = makeGrant("g-already-live", {
      state: "made",
      allow_state: "active",
      subdomains: false,
      expires_at: "2099-01-01T00:15:00Z",
      allow_expires_at: "2099-01-01T00:15:00Z",
    });
    let grants: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-home", "Home gateway", true)], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home")], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: () => ({ items: grants, next_cursor: null }) },
      {
        method: "POST",
        path: "/edges/e-home/allows",
        body: () => {
          grants = [existingGrant];
          return { grant: existingGrant, created: false };
        },
      },
    ]);

    renderLive(`/queries/${detail.id}`);
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Allow temporarily" })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: "Allow temporarily" }));

    const dialog = await screen.findByRole("dialog");
    await selectChoiceOption("Duration", "1 hour");
    fireEvent.click(within(dialog).getByRole("checkbox", { name: /Also allow subdomains/i }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Allow temporarily" }));

    expect(
      await screen.findByText(/Existing temporary allow kept; selected duration and subdomain choice were not applied/i),
    ).toBeInTheDocument();
    expect(screen.getByText("Existing temporary allow kept")).toBeInTheDocument();
    expect(
      screen.getByText(/Your selected 1 hour duration and domain and subdomains choice were not applied/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/Existing grant covers exact domain only and expires/i)).toBeInTheDocument();
    expect(screen.queryByText(/Temporary allow requested; awaiting gateway confirmation/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Temporarily allowed" })).toHaveAttribute("aria-disabled", "true");
  });

  it("confirms temporary allow revocation in Query details for pending and acknowledged grants, sends once, and stays recoverable on failure (#1290)", async () => {
    const detail = makeBlockedDetail({ id: "2026121910_e-home_boot1_33", edge: "e-home" });
    let failRevoke = true;
    const revokeCalls: string[] = [];
    let grants = [
      makeGrant("g-pend-1", {
        edge: "e-home",
        record: detail.id,
        target: "ads.example.com",
        subdomains: true,
        device: "aa:bb:cc:dd:ee:01",
        state: "requested",
      }),
      makeGrant("g-ack-1", {
        edge: "e-home",
        record: detail.id,
        target: "ads.example.com",
        subdomains: false,
        device: "aa:bb:cc:dd:ee:01",
        state: "made",
        allow_state: "active",
      }),
    ];

    mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-home", "Home gateway", true)], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home")], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: () => ({ items: grants, next_cursor: null }) },
      {
        method: "POST",
        path: "/edges/e-home/allows/g-pend-1/revoke",
        refuses: true,
        body: () => {
          revokeCalls.push("g-pend-1");
          grants = grants.map((g) => (g.id === "g-pend-1" ? { ...g, state: "revoked" } : g));
          return { request_id: "req-p-1" };
        },
      },
      {
        method: "POST",
        path: "/edges/e-home/allows/g-ack-1/revoke",
        refuses: true,
        body: () => {
          revokeCalls.push("g-ack-1");
          if (failRevoke) {
            return reply(503, { error: { code: "unavailable", message: "gateway temporarily busy" } });
          }
          grants = grants.map((g) => (g.id === "g-ack-1" ? { ...g, allow_state: "revoke_pending" } : g));
          return { request_id: "req-a-1" };
        },
      },
    ]);

    renderLive(`/queries/${detail.id}`);
    expect(await screen.findAllByRole("button", { name: "Revoke" })).toHaveLength(1);

    // Cancelling the pending request opens confirmation; Cancel sends nothing.
    fireEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    const pendingDialog = await screen.findByRole("dialog");
    expect(within(pendingDialog).getByText("Cancel pending temporary allow?")).toBeInTheDocument();
    expect(within(pendingDialog).getByText("Domain and subdomains")).toBeInTheDocument();
    expect(within(pendingDialog).getByText("aa:bb:cc:dd:ee:01")).toBeInTheDocument();
    expect(within(pendingDialog).getByText(/Cancelling removes this pending request from Core/i)).toBeInTheDocument();
    fireEvent.click(within(pendingDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(revokeCalls).toEqual([]);

    // Confirming pending grant sends once.
    fireEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    const confirmPending = await screen.findByRole("dialog");
    fireEvent.click(within(confirmPending).getByRole("button", { name: "Cancel request" }));
    expect(await screen.findByText("Pending temporary allow revoked")).toBeInTheDocument();
    expect(revokeCalls).toEqual(["g-pend-1"]);

    // Acknowledged grant confirmation shows exact domain scope and gateway revocation copy; failure stays recoverable.
    const remainingRevoke = await screen.findByRole("button", { name: "Revoke" });
    fireEvent.click(remainingRevoke);
    const ackDialog = await screen.findByRole("dialog");
    expect(within(ackDialog).getByText("Revoke temporary access?")).toBeInTheDocument();
    expect(within(ackDialog).getByText("Exact domain only")).toBeInTheDocument();
    expect(within(ackDialog).getByText(/Requests revocation on the gateway/i)).toBeInTheDocument();
    fireEvent.click(within(ackDialog).getByRole("button", { name: "Revoke access" }));
    expect(await within(ackDialog).findByText(/gateway temporarily busy/i)).toBeInTheDocument();
    expect(revokeCalls).toEqual(["g-pend-1", "g-ack-1"]);

    // Retry succeeds from the open dialog.
    failRevoke = false;
    fireEvent.click(within(ackDialog).getByRole("button", { name: "Revoke access" }));
    expect(await screen.findByText("Temporary allow revoke requested")).toBeInTheDocument();
    expect(revokeCalls).toEqual(["g-pend-1", "g-ack-1", "g-ack-1"]);
  });

  it("refreshes open Query details automatically when an offline pending grant expires by clock (#1291)", async () => {
    const baseMs = Date.parse("2026-12-20T10:00:00Z");
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(baseMs);
    try {
      const detail = makeBlockedDetail({ id: "2026121910_e-off_boot1_44", edge: "e-off" });
      const expiresAt = new Date(baseMs + 5_000).toISOString();
      let grantReads = 0;

      mockApi([
        { method: "GET", path: `/logs/${detail.id}`, body: detail },
        { method: "GET", path: "/edges", body: { items: [makeEdge("e-off", "Branch gateway", false)], next_cursor: null } },
        { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home")], next_cursor: null } },
        {
          method: "GET",
          path: "/allow-grants",
          body: () => {
            grantReads += 1;
            const expired = Date.now() >= baseMs + 5_000;
            return {
              items: [
                makeGrant("g-exp-1", {
                  edge: "e-off",
                  record: detail.id,
                  state: expired ? "expired" : "requested",
                  expires_at: expiresAt,
                }),
              ],
              next_cursor: null,
            };
          },
        },
      ]);

      renderLive(`/queries/${detail.id}`);
      expect(await screen.findByText("Pending")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Cancel request" })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Temporary allow pending" })).toHaveAttribute("aria-disabled", "true");

      await vi.advanceTimersByTimeAsync(5_500);

      await waitFor(() => expect(screen.getByText("Expired")).toBeInTheDocument());
      expect(screen.queryByRole("button", { name: "Cancel request" })).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Allow temporarily" })).not.toHaveAttribute("aria-disabled", "true");
      expect(grantReads).toBeGreaterThanOrEqual(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("refreshes query eligibility, pending refusal, and deleted refusal alert link via live events without manual reload (#1291)", async () => {
    const detailId = "2026121910_e-home_boot1_55";
    let policyPermits = true;
    let grantState: Record<string, unknown> = makeGrant("g-live-1", {
      edge: "e-home",
      record: detailId,
      state: "requested",
    });

    mockApi([
      {
        method: "GET",
        path: `/logs/${detailId}`,
        body: () =>
          makeBlockedDetail({
            id: detailId,
            edge: "e-home",
            temporary_allow: policyPermits
              ? {
                  eligible: true,
                  max_duration_s: 3600,
                  limiting_profile: "home",
                  limiting_profile_name: "Home",
                  governing_profiles: [{ id: "home", name: "Home", max_duration_s: 3600 }],
                }
              : {
                  eligible: false,
                  reason: "Profile no longer permits temporary allows.",
                  governing_profiles: [],
                },
          }),
      },
      { method: "GET", path: "/edges", body: { items: [makeEdge("e-home", "Home gateway", true)], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home")], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: () => ({ items: [grantState], next_cursor: null }) },
    ]);

    const { qc } = renderLive(`/queries/${detailId}`);
    expect(await screen.findByText("Pending")).toBeInTheDocument();

    // Policy withdrawal refuses the pending grant and makes the query ineligible.
    policyPermits = false;
    grantState = makeGrant("g-live-1", {
      edge: "e-home",
      record: detailId,
      state: "refused",
      refusal: "bypass_off",
      alert_id: 777,
    });
    act(() => {
      applyEvent(qc, {
        type: "temp_allow",
        data: { edges: ["e-home"], edges_truncated: false, ingested: 0, expired: 0, revoke_requested: 0, revoke_acked: 0 },
      });
    });

    expect(await screen.findByText("Refused")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "View alert" })).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Allow temporarily" })).toHaveAttribute("aria-disabled", "true"),
    );

    // Deleting the linked alert clears the refusal alert link without reloading unrelated query lists.
    grantState = { ...grantState, alert_id: null };
    act(() => {
      applyEvent(qc, {
        type: "alert",
        data: { id: 777, kind: "temporary_allow_refused", deleted: true },
      });
    });
    await waitFor(() =>
      expect(screen.queryByRole("link", { name: "View alert" })).not.toBeInTheDocument(),
    );
  });

  it("refreshes pending grant expiry in an open Client Devices inspector without manual reload (#1291)", async () => {
    const baseMs = Date.parse("2026-12-20T12:00:00Z");
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(baseMs);
    try {
      const expiresAt = new Date(baseMs + 4_000).toISOString();
      mockApi([
        { method: "GET", path: "/edges", body: { items: [makeEdge("e-off", "Branch gateway", false)], next_cursor: null } },
        { method: "GET", path: "/profiles", body: { items: [makeProfile("home", "Home")], next_cursor: null } },
        { method: "GET", path: "/unifi/status", body: { edges: [] } },
        {
          method: "GET",
          path: "/unifi/clients",
          body: [
            {
              edge: "e-off",
              generation: "g1",
              id: "cli-1",
              mac: "aa:bb:cc:dd:ee:01",
              name: "Living Room TV",
              hostname: "living-room-tv",
              ips: ["192.0.2.40"],
              network_id: "lan",
              active: true,
              profiles: ["home"],
              allowed: [],
              effective: [
                {
                  edge: "e-off",
                  assignment: "lease-1",
                  ordinary: { profile: "home", selected: "group_profile", refusal: null },
                  named: { profiles: ["home"], refusal: null },
                },
              ],
            },
          ],
        },
        { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
        {
          method: "GET",
          path: "/allow-grants",
          body: () => {
            const expired = Date.now() >= baseMs + 4_000;
            return {
              items: [
                makeGrant("g-cli-exp", {
                  edge: "e-off",
                  record: "2026121910_e-off_boot1_99",
                  device: "aa:bb:cc:dd:ee:01",
                  device_id: "cli-1",
                  source_addr: "192.0.2.40",
                  state: expired ? "expired" : "requested",
                  expires_at: expiresAt,
                }),
              ],
              next_cursor: null,
            };
          },
        },
      ]);

      renderLive(`/client-devices/${encodeURIComponent(unifiClientRowId({ edge: "e-off", id: "cli-1", mac: "aa:bb:cc:dd:ee:01" }))}`);
      expect(await screen.findByRole("heading", { name: "Living Room TV" })).toBeInTheDocument();
      expect(await screen.findByText("Pending")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Cancel request" })).toBeInTheDocument();

      await vi.advanceTimersByTimeAsync(4_500);

      await waitFor(() => expect(screen.queryByText("Pending")).not.toBeInTheDocument());
      expect(screen.queryByRole("button", { name: "Cancel request" })).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("profile temporary allow settings", () => {
  it("sets the longest allow and IP addresses below the switch, keeps them on unrelated edits, and starts at 72h with both", async () => {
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
              ...makeProfile("zero-denied", "Zero Denied", { self_service: true, ips: true, max_duration: "0s" }),
              dns_name: "zero-denied",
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

    expect(await screen.findByText("Up to 1h (names only)")).toBeInTheDocument();
    const zeroRow = screen.getByText("Zero Denied").closest("tr");
    expect(zeroRow?.textContent).toContain("Off");

    const toggle = await screen.findByRole("switch", { name: "Temporary allows" });
    expect(toggle).toHaveAttribute("aria-checked", "true");
    expect(screen.getByRole("switch", { name: "Include IP addresses" })).toHaveAttribute("aria-checked", "false");
    expect(screen.getByRole("combobox", { name: "Longest allow" })).toHaveTextContent("1 hour");

    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "Home Strict" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(puts[0]?.temporary_allows).toEqual({ self_service: true, ips: false, max_duration: "1h" });

    fireEvent.click(screen.getByRole("switch", { name: "Temporary allows" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts).toHaveLength(2));
    expect(puts[1]?.temporary_allows).toBeUndefined();
    expect(screen.queryByRole("combobox", { name: "Longest allow" })).not.toBeInTheDocument();

    await saveEnded();
    await waitFor(() =>
      expect(screen.getByRole("switch", { name: "Temporary allows" })).toHaveAttribute("aria-checked", "false"),
    );
    fireEvent.click(screen.getByRole("switch", { name: "Temporary allows" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts).toHaveLength(3));
    expect(puts[2]?.temporary_allows).toEqual({ self_service: true, ips: true, max_duration: "72h" });
    await saveEnded();

    fireEvent.click(screen.getByRole("switch", { name: "Include IP addresses" }));
    await selectChoiceOption("Longest allow", "4 hours");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts).toHaveLength(4));
    expect(puts[3]?.temporary_allows).toEqual({ self_service: true, ips: false, max_duration: "4h" });
  });
});
