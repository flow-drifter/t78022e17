import { QueryClient } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { applyEvent } from "@/api/events";
import type { Alert, UnifiClientView, UnifiDeviceView, UnifiEdgeStatus, WriteView } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

const T0 = "2026-12-19T10:00:00Z";
const T1 = "2026-12-19T10:01:00Z";
const T2 = "2026-12-19T10:02:00Z";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function panel(name: "Overview" | "Settings"): HTMLElement {
  const el = document.querySelector(`[data-panel="${name}"]`);
  if (!(el instanceof HTMLElement)) throw new Error(`Missing panel ${name}`);
  return el;
}

function makeEdgeStatus(overrides: Partial<UnifiEdgeStatus> = {}): UnifiEdgeStatus {
  return {
    edge: "e1",
    name: "Home gateway",
    controller: {
      edge: "e1",
      generation: "g1",
      updated_at: T0,
      url: "https://192.168.1.1",
      api_key_secret: "unifi-key",
      api_key_set: true,
      refresh_s: 300,
      max_age_s: 86400,
    },
    last_complete_read: {
      edge: "e1",
      read_id: "r1",
      complete: true,
      started_at: T0,
      observed_at: T0,
      received_at: T0,
      capabilities: { groups: true, tags: true, port_history: true, nat: true },
    },
    ready: true,
    site: { id: "site-1", name: "Default", freshness: "fresh", observed_at: T0 },
    state: "active",
    ...overrides,
  };
}

function makeClient(overrides: Partial<UnifiClientView> = {}): UnifiClientView {
  return {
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
    allowed: [],
    effective: [
      {
        edge: "e1",
        assignment: "lease-1",
        ordinary: { profile: "home", selected: "network_profile", refusal: null },
        named: { profiles: ["home"], refusal: null },
      },
    ],
    ...overrides,
  };
}

function makeDevice(overrides: Partial<UnifiDeviceView> = {}): UnifiDeviceView {
  return {
    edge: "e1",
    generation: "g1",
    id: "ap-1",
    mac: "aa:bb:cc:dd:ee:20",
    name: "Hallway AP",
    model: "U6-Pro",
    type: "uap",
    is_gateway: false,
    connected: true,
    adoption: "adopted",
    ips: ["192.168.10.2"],
    profiles: [],
    allowed: [],
    effective: [
      {
        edge: "e1",
        assignment: "lease-1",
        ordinary: { profile: null, selected: null, refusal: "device_untagged" },
        named: { profiles: [], refusal: null },
      },
    ],
    ...overrides,
  };
}

async function selectChoiceOption(label: RegExp, optionName: string) {
  const combo = await screen.findByRole("combobox", { name: label });
  fireEvent.click(combo);
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}

describe("live UniFi rename, left-behind cleanup, write lifecycle and #738 fixes (#1062)", () => {
  it("renames a client, prevents duplicates on acceptance and cross-session writes, and handles changed inventory and rejections", async () => {
    let clientRecord = makeClient();
    let edgeStatus = makeEdgeStatus();
    let writes: WriteView[] = [];
    let rejectNext = false;

    const api = mockApi([
      { method: "GET", path: "/unifi/clients", body: () => [clientRecord] },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e1", name: "Home gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
      },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/status", body: () => ({ edges: [edgeStatus] }) },
      { method: "GET", path: "/unifi/writes", body: () => writes },
      { method: "GET", path: "/profiles", body: { items: [{ id: "home", name: "Home" }, { id: "kids", name: "Kids" }], next_cursor: null } },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/unifi/writes",
        refuses: true,
        body: (c: Call) => {
          if (rejectNext) {
            return reply(409, {
              error: { code: "controller_changed", message: "The controller changed. Reload the inventory before requesting a write." },
            });
          }
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const receipt: WriteView = {
            id: `w-${writes.length + 1}`,
            edge: body.edge,
            generation: body.generation,
            op: body.op,
            requested_at: T1,
            state: "requested",
            error: null,
            created: null,
            reported_at: null,
            verified_read: null,
            verified_at: null,
            activation: [{ edge: body.edge, active: false }],
          };
          writes = [receipt, ...writes];
          return reply(202, receipt);
        },
      },
    ]);

    const { qc } = renderLive("/clients/e1%7Cc1/settings");
    const nameInput = await screen.findByLabelText("UniFi client alias");
    expect(nameInput).toHaveValue("Family tablet");

    // Rename client and verify duplicate submission is prevented immediately upon acceptance.
    fireEvent.change(nameInput, { target: { value: "Study tablet" } });
    fireEvent.click(screen.getByRole("button", { name: "Rename in UniFi" }));

    expect(await screen.findByText("UniFi client rename queued")).toBeInTheDocument();
    expect(screen.getByText("Queued for gateway")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Rename in UniFi" })).not.toBeInTheDocument();
    expect(nameInput).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/unifi/writes")).toMatchObject([
      { body: { edge: "e1", generation: "g1", op: { rename_client: { mac: "aa:bb:cc:dd:ee:10", name: "Study tablet" } } } },
    ]);

    // Transition through controller acceptance -> controller confirmation (edge pending) -> Edge activation.
    writes = [{ ...writes[0]!, state: "accepted" }];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await screen.findByText("Accepted by controller")).toBeInTheDocument();

    edgeStatus = makeEdgeStatus({ state: "pending" });
    writes = [{ ...writes[0]!, state: "verified", verified_at: T1, verified_read: "r2", activation: [{ edge: "e1", active: false }] }];
    clientRecord = makeClient({ name: "Study tablet" });
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    expect(await screen.findByText("Awaiting gateway activation")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText("UniFi client alias")).toBeEnabled());

    edgeStatus = makeEdgeStatus({ state: "active" });
    writes = [{ ...writes[0]!, activation: [{ edge: "e1", active: true }] }];
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    expect(await screen.findByText("Active on gateway")).toBeInTheDocument();

    // Another session queues a rename while this editor shows a finished receipt: input locks to prevent duplicates.
    const otherSessionWrite: WriteView = {
      id: "w-other-session",
      edge: "e1",
      generation: "g1",
      op: { rename_client: { mac: "aa:bb:cc:dd:ee:10", name: "Guest tablet" } },
      requested_at: T2,
      state: "requested",
      error: null,
      created: null,
      reported_at: null,
      verified_read: null,
      verified_at: null,
      activation: [{ edge: "e1", active: false }],
    };
    writes = [otherSessionWrite, ...writes];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    const renameSection = screen.getByRole("heading", { name: "UniFi client alias" }).closest("section")!;
    expect(await within(renameSection).findByText("Queued for gateway")).toBeInTheDocument();
    expect(screen.getByLabelText("UniFi client alias")).toBeDisabled();

    // Once that external write finishes, editing resumes and external inventory changes refresh unsaved drafts.
    writes = [{ ...otherSessionWrite, state: "verified", verified_at: T2, activation: [{ edge: "e1", active: true }] }, writes[1]!];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    await waitFor(() => expect(screen.getByLabelText("UniFi client alias")).toBeEnabled());

    fireEvent.change(screen.getByLabelText("UniFi client alias"), { target: { value: "Unsaved draft" } });
    clientRecord = makeClient({ name: "Renamed elsewhere" });
    await qc.invalidateQueries({ queryKey: ["unifi", "clients"] });
    expect(await within(renameSection).findByText("Inventory updated")).toBeInTheDocument();
    expect(screen.getByLabelText("UniFi client alias")).toHaveValue("Renamed elsewhere");

    // Clearing the alias sends empty string, and immediate 409 rejection keeps the form actionable with the error.
    rejectNext = true;
    fireEvent.change(screen.getByLabelText("UniFi client alias"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Rename in UniFi" }));
    expect(await screen.findByText(/controller changed/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Rename in UniFi" })).toBeEnabled();

    // When controller status advances to a newer generation while inventory is still on g1, writes are blocked.
    edgeStatus = makeEdgeStatus({ controller: { ...edgeStatus.controller, generation: "g2" } });
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    expect(await within(renameSection).findByText(/controller generation changed/i)).toBeInTheDocument();
    expect(screen.getByLabelText("UniFi client alias")).toBeDisabled();
  });

  it("distinguishes expired and rejected device writes, isolates gateways, renames devices, and ignores stale pre-POST 200-write lists", async () => {
    const apDevice = makeDevice();
    const olderWrites: WriteView[] = Array.from({ length: 198 }, (_, i): WriteView => ({
      id: `w-old-${i}`,
      edge: "e1",
      generation: "g1",
      op: { rename_client: { mac: "aa:bb:cc:dd:ee:88", name: `Old ${i}` } },
      requested_at: "2026-12-19T09:00:00Z",
      state: "verified",
      error: null,
      created: null,
      reported_at: "2026-12-19T09:00:00Z",
      verified_read: `r-old-${i}`,
      verified_at: "2026-12-19T09:00:00Z",
      activation: [{ edge: "e1", active: true }],
    }));
    const prePost200: WriteView[] = [
      {
        id: "w-exp",
        edge: "e1",
        generation: "g1",
        op: { rename_device: { mac: apDevice.mac!, name: "Stale rename" } },
        requested_at: T0,
        state: "expired",
        error: null,
        created: null,
        reported_at: null,
        verified_read: null,
        verified_at: null,
        activation: [{ edge: "e1", active: false }],
      },
      {
        id: "w-fail",
        edge: "e1",
        generation: "g1",
        op: { set_profiles: { kind: "device_tag", mac: apDevice.mac!, profile: "home", allowed: [] } },
        requested_at: T0,
        state: "failed",
        error: { code: "forbidden", detail: "UniFi API key lacks write permission." },
        created: null,
        reported_at: T1,
        verified_read: null,
        verified_at: null,
        activation: [{ edge: "e1", active: false }],
      },
      ...olderWrites,
    ];
    const otherGatewayLeak: WriteView = {
      id: "w-other-edge",
      edge: "e2",
      generation: "g-other",
      op: { rename_device: { mac: apDevice.mac!, name: "Other gateway leak" } },
      requested_at: T2,
      state: "verified",
      error: null,
      created: null,
      reported_at: T2,
      verified_read: "r-other",
      verified_at: T2,
      activation: [{ edge: "e2", active: true }],
    };

    // Simulate a pre-POST 200-item list returning right after the 202 (before the new write is seen).
    let writesResponse: WriteView[] = [...prePost200, otherGatewayLeak];

    const api = mockApi([
      { method: "GET", path: "/unifi/devices", body: () => [apDevice] },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e1", name: "Home gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
      },
      { method: "GET", path: "/unifi/status", body: () => ({ edges: [makeEdgeStatus()] }) },
      { method: "GET", path: "/unifi/writes", body: () => writesResponse },
      { method: "GET", path: "/profiles", body: { items: [{ id: "home", name: "Home" }], next_cursor: null } },
      {
        method: "POST",
        path: "/unifi/writes",
        body: (c: Call) => {
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const receipt: WriteView = {
            id: "w-rename-1",
            edge: body.edge,
            generation: body.generation,
            op: body.op,
            requested_at: T2,
            state: "requested",
            error: null,
            created: null,
            reported_at: null,
            verified_read: null,
            verified_at: null,
            activation: [{ edge: body.edge, active: false }],
          };
          // Keep prePost200 (older timestamps, length 200) on the next GET to simulate a stale poll.
          writesResponse = [...prePost200];
          return reply(202, receipt);
        },
      },
    ]);

    renderLive("/unifi/dev:e1:ap-1");
    expect(await screen.findByRole("heading", { name: "Hallway AP" })).toBeInTheDocument();
    const overview = panel("Overview");
    expect(within(overview).getByText("Expired")).toBeInTheDocument();
    expect(within(overview).getByText(/Expired before the gateway took this request/i)).toBeInTheDocument();
    expect(within(overview).queryByText(/Waiting for the gateway/i)).not.toBeInTheDocument();
    expect(within(overview).getByText("Rejected")).toBeInTheDocument();
    expect(within(overview).getByText(/UniFi API key lacks write permission/i)).toBeInTheDocument();
    expect(within(overview).queryByText(/Other gateway leak/)).not.toBeInTheDocument();

    // Rename device: even when a 200-item list of older writes arrives after the 202, receipt stays Queued (not Outside recent history).
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const settings = panel("Settings");
    const input = await within(settings).findByLabelText("UniFi device name");
    fireEvent.change(input, { target: { value: "Desk AP" } });
    fireEvent.click(within(settings).getByRole("button", { name: "Rename in UniFi" }));

    expect(await screen.findByText("UniFi device rename queued")).toBeInTheDocument();
    expect(within(settings).getByText("Queued for gateway")).toBeInTheDocument();
    expect(within(settings).queryByText("Outside recent history")).not.toBeInTheDocument();
    expect(within(settings).queryByRole("button", { name: "Rename in UniFi" })).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/unifi/writes")).toMatchObject([
      { body: { edge: "e1", generation: "g1", op: { rename_device: { mac: "aa:bb:cc:dd:ee:20", name: "Desk AP" } } } },
    ]);
  });

  it("removes left-behind memberships safely on unifi_member_without_client alerts, supports retry, and re-enables if membership reappears", async () => {
    const mac = "02:00:00:00:00:09";
    const alert: Alert = {
      id: 7,
      type: "operational",
      severity: "warning",
      kind: "unifi_member_without_client",
      area: "health",
      dedupe_key: `unifi_member_without_client:e1:${mac}`,
      title: "UniFi group member has no client record",
      details: {
        edge: "e1",
        generation: "g1",
        mac,
        groups: [
          { id: "group-a", name: "Pupils", profile: "kids" },
          { id: "group-b", name: "Printers", profile: null },
        ],
      },
      edge: "e1",
      feed_provider: null,
      feed: null,
      bundle: null,
      first_seen: T0,
      last_seen: T0,
      count: 1,
      state: "open",
      resolved_by_hand: false,
    };

    let edgeStatus = makeEdgeStatus({ ready: false });
    // Pre-existing confirmed removal for group-a that is now inactive (membership came back in UniFi and reopened alert).
    let writes: WriteView[] = [
      {
        id: "w-prior-rm",
        edge: "e1",
        generation: "g1",
        op: { remove_member: { mac, group: "group-a" } },
        requested_at: T0,
        state: "verified",
        error: null,
        created: null,
        reported_at: T0,
        verified_read: "r0",
        verified_at: T0,
        activation: [{ edge: "e1", active: false }],
      },
    ];
    let failImmediate = false;

    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/7", body: { alert, history: [], history_dropped: 0 } },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e1", name: "North gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
      },
      { method: "GET", path: "/unifi/status", body: () => ({ edges: [edgeStatus] }) },
      { method: "GET", path: "/unifi/writes", body: () => writes },
      {
        method: "POST",
        path: "/unifi/writes",
        refuses: true,
        body: (c: Call) => {
          if (failImmediate) {
            return reply(409, {
              error: {
                code: "membership_changed",
                message: "the client has a record again, or it left the group: nothing is left to remove",
              },
            });
          }
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const receipt: WriteView = {
            id: `w-rm-${writes.length + 1}`,
            edge: body.edge,
            generation: body.generation,
            op: body.op,
            requested_at: T1,
            state: "requested",
            error: null,
            created: null,
            reported_at: null,
            verified_read: null,
            verified_at: null,
            activation: [{ edge: body.edge, active: false }],
          };
          writes = [receipt, ...writes];
          return reply(202, receipt);
        },
      },
    ]);

    const { qc } = renderLive("/alerts/7");
    expect(await screen.findByText("Left-behind client memberships")).toBeInTheDocument();
    expect(screen.getByText(/may still apply if the device reconnects/i)).toBeInTheDocument();

    const pupilsRow = screen.getByText("Pupils").closest("li")!;
    const printersRow = screen.getByText("Printers").closest("li")!;
    expect(within(pupilsRow).getByText("kids")).toBeInTheDocument();
    expect(within(printersRow).getByText("No profile")).toBeInTheDocument();

    for (const link of screen.getAllByRole("link")) {
      expect(decodeURIComponent(link.getAttribute("href") ?? "")).not.toContain(mac);
    }

    // Disabled while controller is not ready or generation differs.
    expect(within(pupilsRow).getByRole("button", { name: "Remove from group" })).toBeDisabled();
    edgeStatus = makeEdgeStatus({
      ready: true,
      controller: { ...edgeStatus.controller, generation: "g2" },
    });
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    expect(await screen.findByText(/controller generation changed/i)).toBeInTheDocument();
    expect(within(printersRow).getByRole("button", { name: "Remove from group" })).toBeDisabled();

    // Ready on matching generation g1: Pupils STILL allows removal even though an older verified removal is inactive!
    edgeStatus = makeEdgeStatus({ ready: true });
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    await waitFor(() => expect(within(pupilsRow).getByRole("button", { name: "Remove from group" })).toBeEnabled());
    expect(within(pupilsRow).getByText("Not active on gateway")).toBeInTheDocument();
    expect(within(printersRow).getByRole("button", { name: "Remove from group" })).toBeEnabled();

    // Cancel sends nothing; confirm queues remove_member and prevents duplicate submission.
    fireEvent.click(within(printersRow).getByRole("button", { name: "Remove from group" }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("North gateway");
    expect(dialog).toHaveTextContent(mac);
    expect(dialog).toHaveTextContent("Printers");
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/unifi/writes")).toHaveLength(0);

    fireEvent.click(within(printersRow).getByRole("button", { name: "Remove from group" }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Send to UniFi" }));
    expect(await within(printersRow).findByText("Queued for gateway")).toBeInTheDocument();
    expect(within(printersRow).getByRole("button", { name: "Remove from group" })).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/unifi/writes")).toMatchObject([
      { body: { edge: "e1", generation: "g1", op: { remove_member: { mac, group: "group-b" } } } },
    ]);

    // Async failure displays controller detail and re-enables removal for retry.
    writes = [
      { ...writes[0]!, state: "failed", error: { code: "timeout", detail: "The controller did not answer." } },
      ...writes.slice(1),
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await within(printersRow).findByText("The controller did not answer.")).toBeInTheDocument();
    await waitFor(() => expect(within(printersRow).getByRole("button", { name: "Remove from group" })).toBeEnabled());

    // Immediate 409 membership_changed rejection surfaces inside the confirmation dialog.
    failImmediate = true;
    fireEvent.click(within(pupilsRow).getByRole("button", { name: "Remove from group" }));
    const pupilsDialog = await screen.findByRole("dialog");
    fireEvent.click(within(pupilsDialog).getByRole("button", { name: "Send to UniFi" }));
    expect(await within(pupilsDialog).findByText(/nothing is left to remove/i)).toBeInTheDocument();
  });

  it("keeps deactivation accurate across remounts (#738 112), tracks later reversals, and handles >200 newer writes (#738 110)", async () => {
    let clientRecord = makeClient();
    let writes: WriteView[] = [];
    let counter = 0;

    mockApi([
      { method: "GET", path: "/unifi/clients", body: () => [clientRecord] },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e1", name: "Home gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
      },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/status", body: () => ({ edges: [makeEdgeStatus()] }) },
      { method: "GET", path: "/unifi/writes", body: () => writes },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [{ id: "home", name: "Home" }, { id: "kids", name: "Kids" }], next_cursor: null },
      },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/unifi/writes",
        body: (c: Call) => {
          counter += 1;
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const receipt: WriteView = {
            id: `w-${counter}`,
            edge: body.edge,
            generation: body.generation,
            op: body.op,
            requested_at: counter === 1 ? T1 : T2,
            state: "requested",
            error: null,
            created: null,
            reported_at: null,
            verified_read: null,
            verified_at: null,
            activation: [{ edge: body.edge, active: false }],
          };
          writes = [receipt, ...writes];
          return reply(202, receipt);
        },
      },
    ]);

    const first = renderLive("/clients/e1%7Cc1/settings");
    await selectChoiceOption(/Default profile/i, "Kids");
    fireEvent.click(screen.getByRole("button", { name: "Queue UniFi change" }));

    expect(await screen.findByText("Queued for gateway")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Queue UniFi change" })).not.toBeInTheDocument();

    const w1 = writes[0]!;
    writes = [{ ...w1, state: "verified", verified_at: T1, verified_read: "r2", activation: [{ edge: "e1", active: true }] }];
    clientRecord = makeClient({ profiles: ["kids"] });
    await first.qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    const settings = panel("Settings");
    expect(await within(settings).findByText("Active on gateway")).toBeInTheDocument();

    // Edge stops applying w1 (#738 item 112): updates immediately AND survives a full remount!
    writes = [{ ...writes[0]!, activation: [{ edge: "e1", active: false }] }];
    await first.qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await within(settings).findByText("Not active on gateway")).toBeInTheDocument();
    expect(within(settings).queryByText("Active on gateway")).not.toBeInTheDocument();
    first.unmount();

    const remounted = renderLive("/clients/e1%7Cc1");
    expect(await screen.findByRole("tab", { name: "Overview" })).toBeInTheDocument();
    expect(await within(panel("Overview")).findByText("Not active on gateway")).toBeInTheDocument();
    expect(within(panel("Overview")).queryByText("Awaiting gateway activation")).not.toBeInTheDocument();
    expect(within(panel("Overview")).queryByText("Active on gateway")).not.toBeInTheDocument();

    // Later reversal: revert back to Network default (inherit); w2 becomes active while w1 becomes Superseded.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const settings2 = panel("Settings");
    await selectChoiceOption(/Default profile/i, "Network default (inherit)");
    fireEvent.click(within(settings2).getByRole("button", { name: "Queue UniFi change" }));
    expect(await within(settings2).findByText("Queued for gateway")).toBeInTheDocument();

    const w2 = writes[0]!;
    writes = [
      { ...w2, state: "verified", verified_at: T2, verified_read: "r3", activation: [{ edge: "e1", active: true }] },
      { ...w1, state: "verified", verified_at: T1, verified_read: "r2", activation: [{ edge: "e1", active: false }] },
    ];
    clientRecord = makeClient({ profiles: [] });
    await remounted.qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await within(settings2).findByText("Active on gateway")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await within(panel("Overview")).findByText("Superseded")).toBeInTheDocument();
    expect(within(panel("Overview")).getByText("Active on gateway")).toBeInTheDocument();

    // Push 200 newer unrelated writes (#738 item 110): w2 never reverts to "Queued for gateway" or stays "Active on gateway".
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    writes = Array.from({ length: 200 }, (_, i): WriteView => ({
      id: `w-newer-${i}`,
      edge: "e1",
      generation: "g1",
      op: { rename_client: { mac: "aa:bb:cc:dd:ee:99", name: `Other ${i}` } },
      requested_at: "2026-12-19T11:00:00Z",
      state: "verified",
      error: null,
      created: null,
      reported_at: "2026-12-19T11:00:00Z",
      verified_read: `r-other-${i}`,
      verified_at: "2026-12-19T11:00:00Z",
      activation: [{ edge: "e1", active: true }],
    }));
    await remounted.qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await within(settings2).findByText("Outside recent history")).toBeInTheDocument();
    expect(within(settings2).queryByText("Queued for gateway")).not.toBeInTheDocument();
    expect(within(settings2).queryByText("Active on gateway")).not.toBeInTheDocument();
  });

  it("explains gateway own-traffic scope (#738 19), scopes strictly by gateway_id, and refreshes UniFi status on save and edge_status (#738 117)", async () => {
    let statusCalls = 0;
    let releaseFirstStatus!: () => void;
    const firstStatusHeld = new Promise<void>((resolve) => {
      releaseFirstStatus = resolve;
    });
    let currentEdgeName = "Home gateway";
    let currentStatusState: UnifiEdgeStatus["state"] = "pending";
    let gatewayId: string | null = "gw-1";

    const gwPrimary = makeDevice({
      id: "gw-1",
      mac: "aa:bb:cc:dd:ee:00",
      name: "UDM-Pro",
      model: "UDM-Pro",
      type: "udm",
      is_gateway: true,
      profiles: ["home"],
      effective: [
        {
          edge: "e1",
          assignment: "lease-1",
          ordinary: { profile: "home", selected: "device_tag", refusal: null },
          named: { profiles: ["home"], refusal: null },
        },
      ],
    });
    const gwSecondary = makeDevice({
      id: "gw-1b",
      mac: "aa:bb:cc:dd:ee:01",
      name: "Standby UDM",
      model: "UDM-Pro",
      type: "udm",
      is_gateway: true,
    });

    mockApi([
      {
        method: "GET",
        path: "/edges",
        body: () => ({
          items: [
            {
              id: "e1",
              name: currentEdgeName,
              gateway_id: gatewayId,
              key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
              auto_update: true,
              firewall: { ack_wait_ms: 20 },
              status: { edge: "e1", online: true, last_seen: T0, conditions: [] },
            },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/edges/e1/status",
        body: () => ({
          edge: "e1",
          name: currentEdgeName,
          online: true,
          last_seen: T0,
          conditions: [],
        }),
      },
      {
        method: "GET",
        path: "/edges/e1/resolved",
        body: () => ({
          stored: { id: "e1", name: currentEdgeName, key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
          effective: {
            id: "e1",
            name: currentEdgeName,
            key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            auto_update: true,
            firewall: { ack_wait_ms: 20 },
          },
          inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
          revision: "e-rev-1",
        }),
      },
      {
        method: "PUT",
        path: "/edges/e1",
        body: (c: Call) => {
          currentEdgeName = (c.body as { name: string }).name;
          currentStatusState = "active";
          return { ok: true };
        },
      },
      {
        method: "GET",
        path: "/unifi/devices",
        body: [
          gwSecondary,
          gwPrimary,
          makeDevice({ edge: "e2", id: "gw-2", mac: "aa:bb:cc:dd:ee:99", name: "Cabin gateway", is_gateway: true }),
        ],
      },
      { method: "GET", path: "/unifi/controllers", body: [makeEdgeStatus().controller] },
      {
        method: "GET",
        path: "/unifi/status",
        body: async () => {
          statusCalls += 1;
          if (statusCalls === 1) {
            await firstStatusHeld;
            return { edges: [makeEdgeStatus({ state: "pending" })] };
          }
          return { edges: [makeEdgeStatus({ name: currentEdgeName, state: currentStatusState })] };
        },
      },
      { method: "GET", path: "/unifi/network-policies", body: [] },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/profiles", body: { items: [{ id: "home", name: "Home" }], next_cursor: null } },
      { method: "GET", path: "/secrets", body: { items: [{ name: "unifi-key" }] } },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
    ]);

    const { qc, unmount } = renderLive("/unifi/e1");
    // Selects ONLY edge.gateway_id ("gw-1", UDM-Pro) even when a second gateway device is listed first.
    expect(await screen.findByText("Edge-verified gateway-originated traffic only")).toBeInTheDocument();
    expect(
      within(panel("Overview")).getByText(/applies only to DNS queries the gateway verifies as its own traffic/i),
    ).toBeInTheDocument();

    // First /unifi/status read is still in flight; UniFi write editors stay disabled until readiness is verified,
    // and saving the edge cancels that stale read and fetches post-save status immediately (#738 117).
    await waitFor(() => expect(statusCalls).toBe(1));
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const settings = panel("Settings");
    expect(await within(settings).findByText("Gateway profile tags")).toBeInTheDocument();
    expect(within(settings).getByLabelText("UniFi device name")).toHaveValue("UDM-Pro");
    expect(within(settings).getByLabelText("UniFi device name")).toBeDisabled();
    expect(within(settings).getAllByText(/Changes are off until Picket has a recent complete read/i).length).toBeGreaterThanOrEqual(2);

    fireEvent.change(await within(settings).findByLabelText("Gateway name"), { target: { value: "Primary gateway" } });
    fireEvent.click(within(settings).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();

    // Second post-save /unifi/status fetch starts right away without even waiting for the cancelled first read!
    await waitFor(() => expect(statusCalls).toBeGreaterThanOrEqual(2));
    releaseFirstStatus();
    await waitFor(() => expect(within(settings).getByLabelText("UniFi device name")).not.toBeDisabled());

    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await within(panel("Overview")).findByText("active")).toBeInTheDocument();
    expect(within(panel("Overview")).queryByText("pending")).not.toBeInTheDocument();

    // When edge.gateway_id is null, never guess another gateway device from inventory.
    gatewayId = null;
    await qc.invalidateQueries({ queryKey: ["edges"] });
    await waitFor(() =>
      expect(within(panel("Overview")).queryByText("Edge-verified gateway-originated traffic only")).not.toBeInTheDocument(),
    );
    expect(within(panel("Settings")).queryByText("Gateway profile tags")).not.toBeInTheDocument();
    unmount();

    // In LiveUnifiDeviceInspector, only the edge's configured gateway_id gets gateway-scoped copy,
    // not a second is_gateway device on the same controller.
    gatewayId = "gw-1";
    const secondaryView = renderLive(`/unifi/${encodeURIComponent("dev:e1:gw-1b")}`);
    expect(await screen.findByRole("heading", { name: "Standby UDM" })).toBeInTheDocument();
    expect(
      within(panel("Overview")).queryByText("Edge-verified gateway-originated traffic only"),
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await within(panel("Settings")).findByText("Device profile tags")).toBeInTheDocument();
    expect(within(panel("Settings")).queryByText("Gateway profile tags")).not.toBeInTheDocument();
    secondaryView.unmount();

    const primaryView = renderLive(`/unifi/${encodeURIComponent("dev:e1:gw-1")}`);
    expect(await screen.findByRole("heading", { name: "UDM-Pro" })).toBeInTheDocument();
    expect(await within(panel("Overview")).findByText("Edge-verified gateway-originated traffic only")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await within(panel("Settings")).findByText("Gateway profile tags")).toBeInTheDocument();
    primaryView.unmount();

    // Verify edge_status WS event invalidates unifi status and ONLY the named edge's writes (plus "all").
    const eventQc = new QueryClient();
    eventQc.setQueryData(["unifi", "status"], {});
    eventQc.setQueryData(["unifi", "writes", "e1"], []);
    eventQc.setQueryData(["unifi", "writes", "e2"], []);
    eventQc.setQueryData(["unifi", "writes", "all"], []);
    applyEvent(eventQc, { type: "edge_status", data: { edge: "e1", event: "heartbeat" } });
    expect(eventQc.getQueryState(["unifi", "status"])?.isInvalidated).toBe(true);
    expect(eventQc.getQueryState(["unifi", "writes", "e1"])?.isInvalidated).toBe(true);
    expect(eventQc.getQueryState(["unifi", "writes", "all"])?.isInvalidated).toBe(true);
    expect(eventQc.getQueryState(["unifi", "writes", "e2"])?.isInvalidated).toBe(false);
  });

  it("polls /unifi/writes at 3 s only while requested or accepted and drops to 30 s for inactive verified writes", async () => {
    let writes: WriteView[] = [
      {
        id: "w-inactive",
        edge: "e1",
        generation: "g1",
        op: { rename_device: { mac: "aa:bb:cc:dd:ee:20", name: "AP" } },
        requested_at: T0,
        state: "verified",
        error: null,
        created: null,
        reported_at: T0,
        verified_read: "r1",
        verified_at: T0,
        activation: [{ edge: "e1", active: false }],
      },
    ];
    mockApi([
      { method: "GET", path: "/unifi/devices", body: [makeDevice()] },
      { method: "GET", path: "/edges", body: { items: [{ id: "e1", name: "Home gateway" }], next_cursor: null } },
      { method: "GET", path: "/unifi/status", body: { edges: [makeEdgeStatus()] } },
      { method: "GET", path: "/unifi/writes", body: () => writes },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    const { qc } = renderLive("/unifi/dev:e1:ap-1");
    expect(await screen.findByRole("heading", { name: "Hallway AP" })).toBeInTheDocument();
    const query = qc.getQueryCache().find<WriteView[]>({ queryKey: ["unifi", "writes", "e1"] });
    const intervalFn = query?.observers[0]?.options.refetchInterval;
    expect(typeof intervalFn).toBe("function");
    if (typeof intervalFn === "function" && query) {
      expect(intervalFn(query)).toBe(30_000);
      writes = [{ ...writes[0]!, state: "requested" }];
      await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });
      await waitFor(() => expect(intervalFn(query)).toBe(3_000));
    }
  });
});
