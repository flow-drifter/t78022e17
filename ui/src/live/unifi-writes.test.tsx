import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, renderHook, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { applyEvent } from "@/api/events";
import { reconcileControllerStatus } from "@/api/queries/unifi";
import type { Alert, UnifiClientView, UnifiDeviceView, UnifiEdgeStatus, WriteView } from "@/api/types";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { makeEdgeStatus, renderLive, selectChoiceOption } from "./clients-test-fixtures";
import { useTrackedWriteReceipt } from "./unifi-writes";

const T0 = "2026-12-19T10:00:00Z";
const T1 = "2026-12-19T10:01:00Z";
const T2 = "2026-12-19T10:02:00Z";

function panel(name: "Overview" | "Settings"): HTMLElement {
  const el = document.querySelector(`[data-panel="${name}"]`);
  if (!(el instanceof HTMLElement)) throw new Error(`Missing panel ${name}`);
  return el;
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

function makeWriteReceipt(
  id: string,
  body: { edge: string; generation: string; op: WriteView["op"] },
  overrides: Partial<WriteView> = {},
): WriteView {
  return {
    id,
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
    ...overrides,
  };
}

function makeClientBaseRoutes(opts: {
  getClients: () => unknown;
  getEdgeStatus: () => UnifiEdgeStatus;
  getWrites: () => WriteView[];
  profiles?: Array<{ id: string; name: string }>;
  refusesClients?: boolean;
}) {
  const profiles = opts.profiles ?? [
    { id: "home", name: "Home" },
    { id: "kids", name: "Kids" },
  ];
  return [
    { method: "GET" as const, path: "/unifi/clients", ...(opts.refusesClients ? { refuses: true as const } : {}), body: opts.getClients },
    { method: "GET" as const, path: "/devices", body: { items: [], next_cursor: null } },
    {
      method: "GET" as const,
      path: "/edges",
      body: { items: [{ id: "e1", name: "Office gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
    },
    { method: "GET" as const, path: "/unifi/networks", body: [] },
    { method: "GET" as const, path: "/unifi/status", body: () => ({ edges: [opts.getEdgeStatus()] }) },
    { method: "GET" as const, path: "/unifi/writes", body: opts.getWrites },
    { method: "GET" as const, path: "/profiles", body: { items: profiles, next_cursor: null } },
    { method: "GET" as const, path: "/temp-allows", body: { items: [], next_cursor: null } },
    { method: "GET" as const, path: "/allow-grants", body: { items: [], next_cursor: null } },
  ];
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
        body: { items: [{ id: "e1", name: "Office gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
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

    const { qc } = renderLive("/client-devices/e1%7Cc1/settings");
    const nameInput = await screen.findByLabelText("Client name");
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
    await waitFor(() => expect(screen.getByLabelText("Client name")).toBeEnabled());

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
    const renameSection = screen.getByRole("heading", { name: "Client settings" }).closest("section")!;
    expect(await within(renameSection).findByText("Queued for gateway")).toBeInTheDocument();
    expect(screen.getByLabelText("Client name")).toBeDisabled();

    // Once that external write finishes, editing resumes and external inventory changes refresh unsaved drafts.
    writes = [
      { ...otherSessionWrite, state: "verified", verified_read: "r3", verified_at: T2, activation: [{ edge: "e1", active: true }] },
      writes[1]!,
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    await waitFor(() => expect(screen.getByLabelText("Client name")).toBeEnabled());

    fireEvent.change(screen.getByLabelText("Client name"), { target: { value: "Unsaved draft" } });
    clientRecord = makeClient({ name: "Renamed elsewhere" });
    await qc.invalidateQueries({ queryKey: ["unifi", "clients"] });
    expect(await within(renameSection).findByText("Inventory updated")).toBeInTheDocument();
    expect(screen.getByLabelText("Client name")).toHaveValue("Renamed elsewhere");

    // Clearing the alias sends empty string, and immediate 409 rejection keeps the form actionable with the error.
    rejectNext = true;
    fireEvent.change(screen.getByLabelText("Client name"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Rename in UniFi" }));
    expect(await screen.findByText(/controller changed/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Rename in UniFi" })).toBeEnabled();

    // When controller status advances to a newer generation while inventory is still on g1, writes are blocked.
    edgeStatus = makeEdgeStatus({ controller: { ...edgeStatus.controller, generation: "g2" } });
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    expect(await within(renameSection).findByText(/controller generation changed/i)).toBeInTheDocument();
    expect(screen.getByLabelText("Client name")).toBeDisabled();
  });

  it.each([
    { kind: "client", path: "/client-devices/e1%7Cc1", name: "Family tablet", field: "Client name", op: "rename_client", mac: "aa:bb:cc:dd:ee:10" },
    { kind: "device", path: "/unifi-devices/dev%3Ae1%3Aap-1", name: "Hallway AP", field: "UniFi device name", op: "rename_device", mac: "aa:bb:cc:dd:ee:20" },
  ])("queues a $kind rename from the title once and shows it in Settings", async ({ path, name, field, op, mac }) => {
    let writes: WriteView[] = [];
    let answer: "refuse" | "accept" = "refuse";
    const api = mockApi([
      ...makeClientBaseRoutes({ getClients: () => [makeClient()], getEdgeStatus: () => makeEdgeStatus(), getWrites: () => writes }),
      { method: "GET", path: "/unifi/devices", body: [makeDevice()] },
      {
        method: "POST",
        path: "/unifi/writes",
        refuses: true,
        body: (c: Call) => {
          if (answer === "refuse") return reply(409, { error: { code: "controller_changed", message: "The controller changed." } });
          const receipt = makeWriteReceipt("w-1", c.body as Parameters<typeof makeWriteReceipt>[1]);
          writes = [receipt];
          return reply(202, receipt);
        },
      },
    ]);
    const { qc } = renderLive(path);
    const details = await screen.findByRole("complementary", { name: "Details" });
    const renameButton = () => within(details).queryByRole("button", { name: `Rename ${name}` });
    await waitFor(() => expect(renameButton()).toBeInTheDocument());

    // A refused rename keeps the text, and leaves the Settings field as it was.
    fireEvent.click(renameButton()!);
    const title = within(details).getByRole("textbox", { name: "Rename" });
    fireEvent.change(title, { target: { value: "Study" } });
    fireEvent.keyDown(title, { key: "Enter" });
    expect(await within(details).findByText(/controller changed/i)).toBeInTheDocument();
    expect(title).toHaveValue("Study");
    const input = within(panel("Settings")).getByLabelText(field);
    expect(input).toHaveValue(name);
    expect(input).toBeEnabled();

    // Queued: Settings shows it, and neither place takes another until the controller is done.
    answer = "accept";
    fireEvent.keyDown(title, { key: "Enter" });
    fireEvent.blur(title);
    expect(await screen.findByText(/^UniFi (client|device) rename queued$/)).toBeInTheDocument();
    expect(screen.queryByText("Renamed to Study")).not.toBeInTheDocument();
    expect(within(panel("Settings")).getByText("Queued for gateway")).toBeInTheDocument();
    expect(input).toHaveValue("Study");
    expect(input).toBeDisabled();
    fireEvent.click(within(details).getByRole("button", { name: /^Rename / }));
    expect(within(details).getByText("A rename request is already waiting on the UniFi controller.")).toBeInTheDocument();
    expect(within(details).queryByRole("textbox", { name: "Rename" })).not.toBeInTheDocument();
    expect(within(details).getAllByText(name).length).toBeGreaterThan(0);
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/unifi/writes").map((c) => c.body)).toEqual(
      [1, 2].map(() => ({ edge: "e1", generation: "g1", op: { [op]: { mac, name: "Study" } } })),
    );

    // The write fails: both places can rename again.
    writes = [{ ...writes[0]!, state: "failed", error: { code: "timeout", detail: "The controller did not answer." } }];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    await waitFor(() => expect(renameButton()).toBeInTheDocument());
    expect(input).toBeEnabled();

    // With the kept text unsaved in Settings, the title waits for it.
    fireEvent.click(renameButton()!);
    expect(within(details).getByText("Save or cancel your changes first.")).toBeInTheDocument();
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
        body: { items: [{ id: "e1", name: "Office gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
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

    renderLive("/unifi-devices/dev:e1:ap-1");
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

  it("counts a write that no list has shown as aged out only once a full list has nothing but newer ones", () => {
    const write = (id: string, requested_at: string): WriteView => ({
      id,
      edge: "e1",
      generation: "g1",
      op: { rename_device: { mac: "aa:bb:cc:dd:ee:20", name: "Desk AP" } },
      requested_at,
      state: "requested",
      error: null,
      created: null,
      reported_at: null,
      verified_read: null,
      verified_at: null,
      activation: [{ edge: "e1", active: false }],
    });
    const older = write("w-older", T0);
    const newer = Array.from({ length: 200 }, (_, i) => write(`w-newer-${i}`, T2));
    const client = new QueryClient();
    const { result, rerender } = renderHook(({ list }) => useTrackedWriteReceipt(list), {
      initialProps: { list: [older] },
      wrapper: ({ children }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>,
    });
    act(() => result.current.record(write("w-mine", T1), [older]));
    const agedOut = (list: WriteView[]) => {
      rerender({ list });
      return result.current.resolved?.agedOut;
    };
    expect(agedOut(newer.slice(1))).toBe(false);
    expect(agedOut([...newer.slice(1), older])).toBe(false);
    expect(agedOut(newer)).toBe(true);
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
        body: { items: [{ id: "e1", name: "Office gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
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

    const first = renderLive("/client-devices/e1%7Cc1/settings");
    const help = await screen.findByRole("button", { name: "Help for Additional profiles" });
    fireEvent.click(help);
    expect(await screen.findByText(/DoH URL or the DoT server name.*default profile stays the same/)).toBeInTheDocument();
    fireEvent.click(help);
    await selectChoiceOption(document.body, /Default profile/i, "Kids");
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

    const remounted = renderLive("/client-devices/e1%7Cc1");
    expect(await screen.findByRole("tab", { name: "Overview" })).toBeInTheDocument();
    expect(await within(panel("Overview")).findByText("Not active on gateway")).toBeInTheDocument();
    expect(within(panel("Overview")).queryByText("Awaiting gateway activation")).not.toBeInTheDocument();
    expect(within(panel("Overview")).queryByText("Active on gateway")).not.toBeInTheDocument();

    // Later reversal: revert back to Network default; w2 becomes active while w1 becomes Superseded.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const settings2 = panel("Settings");
    await selectChoiceOption(document.body, /Default profile/i, "Network default");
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
    let currentEdgeName = "Office gateway";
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

    const { qc, unmount } = renderLive("/unifi-devices/e1");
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
    expect(await within(settings).findByText("Gateway’s own profiles")).toBeInTheDocument();
    expect(within(settings).getByLabelText("UniFi device name")).toHaveValue("UDM-Pro");
    expect(within(settings).getByLabelText("UniFi device name")).toBeDisabled();
    // Nothing is known to be wrong yet.
    expect(within(settings).queryByText("UniFi changes unavailable")).not.toBeInTheDocument();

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
    expect(within(panel("Settings")).queryByText("Gateway’s own profiles")).not.toBeInTheDocument();
    unmount();

    // In LiveUnifiDeviceInspector, only the edge's configured gateway_id gets gateway-scoped copy,
    // not a second is_gateway device on the same controller.
    gatewayId = "gw-1";
    const secondaryView = renderLive(`/unifi-devices/${encodeURIComponent("dev:e1:gw-1b")}`);
    expect(await screen.findByRole("heading", { name: "Standby UDM" })).toBeInTheDocument();
    expect(
      within(panel("Overview")).queryByText("Edge-verified gateway-originated traffic only"),
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await within(panel("Settings")).findByText("Device settings")).toBeInTheDocument();
    expect(within(panel("Settings")).queryByText("Gateway’s own profiles")).not.toBeInTheDocument();
    secondaryView.unmount();

    const primaryView = renderLive(`/unifi-devices/${encodeURIComponent("dev:e1:gw-1")}`);
    expect(await screen.findByRole("heading", { name: "UDM-Pro" })).toBeInTheDocument();
    expect(await within(panel("Overview")).findByText("Edge-verified gateway-originated traffic only")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await within(panel("Settings")).findByText("Gateway’s own profiles")).toBeInTheDocument();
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
      { method: "GET", path: "/edges", body: { items: [{ id: "e1", name: "Office gateway" }], next_cursor: null } },
      { method: "GET", path: "/unifi/status", body: { edges: [makeEdgeStatus()] } },
      { method: "GET", path: "/unifi/writes", body: () => writes },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    const { qc } = renderLive("/unifi-devices/dev:e1:ap-1");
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

  it("keeps client rename and profile assignment pending across controller readback until verified_read arrives (#1292)", async () => {
    const mac = "02:00:00:00:00:21";
    let clientRecord = makeClient({
      mac,
      name: "Living room speaker",
      ips: ["192.0.2.21"],
      profiles: [],
      allowed: [],
    });
    let edgeStatus = makeEdgeStatus();
    let writes: WriteView[] = [];
    let counter = 0;

    const api = mockApi([
      ...makeClientBaseRoutes({
        getClients: () => [clientRecord],
        getEdgeStatus: () => edgeStatus,
        getWrites: () => writes,
      }),
      {
        method: "POST",
        path: "/unifi/writes",
        body: (c: Call) => {
          counter += 1;
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const receipt = makeWriteReceipt(`w-rb-${counter}`, body, { requested_at: counter === 1 ? T1 : T2 });
          writes = [receipt, ...writes];
          return reply(202, receipt);
        },
      },
    ]);

    const { qc } = renderLive("/client-devices/e1%7Cc1/settings");
    const renameInput = await screen.findByLabelText("Client name");
    const renameSection = screen.getByRole("heading", { name: "Client settings" }).closest("section")!;
    const profileSection = screen.getByRole("heading", { name: "Profiles" }).closest("section")!;
    const writesQuery = qc.getQueryCache().find<WriteView[]>({ queryKey: ["unifi", "writes", "e1"] });
    const intervalFn = writesQuery?.observers[0]?.options.refetchInterval;
    expect(typeof intervalFn).toBe("function");

    // 1. Client rename enters intermediate controller readback (verified with verified_read=null, active=false).
    fireEvent.change(renameInput, { target: { value: "Study speaker" } });
    fireEvent.click(within(renameSection).getByRole("button", { name: "Rename in UniFi" }));
    expect(await within(renameSection).findByText("Queued for gateway")).toBeInTheDocument();

    const clientGetsBeforeReadback = api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients").length;
    writes = [
      { ...writes[0]!, state: "verified", reported_at: T1, verified_read: null, verified_at: null, activation: [{ edge: "e1", active: false }] },
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(renameSection).findByText("Read back on controller")).toBeInTheDocument();
    expect(within(renameSection).queryByText("Not active on gateway")).not.toBeInTheDocument();
    expect(renameInput).toBeDisabled();
    expect(renameInput).toHaveValue("Study speaker");
    expect(within(renameSection).queryByRole("button", { name: "Rename in UniFi" })).not.toBeInTheDocument();
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(3_000);
    }
    // Inventory refresh must NOT have been burned during intermediate readback.
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients")).toHaveLength(clientGetsBeforeReadback);

    // Complete read r2 arrives -> inventory refreshes now, write becomes active, polling drops to 30 s.
    clientRecord = makeClient({ mac, name: "Study speaker", ips: ["192.0.2.21"], profiles: [], allowed: [] });
    edgeStatus = makeEdgeStatus({
      controller: { ...edgeStatus.controller },
      last_complete_read: { ...edgeStatus.last_complete_read!, read_id: "r2", observed_at: T1, received_at: T1 },
      state: "active",
    });
    writes = [
      { ...writes[0]!, state: "verified", verified_read: "r2", verified_at: T1, activation: [{ edge: "e1", active: true }] },
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(renameSection).findByText("Active on gateway")).toBeInTheDocument();
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients").length).toBeGreaterThan(clientGetsBeforeReadback),
    );
    await waitFor(() => expect(screen.getByLabelText("Client name")).toBeEnabled());
    expect(screen.getByLabelText("Client name")).toHaveValue("Study speaker");
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(30_000);
    }

    // 2. Client profile assignment enters intermediate readback: stays disabled, keeps submitted profile, keeps 3 s polling.
    await selectChoiceOption(document.body, /Default profile/i, "Kids");
    fireEvent.click(within(profileSection).getByRole("button", { name: "Queue UniFi change" }));
    expect(await within(profileSection).findByText("Queued for gateway")).toBeInTheDocument();

    const clientGetsBeforeProfileReadback = api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients").length;
    writes = [
      { ...writes[0]!, state: "verified", reported_at: T2, verified_read: null, verified_at: null, activation: [{ edge: "e1", active: false }] },
      ...writes.slice(1),
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(profileSection).findByText("Read back on controller")).toBeInTheDocument();
    expect(within(profileSection).queryByText("Not active on gateway")).not.toBeInTheDocument();
    expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toBeDisabled();
    expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toHaveTextContent("Kids");
    expect(within(profileSection).queryByRole("button", { name: "Queue UniFi change" })).not.toBeInTheDocument();
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(3_000);
    }
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients")).toHaveLength(clientGetsBeforeProfileReadback);

    // Complete read r3 confirms profile assignment -> refreshes inventory and completes.
    clientRecord = makeClient({ mac, name: "Study speaker", ips: ["192.0.2.21"], profiles: ["kids"], allowed: [] });
    writes = [
      { ...writes[0]!, state: "verified", verified_read: "r3", verified_at: T2, activation: [{ edge: "e1", active: true }] },
      ...writes.slice(1),
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(profileSection).findByText("Active on gateway")).toBeInTheDocument();
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients").length).toBeGreaterThan(clientGetsBeforeProfileReadback),
    );
    await waitFor(() =>
      expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toBeEnabled(),
    );
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(30_000);
    }
  });

  it("keeps device rename and device profile tags pending across controller readback until verified_read arrives (#1292)", async () => {
    const mac = "02:00:00:00:00:22";
    let deviceRecord = makeDevice({
      mac,
      name: "Hallway AP",
      ips: ["192.0.2.22"],
      profiles: [],
      allowed: [],
    });
    let writes: WriteView[] = [];
    let counter = 0;

    const api = mockApi([
      { method: "GET", path: "/unifi/devices", body: () => [deviceRecord] },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e1", name: "Office gateway", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/unifi/status",
        body: () => ({ edges: [makeEdgeStatus()] }),
      },
      { method: "GET", path: "/unifi/writes", body: () => writes },
      { method: "GET", path: "/profiles", body: { items: [{ id: "home", name: "Home" }], next_cursor: null } },
      {
        method: "POST",
        path: "/unifi/writes",
        body: (c: Call) => {
          counter += 1;
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const receipt = makeWriteReceipt(`w-dev-${counter}`, body, { requested_at: counter === 1 ? T1 : T2 });
          writes = [receipt, ...writes];
          return reply(202, receipt);
        },
      },
    ]);

    const { qc } = renderLive("/unifi-devices/dev:e1:ap-1");
    expect(await screen.findByRole("heading", { name: "Hallway AP" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const settings = panel("Settings");
    const renameSection = within(settings).getByRole("heading", { name: "Device settings" }).closest("section")!;
    const profileSection = within(settings).getByRole("heading", { name: "Profiles" }).closest("section")!;
    const writesQuery = qc.getQueryCache().find<WriteView[]>({ queryKey: ["unifi", "writes", "e1"] });
    const intervalFn = writesQuery?.observers[0]?.options.refetchInterval;

    // 1. Device rename intermediate readback.
    const nameInput = within(renameSection).getByLabelText("UniFi device name");
    fireEvent.change(nameInput, { target: { value: "Office AP" } });
    fireEvent.click(within(renameSection).getByRole("button", { name: "Rename in UniFi" }));
    expect(await within(renameSection).findByText("Queued for gateway")).toBeInTheDocument();

    const deviceGetsBeforeRenameRb = api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/devices").length;
    writes = [{ ...writes[0]!, state: "verified", reported_at: T1, verified_read: null, verified_at: null, activation: [{ edge: "e1", active: false }] }];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(renameSection).findByText("Read back on controller")).toBeInTheDocument();
    expect(within(renameSection).queryByText("Not active on gateway")).not.toBeInTheDocument();
    expect(nameInput).toBeDisabled();
    expect(nameInput).toHaveValue("Office AP");
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(3_000);
    }
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/devices")).toHaveLength(deviceGetsBeforeRenameRb);

    deviceRecord = makeDevice({ mac, name: "Office AP", ips: ["192.0.2.22"], profiles: [], allowed: [] });
    writes = [{ ...writes[0]!, state: "verified", verified_read: "r2", verified_at: T1, activation: [{ edge: "e1", active: true }] }];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(renameSection).findByText("Active on gateway")).toBeInTheDocument();
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/devices").length).toBeGreaterThan(deviceGetsBeforeRenameRb),
    );
    await waitFor(() => expect(within(renameSection).getByLabelText("UniFi device name")).toBeEnabled());

    // 2. Device profile tag intermediate readback.
    await selectChoiceOption(document.body, /Default profile/i, "Home");
    fireEvent.click(within(profileSection).getByRole("button", { name: "Queue UniFi change" }));
    expect(await within(profileSection).findByText("Queued for gateway")).toBeInTheDocument();

    const deviceGetsBeforeTagRb = api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/devices").length;
    writes = [
      { ...writes[0]!, state: "verified", reported_at: T2, verified_read: null, verified_at: null, activation: [{ edge: "e1", active: false }] },
      ...writes.slice(1),
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(profileSection).findByText("Read back on controller")).toBeInTheDocument();
    expect(within(profileSection).queryByText("Not active on gateway")).not.toBeInTheDocument();
    expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toBeDisabled();
    expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toHaveTextContent("Home");
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/devices")).toHaveLength(deviceGetsBeforeTagRb);

    deviceRecord = makeDevice({ mac, name: "Office AP", ips: ["192.0.2.22"], profiles: ["home"], allowed: [] });
    writes = [
      { ...writes[0]!, state: "verified", verified_read: "r3", verified_at: T2, activation: [{ edge: "e1", active: true }] },
      ...writes.slice(1),
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(profileSection).findByText("Active on gateway")).toBeInTheDocument();
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/devices").length).toBeGreaterThan(deviceGetsBeforeTagRb),
    );
    await waitFor(() =>
      expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toBeEnabled(),
    );
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(30_000);
    }
  });

  it("blocks duplicate left-behind removals during readback and awaiting_activation, and preserves retry if membership reappears (#1292)", async () => {
    const mac = "02:00:00:00:00:23";
    const alert: Alert = {
      id: 19,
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
        groups: [{ id: "group-a", name: "Pupils", profile: "kids" }],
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

    let edgeStatus = makeEdgeStatus();
    let writes: WriteView[] = [];

    const api = mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert], next_cursor: null } },
      { method: "GET", path: "/alerts/19", body: { alert, history: [], history_dropped: 0 } },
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
        body: (c: Call) => {
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const receipt = makeWriteReceipt(`w-lb-${writes.length + 1}`, body);
          writes = [receipt, ...writes];
          return reply(202, receipt);
        },
      },
    ]);

    const { qc } = renderLive("/alerts/19");
    expect(await screen.findByText("Left-behind client memberships")).toBeInTheDocument();
    const pupilsRow = screen.getByText("Pupils").closest("li")!;

    fireEvent.click(within(pupilsRow).getByRole("button", { name: "Remove from group" }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Send to UniFi" }));
    expect(await within(pupilsRow).findByText("Queued for gateway")).toBeInTheDocument();

    // Intermediate controller readback: stays pending, stays disabled, does NOT burn alert refresh.
    const alertGetsBeforeReadback = api.calls.filter((c) => c.method === "GET" && c.path === "/alerts/19").length;
    writes = [{ ...writes[0]!, state: "verified", reported_at: T1, verified_read: null, verified_at: null, activation: [{ edge: "e1", active: false }] }];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(pupilsRow).findByText("Read back on controller")).toBeInTheDocument();
    expect(within(pupilsRow).queryByText("Not active on gateway")).not.toBeInTheDocument();
    expect(within(pupilsRow).getByRole("button", { name: "Remove from group" })).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/alerts/19")).toHaveLength(alertGetsBeforeReadback);

    // Complete read confirms removal while gateway lease is pending -> refreshes alerts and stays blocked.
    edgeStatus = makeEdgeStatus({ ...edgeStatus, state: "pending" });
    writes = [{ ...writes[0]!, state: "verified", verified_read: "r2", verified_at: T1, activation: [{ edge: "e1", active: false }] }];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(pupilsRow).findByText("Awaiting gateway activation")).toBeInTheDocument();
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/alerts/19").length).toBeGreaterThan(alertGetsBeforeReadback),
    );
    expect(within(pupilsRow).getByRole("button", { name: "Remove from group" })).toBeDisabled();

    // Active on gateway -> stays blocked.
    edgeStatus = makeEdgeStatus({ ...edgeStatus, state: "active" });
    writes = [{ ...writes[0]!, activation: [{ edge: "e1", active: true }] }];
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    expect(await within(pupilsRow).findByText("Active on gateway")).toBeInTheDocument();
    expect(within(pupilsRow).getByRole("button", { name: "Remove from group" })).toBeDisabled();

    // Membership later reappears -> Core marks active=false while edge is active -> legitimate retry re-enables.
    writes = [{ ...writes[0]!, activation: [{ edge: "e1", active: false }] }];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });
    expect(await within(pupilsRow).findByText("Not active on gateway")).toBeInTheDocument();
    await waitFor(() => expect(within(pupilsRow).getByRole("button", { name: "Remove from group" })).toBeEnabled());
  });

  it("handles complete read arriving first and recovers cleanly via Retry when post-confirmation inventory refresh fails (#1292)", async () => {
    const mac = "02:00:00:00:00:24";
    let clientRecord = makeClient({
      mac,
      name: "Family tablet",
      ips: ["192.0.2.24"],
      profiles: [],
      allowed: [],
    });
    let writes: WriteView[] = [];
    let failClientRead = false;
    let counter = 0;

    const defaultStatus = makeEdgeStatus();
    mockApi([
      ...makeClientBaseRoutes({
        refusesClients: true,
        getClients: () =>
          failClientRead
            ? reply(503, { error: { code: "unavailable", message: "Inventory store temporarily unavailable." } })
            : [clientRecord],
        getEdgeStatus: () => defaultStatus,
        getWrites: () => writes,
      }),
      {
        method: "POST",
        path: "/unifi/writes",
        body: (c: Call) => {
          counter += 1;
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const isFast = counter === 1;
          const receipt = makeWriteReceipt(`w-fast-${counter}`, body, {
            requested_at: isFast ? T1 : T2,
            state: isFast ? "verified" : "requested",
            reported_at: isFast ? T1 : null,
            verified_read: isFast ? "r2" : null,
            verified_at: isFast ? T1 : null,
            activation: [{ edge: body.edge, active: isFast }],
          });
          if (isFast) {
            clientRecord = makeClient({ mac, name: "Fast tablet", ips: ["192.0.2.24"], profiles: [], allowed: [] });
          }
          writes = [receipt, ...writes];
          return reply(202, receipt);
        },
      },
    ]);

    const { qc } = renderLive("/client-devices/e1%7Cc1/settings");
    const renameSection = (await screen.findByRole("heading", { name: "Client settings" })).closest("section")!;
    const profileSection = screen.getByRole("heading", { name: "Profiles" }).closest("section")!;

    // 1. Complete read already confirmed immediately on the receipt -> refreshes inventory at once.
    fireEvent.change(within(renameSection).getByLabelText("Client name"), { target: { value: "Fast tablet" } });
    fireEvent.click(within(renameSection).getByRole("button", { name: "Rename in UniFi" }));
    expect(await within(renameSection).findByText("Active on gateway")).toBeInTheDocument();
    await waitFor(() => expect(within(renameSection).getByLabelText("Client name")).toBeEnabled());
    expect(within(renameSection).getByLabelText("Client name")).toHaveValue("Fast tablet");

    // 2. Profile write confirms with verified_read, but inventory refresh fails -> error surfaced, controls stay blocked, Retry recovers.
    await selectChoiceOption(document.body, /Default profile/i, "Kids");
    fireEvent.click(within(profileSection).getByRole("button", { name: "Queue UniFi change" }));
    expect(await within(profileSection).findByText("Queued for gateway")).toBeInTheDocument();

    failClientRead = true;
    writes = [
      { ...writes[0]!, state: "verified", verified_read: "r3", verified_at: T2, activation: [{ edge: "e1", active: true }] },
      ...writes.slice(1),
    ];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });

    expect(await within(profileSection).findByText("Could not refresh controller inventory")).toBeInTheDocument();
    expect(within(profileSection).getByText(/Inventory store temporarily unavailable/i)).toBeInTheDocument();
    expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toBeDisabled();

    // Recover inventory endpoint and click Retry -> error clears and fresh profile is editable.
    failClientRead = false;
    clientRecord = makeClient({ mac, name: "Fast tablet", ips: ["192.0.2.24"], profiles: ["kids"], allowed: [] });
    fireEvent.click(within(profileSection).getByRole("button", { name: "Retry" }));

    await waitFor(() =>
      expect(within(profileSection).queryByText("Could not refresh controller inventory")).not.toBeInTheDocument(),
    );
    await waitFor(() =>
      expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toBeEnabled(),
    );
    expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toHaveTextContent("Kids");
  });

  it("reconciles open inventory on controller replacement and external complete reads without moving drafts or looping (#1292, #1328)", async () => {
    const mac = "02:00:00:00:00:25";
    let clientRecord = makeClient({
      mac,
      generation: "g1",
      name: "Gen1 tablet",
      ips: ["192.0.2.25"],
    });
    let edgeStatus = makeEdgeStatus({
      controller: { ...makeEdgeStatus().controller, generation: "g1", url: "https://192.0.2.1" },
      last_complete_read: { ...makeEdgeStatus().last_complete_read!, read_id: "r1" },
    });
    let writes: WriteView[] = [];

    mockApi([
      ...makeClientBaseRoutes({
        getClients: () => [clientRecord],
        getEdgeStatus: () => edgeStatus,
        getWrites: () => writes,
        profiles: [{ id: "home", name: "Home" }],
      }),
      {
        method: "POST",
        path: "/unifi/writes",
        body: (c: Call) => {
          const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
          const receipt = makeWriteReceipt("w-gen1-rb", body, { state: "verified", reported_at: T1 });
          writes = [receipt, ...writes];
          return reply(202, receipt);
        },
      },
    ]);

    const { qc } = renderLive("/client-devices/e1%7Cc1/settings");
    const renameSection = (await screen.findByRole("heading", { name: "Client settings" })).closest("section")!;
    const renameInput = within(renameSection).getByLabelText("Client name");
    const writesQuery = qc.getQueryCache().find<WriteView[]>({ queryKey: ["unifi", "writes", "e1"] });
    const intervalFn = writesQuery?.observers[0]?.options.refetchInterval;

    // 1. Controller replaced (g1 -> g2) while a write is in intermediate readback:
    // supersedes write, drops fast polling, refreshes client inventory, and does not carry the g1 draft onto g2.
    fireEvent.change(renameInput, { target: { value: "Gen1 rename" } });
    fireEvent.click(within(renameSection).getByRole("button", { name: "Rename in UniFi" }));
    expect(await within(renameSection).findByText("Read back on controller")).toBeInTheDocument();
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(3_000);
    }

    clientRecord = makeClient({ mac, generation: "g2", name: "Gen2 tablet", ips: ["192.0.2.25"] });
    edgeStatus = makeEdgeStatus({
      controller: { ...edgeStatus.controller, generation: "g2" },
      last_complete_read: { ...edgeStatus.last_complete_read!, read_id: "r2" },
    });
    applyEvent(qc, { type: "edge_status", data: { edge: "e1", event: "heartbeat" } });

    expect(await within(renameSection).findByText("Superseded")).toBeInTheDocument();
    await waitFor(() => expect(within(renameSection).getByLabelText("Client name")).toHaveValue("Gen2 tablet"));
    await waitFor(() => expect(within(renameSection).getByLabelText("Client name")).toBeEnabled());
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(30_000);
    }

    // 2. With NO tracked write on g2, user types an unsaved draft and controller is replaced (g2 -> g3):
    // open inventory reconciles and clears the draft instead of moving it to g3.
    fireEvent.change(within(renameSection).getByLabelText("Client name"), { target: { value: "Unsaved g2 draft" } });
    clientRecord = makeClient({ mac, generation: "g3", name: "Gen3 tablet", ips: ["192.0.2.25"] });
    edgeStatus = makeEdgeStatus({
      controller: { ...edgeStatus.controller, generation: "g3" },
      last_complete_read: { ...edgeStatus.last_complete_read!, read_id: "r3" },
    });
    applyEvent(qc, { type: "edge_status", data: { edge: "e1", event: "heartbeat" } });

    expect(await within(renameSection).findByText("Inventory updated")).toBeInTheDocument();
    await waitFor(() => expect(within(renameSection).getByLabelText("Client name")).toHaveValue("Gen3 tablet"));

    // 3. External complete read (new read_id r3 -> r4) with NO tracked write refreshes open inspector inventory.
    clientRecord = makeClient({ mac, generation: "g3", name: "External rename", ips: ["192.0.2.25"] });
    edgeStatus = makeEdgeStatus({
      controller: { ...edgeStatus.controller, generation: "g3" },
      last_complete_read: { ...edgeStatus.last_complete_read!, read_id: "r4" },
    });
    applyEvent(qc, { type: "edge_status", data: { edge: "e1", event: "heartbeat" } });

    await waitFor(() => expect(within(renameSection).getByLabelText("Client name")).toHaveValue("External rename"));
  });

  it("scopes status-driven inventory reconciliation per edge, handles first-observation stale generation, and skips routine heartbeats (#1328)", () => {
    const e1Status = makeEdgeStatus({
      edge: "e1",
      controller: { ...makeEdgeStatus().controller, edge: "e1", generation: "g1", url: "https://192.0.2.1" },
      last_complete_read: { ...makeEdgeStatus().last_complete_read!, edge: "e1", read_id: "r1" },
      assignment: "lease-1",
      applied: "lease-1",
    });
    const e2Status = makeEdgeStatus({
      edge: "e2",
      name: "Branch gateway",
      controller: { ...makeEdgeStatus().controller, edge: "e2", generation: "g-e2-1", url: "https://198.51.100.1" },
      last_complete_read: { ...makeEdgeStatus().last_complete_read!, edge: "e2", read_id: "r-e2-1" },
      assignment: "lease-e2-1",
      applied: "lease-e2-1",
    });

    const scopedKeysFor = (edge: string) => [
      ["unifi", "devices", edge],
      ["unifi", "clients", edge],
      ["unifi", "networks", edge],
      ["unifi", "bindings", edge],
      ["unifi", "network-policies", edge],
    ];
    const sharedKeys = [
      ["unifi", "devices", "all"],
      ["unifi", "clients", "all"],
      ["unifi", "networks", "all"],
      ["unifi", "bindings", "all"],
      ["unifi", "network-policies", "all"],
      ["unifi", "profile-usage", "all"],
      ["unifi", "known-devices"],
      ["unifi", "controllers"],
      ["devices", {}],
      ["alerts", {}],
    ];

    const seed = (targetQc: QueryClient) => {
      targetQc.setQueryData(["unifi", "status"], { edges: [e1Status, e2Status] });
      for (const k of [...scopedKeysFor("e1"), ...scopedKeysFor("e2"), ...sharedKeys]) {
        targetQc.setQueryData(k, []);
      }
    };

    const qc = new QueryClient();
    seed(qc);

    // First observation with no stale cached generation -> nothing invalidated.
    reconcileControllerStatus(qc, { edges: [e1Status, e2Status] });
    for (const k of [["unifi", "status"], ...scopedKeysFor("e1"), ...scopedKeysFor("e2"), ...sharedKeys]) {
      expect(qc.getQueryState(k)?.isInvalidated).toBe(false);
    }

    // Routine heartbeat with unchanged generation/read_id/assignment/applied -> nothing invalidated.
    reconcileControllerStatus(qc, { edges: [e1Status, e2Status] });
    for (const k of [["unifi", "status"], ...scopedKeysFor("e1"), ...scopedKeysFor("e2"), ...sharedKeys]) {
      expect(qc.getQueryState(k)?.isInvalidated).toBe(false);
    }

    // External complete read on e1 (r1 -> r2): invalidates e1 + shared inventory, never status or unrelated e2.
    reconcileControllerStatus(qc, {
      edges: [
        { ...e1Status, last_complete_read: { ...e1Status.last_complete_read!, read_id: "r2" } },
        e2Status,
      ],
    });
    expect(qc.getQueryState(["unifi", "status"])?.isInvalidated).toBe(false);
    for (const k of [...scopedKeysFor("e1"), ...sharedKeys]) {
      expect(qc.getQueryState(k)?.isInvalidated).toBe(true);
    }
    for (const k of scopedKeysFor("e2")) {
      expect(qc.getQueryState(k)?.isInvalidated).toBe(false);
    }

    // Controller removal for e1 invalidates e1 + shared inventory without touching e2 or status.
    const qcRemove = new QueryClient();
    seed(qcRemove);
    reconcileControllerStatus(qcRemove, { edges: [e1Status, e2Status] });
    reconcileControllerStatus(qcRemove, { edges: [e2Status] });
    expect(qcRemove.getQueryState(["unifi", "status"])?.isInvalidated).toBe(false);
    for (const k of [...scopedKeysFor("e1"), ...sharedKeys]) {
      expect(qcRemove.getQueryState(k)?.isInvalidated).toBe(true);
    }
    for (const k of scopedKeysFor("e2")) {
      expect(qcRemove.getQueryState(k)?.isInvalidated).toBe(false);
    }

    // First observation on a fresh QueryClient detects cached devices/clients with a stale generation for e1.
    const qcFirstStale = new QueryClient();
    seed(qcFirstStale);
    qcFirstStale.setQueryData(["unifi", "devices", "e1"], [makeDevice({ edge: "e1", generation: "g1" })]);
    qcFirstStale.setQueryData(["unifi", "clients", "all"], [makeClient({ edge: "e1", generation: "g1" })]);
    reconcileControllerStatus(qcFirstStale, {
      edges: [
        { ...e1Status, controller: { ...e1Status.controller, generation: "g2" } },
        e2Status,
      ],
    });
    expect(qcFirstStale.getQueryState(["unifi", "status"])?.isInvalidated).toBe(false);
    for (const k of [...scopedKeysFor("e1"), ...sharedKeys]) {
      expect(qcFirstStale.getQueryState(k)?.isInvalidated).toBe(true);
    }
    for (const k of scopedKeysFor("e2")) {
      expect(qcFirstStale.getQueryState(k)?.isInvalidated).toBe(false);
    }
  });

  it("does not supersede an active write during intermediate readback, and re-enables editing when genuinely superseded (#1292)", async () => {
    const mac = "02:00:00:00:00:26";
    let clientRecord = makeClient({
      mac,
      name: "Initial tablet",
      ips: ["192.0.2.26"],
      profiles: ["home"],
      allowed: [],
    });
    const activeWrite: WriteView = {
      id: "w-active-1",
      edge: "e1",
      generation: "g1",
      op: { set_profiles: { kind: "client_group", mac, profile: "home", allowed: [] } },
      requested_at: T0,
      state: "verified",
      error: null,
      created: null,
      reported_at: T0,
      verified_read: "r1",
      verified_at: T0,
      activation: [{ edge: "e1", active: true }],
    };
    const readbackWrite: WriteView = {
      id: "w-readback-2",
      edge: "e1",
      generation: "g1",
      op: { set_profiles: { kind: "client_group", mac, profile: "kids", allowed: [] } },
      requested_at: T1,
      state: "verified",
      error: null,
      created: null,
      reported_at: T1,
      verified_read: null,
      verified_at: null,
      activation: [{ edge: "e1", active: false }],
    };
    let writes: WriteView[] = [readbackWrite, activeWrite];

    const defaultStatus = makeEdgeStatus();
    mockApi(
      makeClientBaseRoutes({
        getClients: () => [clientRecord],
        getEdgeStatus: () => defaultStatus,
        getWrites: () => writes,
      }),
    );

    const { qc } = renderLive("/client-devices/e1%7Cc1");
    expect(await screen.findByRole("tab", { name: "Overview" })).toBeInTheDocument();
    const overview = panel("Overview");
    // While w-readback-2 is in intermediate readback, w-active-1 stays Active on gateway (NOT Superseded).
    expect(await within(overview).findByText("Read back on controller")).toBeInTheDocument();
    expect(within(overview).getByText("Active on gateway")).toBeInTheDocument();
    expect(within(overview).queryByText("Superseded")).not.toBeInTheDocument();

    // Settings tab also locks controls for the cross-session readback write and shows its target profile.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const profileSection = within(panel("Settings")).getByRole("heading", { name: "Profiles" }).closest("section")!;
    expect(within(profileSection).getByText("Read back on controller")).toBeInTheDocument();
    expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toBeDisabled();
    expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toHaveTextContent("Kids");

    // A newer complete-read-confirmed write supersedes w-readback-2, drops 3 s polling to 30 s, and re-enables editing.
    const supersedingConfirmed: WriteView = {
      id: "w-confirmed-3",
      edge: "e1",
      generation: "g1",
      op: { set_profiles: { kind: "client_group", mac, profile: null, allowed: [] } },
      requested_at: T2,
      state: "verified",
      error: null,
      created: null,
      reported_at: T2,
      verified_read: "r3",
      verified_at: T2,
      activation: [{ edge: "e1", active: true }],
    };
    clientRecord = makeClient({ mac, name: "Initial tablet", ips: ["192.0.2.26"], profiles: [], allowed: [] });
    writes = [supersedingConfirmed, readbackWrite, activeWrite];
    await qc.invalidateQueries({ queryKey: ["unifi", "writes", "e1"] });
    await qc.invalidateQueries({ queryKey: ["unifi", "clients"] });

    await waitFor(() => expect(within(profileSection).getByRole("combobox", { name: /Default profile/i })).toBeEnabled());
    expect(within(profileSection).getByRole("group", { name: "Default profile · Network default" })).toBeInTheDocument();

    const writesQuery = qc.getQueryCache().find<WriteView[]>({ queryKey: ["unifi", "writes", "e1"] });
    const intervalFn = writesQuery?.observers[0]?.options.refetchInterval;
    if (typeof intervalFn === "function" && writesQuery) {
      expect(intervalFn(writesQuery)).toBe(30_000);
    }

    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(within(panel("Overview")).getAllByText("Superseded")).toHaveLength(2);
    expect(within(panel("Overview")).getByText("Active on gateway")).toBeInTheDocument();
  });
});
