import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Alert, BindingView, NetworkView, ProfileDef, WriteView } from "@/api/types";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { openSocket, socket } from "@/test/sockets";
import {
  findPanel,
  makeClient,
  makeClientRoutes,
  makeEdgeStatus,
  makeWrite,
  renderLive,
  selectChoiceOption,
  T0,
  T1,
  T2,
} from "./clients-test-fixtures";

describe("Client writes reconciliation, safety guards, and effective inheritance (#1253, #1254, #1257)", () => {
  it("refreshes the list without an inspector only when a heartbeat reveals a changed inventory", async () => {
    const status = makeEdgeStatus();
    const clients = [makeClient()];
    const api = mockApi(makeClientRoutes({ clients: () => clients, status: () => ({ edges: [status] }) }));
    const { qc } = renderLive("/client-devices");
    await screen.findByRole("link", { name: "Desk Laptop" });
    openSocket();
    await waitFor(() => expect(qc.isFetching()).toBe(0));

    const reads = (path: string) => api.calls.filter((c) => c.path === path).length;
    const before = reads("/unifi/clients");
    const heartbeat = () => act(() => socket().emit({ type: "edge_status", data: { edge: "e1", event: "heartbeat" } }));
    const previousStatusReads = reads("/unifi/status");
    heartbeat();
    await waitFor(() => expect(reads("/unifi/status")).toBeGreaterThan(previousStatusReads));
    await waitFor(() => expect(qc.isFetching()).toBe(0));
    expect(reads("/unifi/clients")).toBe(before);

    clients.push(makeClient({ id: "c2", name: "New tablet", mac: "02:00:00:00:02:02" }));
    status.last_complete_read!.read_id = "r2";
    heartbeat();
    expect(await screen.findByRole("link", { name: "New tablet" })).toHaveAttribute("href", "/client-devices/c2");
    expect(reads("/unifi/clients")).toBe(before + 1);
  });

  it("reconciles client inventory when a rename or profile write from another session verifies via writes refresh alone (#1253)", async () => {
    const mac1 = "02:00:00:00:01:01";
    const mac2 = "02:00:00:00:02:02";
    let c1 = makeClient({ id: "c1", edge: "e1", mac: mac1, name: "Old Alias" });
    const c2 = makeClient({ id: "c2", edge: "e2", generation: "g2", mac: mac2, name: "Cabin Phone" });
    let statusE1 = makeEdgeStatus({ edge: "e1", state: "pending" });
    const statusE2 = makeEdgeStatus({
      edge: "e2",
      name: "Cabin gateway",
      controller: { ...makeEdgeStatus().controller, edge: "e2", generation: "g2" },
    });
    let writes: WriteView[] = [
      makeWrite({
        id: "w-ext-rename",
        edge: "e1",
        op: { rename_client: { mac: mac1, name: "Studio Laptop" } },
        state: "requested",
      }),
    ];
    let failClientRefresh = false;

    const api = mockApi(
      makeClientRoutes({
        edges: [
          { id: "e1", name: "Office gateway", online: true },
          { id: "e2", name: "Cabin gateway", online: true },
        ],
        clients: () => {
          if (failClientRefresh) {
            return reply(503, { error: { code: "unavailable", message: "clients temporarily unavailable" } });
          }
          return [c1, c2];
        },
        status: () => ({ edges: [statusE1, statusE2] }),
        writes: () => writes,
        refuses: { clients: true },
      }),
    );

    const first = renderLive("/client-devices/e1%7Cc1/settings");
    const settings = await findPanel("Settings");
    const aliasInput = await within(settings).findByLabelText("Client name");
    expect(aliasInput).toHaveValue("Studio Laptop");
    expect(aliasInput).toBeDisabled();
    expect(within(settings).getByText("Queued for gateway")).toBeInTheDocument();

    // Draft an unrelated profile change while the external rename is in flight: it must survive rename reconciliation.
    await selectChoiceOption(settings, /Default profile/i, "Kids");
    const defaultChoice = within(settings).getByRole("combobox", { name: "Default profile" });
    expect(within(defaultChoice).getByText("Kids")).toHaveClass("profile", "teal");
    expect(within(settings).getByRole("button", { name: "Queue UniFi change" })).toBeInTheDocument();

    // Controller readback (verified_read: null) keeps rename locked and does NOT refresh inventory prematurely.
    const clientReadsBefore = api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients").length;
    writes = [
      makeWrite({
        id: "w-ext-rename",
        edge: "e1",
        op: { rename_client: { mac: mac1, name: "Studio Laptop" } },
        state: "verified",
        reported_at: T1,
        verified_read: null,
        verified_at: null,
      }),
    ];
    await first.qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await within(settings).findByText("Read back on controller")).toBeInTheDocument();
    expect(aliasInput).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients")).toHaveLength(clientReadsBefore);

    // Seed a cached inventory entry for e2 in the same QueryClient to prove e1's refresh leaves e2 untouched.
    first.qc.setQueryData(["unifi", "clients", "e2"], [c2]);

    // Complete-read confirmation arrives on writes query ONLY; simulated readback failure blocks editing with Retry.
    failClientRefresh = true;
    c1 = makeClient({ id: "c1", edge: "e1", mac: mac1, name: "Studio Laptop" });
    writes = [
      makeWrite({
        id: "w-ext-rename",
        edge: "e1",
        op: { rename_client: { mac: mac1, name: "Studio Laptop" } },
        state: "verified",
        reported_at: T1,
        verified_read: "r2",
        verified_at: T1,
        activation: [{ edge: "e1", active: false }],
      }),
    ];
    await first.qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await within(settings).findByText("Could not refresh controller inventory")).toBeInTheDocument();
    expect(within(settings).getByText("Awaiting gateway activation")).toBeInTheDocument();
    expect(aliasInput).toBeDisabled();
    expect(first.qc.getQueryState(["unifi", "clients", "e2"])?.isInvalidated).toBe(false);

    // Retrying inventory refresh reconciles list, Overview, and Settings while preserving the unrelated profile draft.
    failClientRefresh = false;
    const errNote = within(settings).getByText("Could not refresh controller inventory").closest<HTMLElement>(".note")!;
    fireEvent.click(within(errNote).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(within(settings).getByLabelText("Client name")).toBeEnabled());
    expect(within(settings).getByLabelText("Client name")).toHaveValue("Studio Laptop");
    expect(within(settings).getByRole("button", { name: "Queue UniFi change" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Studio Laptop" })).toBeInTheDocument();

    // Rejecting a second external profile write unlocks without refreshing inventory.
    fireEvent.click(within(settings).getByRole("button", { name: "Cancel" }));
    writes = [
      makeWrite({
        id: "w-ext-prof",
        edge: "e1",
        op: { set_profiles: { kind: "client_group", mac: mac1, profile: "work", allowed: [] } },
        requested_at: T2,
        state: "requested",
      }),
      ...writes,
    ];
    await first.qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await within(settings).findByText("Queued for gateway")).toBeInTheDocument();
    const readsBeforeReject = api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients").length;
    writes = [
      { ...writes[0]!, state: "failed", error: { code: "controller_error", detail: "Group rejected." } },
      writes[1]!,
    ];
    await first.qc.invalidateQueries({ queryKey: ["unifi", "writes"] });
    expect(await within(settings).findByText("Group rejected.")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients")).toHaveLength(readsBeforeReject);

    // Remounting with already-confirmed historical receipts does NOT trigger repeated client inventory refreshes.
    first.unmount();
    const readsAtRemount = api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients").length;
    const second = renderLive("/client-devices/e1%7Cc1/settings");
    const secondSettings = await findPanel("Settings");
    expect(await within(secondSettings).findByLabelText("Client name")).toHaveValue("Studio Laptop");
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "GET" && c.path === "/unifi/clients")).toHaveLength(
        readsAtRemount + 2,
      ),
    );

    // External inventory refresh (advancing last_complete_read.read_id on /unifi/status without any tracked write)
    // refreshes the open client view (#1329 Check #2).
    c1 = makeClient({ id: "c1", edge: "e1", mac: mac1, name: "External UniFi Alias" });
    statusE1 = makeEdgeStatus({
      edge: "e1",
      last_complete_read: { ...statusE1.last_complete_read!, read_id: "r3", observed_at: T2 },
      site: { ...statusE1.site, read_id: "r3", observed_at: T2 },
    });
    await second.qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    expect(await within(secondSettings).findByDisplayValue("External UniFi Alias")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "External UniFi Alias" })).toBeInTheDocument();
    second.unmount();

    // Second client on another gateway (e2) remains completely unaffected.
    const otherGw = renderLive("/client-devices/e2%7Cc2/settings");
    const otherSettings = await findPanel("Settings");
    expect(await within(otherSettings).findByLabelText("Client name")).toHaveValue("Cabin Phone");
    otherGw.unmount();
  });

  it("blocks unsafe edits when writes, profiles, or capabilities fail or split snapshots hide memberships (#1254)", async () => {
    let writesFail = true;
    let profilesFail = false;
    let profilesList: ProfileDef[] = [
      { id: "home", name: "Home", upstream_group: "cf" },
      { id: "kids", name: "Kids", upstream_group: "cf" },
    ];
    let client = makeClient({ profiles: [], allowed: ["ghost-profile"] });
    let edgeStatus = makeEdgeStatus();

    const api = mockApi(
      makeClientRoutes({
        clients: () => [client],
        status: () => ({ edges: [edgeStatus] }),
        writes: () =>
          writesFail
            ? reply(503, { error: { code: "unavailable", message: "writes store unavailable" } })
            : [],
        profiles: () =>
          profilesFail
            ? reply(503, { error: { code: "unavailable", message: "profiles unavailable" } })
            : { items: profilesList, next_cursor: null },
        refuses: { writes: true, profiles: true },
        extra: [
          {
            method: "POST",
            path: "/unifi/writes",
            body: () => reply(202, makeWrite({ id: "w-new", op: { rename_client: { mac: client.mac ?? "", name: "Ok" } } })),
          },
        ],
      }),
    );

    const view = renderLive("/client-devices/e1%7Cc1/settings");
    const settings = await findPanel("Settings");

    // 1. Failed /unifi/writes blocks both Rename and Profile Assignment with Retry while read-only Overview stays usable.
    expect((await within(settings).findAllByText("Could not read recent UniFi writes")).length).toBeGreaterThanOrEqual(1);
    expect(within(settings).getByLabelText("Client name")).toBeDisabled();
    expect(within(settings).getByRole("combobox", { name: /Default profile/i })).toBeDisabled();
    expect(screen.getByRole("link", { name: "Desk Laptop" })).toBeInTheDocument();

    // 2. Recover writes, fail profiles -> Rename unlocks while Profile Assignment stays blocked.
    writesFail = false;
    profilesFail = true;
    await view.qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    for (const btn of within(settings).getAllByRole("button", { name: "Retry" })) {
      fireEvent.click(btn);
    }
    await waitFor(() => expect(within(settings).getByLabelText("Client name")).toBeEnabled());
    expect(await within(settings).findByText("Could not load profile catalogue")).toBeInTheDocument();
    expect(within(settings).getByRole("combobox", { name: /Default profile/i })).toBeDisabled();

    // 3. Recover profiles while client still references invisible "ghost-profile" -> split snapshot blocks save with Refresh.
    profilesFail = false;
    const profErrNote = within(settings).getByText("Could not load profile catalogue").closest<HTMLElement>(".note")!;
    fireEvent.click(within(profErrNote).getByRole("button", { name: "Retry" }));
    expect(
      await within(settings).findByText("Profile catalogue and controller inventory are out of sync"),
    ).toBeInTheDocument();
    expect(within(settings).getByText(/not present in the loaded profile list .*ghost-profile/)).toBeInTheDocument();
    const allowed = within(settings).getByRole("combobox", { name: "Additional profiles" });
    expect(allowed).toBeDisabled();
    expect(allowed).toHaveTextContent("ghost-profile");
    expect(within(settings).getByRole("combobox", { name: /Default profile/i })).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/unifi/writes")).toHaveLength(0);

    // Refreshing inventory & profiles reconciles the deleted profile and unlocks editing.
    client = makeClient({ profiles: [], allowed: [] });
    profilesList = [...profilesList];
    fireEvent.click(within(settings).getByRole("button", { name: "Refresh inventory and profiles" }));
    await waitFor(() => expect(within(settings).getByRole("combobox", { name: /Default profile/i })).toBeEnabled());
    view.unmount();

    // 4. Left-behind membership cleanup checks capability: "groups" (failing closed when false) and writes error.
    const alert: Alert = {
      id: 91,
      kind: "unifi_member_without_client",
      dedupe_key: "unifi_member_without_client:e1:02:00:00:00:09:99",
      type: "operational",
      severity: "warning",
      area: "health",
      state: "open",
      resolved_by_hand: false,
      title: "Left-behind client memberships",
      details: {
        edge: "e1",
        generation: "g1",
        mac: "02:00:00:00:09:99",
        groups: [{ id: "g-kids", name: "Picket:Default:kids", profile: "kids" }],
      },
      edge: "e1",
      first_seen: T0,
      last_seen: T0,
      count: 1,
    };
    edgeStatus = makeEdgeStatus({
      last_complete_read: {
        ...makeEdgeStatus().last_complete_read!,
        capabilities: { groups: false, tags: true, port_history: true, nat: true },
      },
    });
    const alertApi = mockApi(
      makeClientRoutes({
        status: () => ({ edges: [edgeStatus] }),
        extra: [
          { method: "GET", path: "/alerts/91", body: { alert, history: [], history_dropped: 0 } },
        ],
      }),
    );
    const alertView = renderLive("/alerts/91");
    expect(await screen.findByText(/did not report client groups support/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove from group" })).toBeDisabled();
    expect(alertApi.calls.some((c) => c.method === "POST" && c.path === "/unifi/writes")).toBe(false);
    alertView.unmount();
  });

  it("shows named-only access, network inheritance, conflicts, removed targets, and the reset to the network default (#1257)", async () => {
    const networks: NetworkView[] = [
      { edge: "e1", generation: "g1", id: "net-lan", name: "Main LAN", purpose: "corporate", enabled: true, bindings: [] },
    ];
    const bindings: BindingView[] = [
      {
        id: "b1",
        edge: "e1",
        object: "net-lan",
        profile: "home",
        additional: false,
        state: "active",
        name: "Main LAN",
        name_at_bind: "Main LAN",
        renamed: false,
        created_at: T0,
        updated_at: T0,
      },
      {
        id: "b2",
        edge: "e1",
        object: "net-lan",
        profile: "work",
        additional: true,
        state: "active",
        name: "Main LAN",
        name_at_bind: "Main LAN",
        renamed: false,
        created_at: T0,
        updated_at: T0,
      },
    ];
    const namedOnlyClient = makeClient({
      id: "c-named",
      mac: "02:00:00:00:03:01",
      name: "Named Only Tablet",
      profiles: ["none"],
      allowed: ["kids"],
      effective: [
        {
          edge: "e1",
          assignment: "a1",
          ordinary: { profile: null, selected: null, refusal: "default_none" },
          named: { profiles: ["kids"], refusal: null },
        },
      ],
    });
    const conflictClient = makeClient({
      id: "c-conflict",
      mac: "02:00:00:00:03:02",
      name: "Conflict Phone",
      profiles: ["home", "kids"],
      allowed: [],
      effective: [
        {
          edge: "e1",
          assignment: "a1",
          ordinary: { profile: null, selected: null, refusal: "group_conflict" },
          named: { profiles: [], refusal: "group_conflict" },
        },
      ],
    });
    let inheritClient = makeClient({
      id: "c-inherit",
      mac: "02:00:00:00:03:03",
      name: "Living Room TV",
      profiles: [],
      allowed: [],
      effective: [
        {
          edge: "e1",
          assignment: "a1",
          ordinary: { profile: "home", selected: "network_profile", refusal: null },
          named: { profiles: ["home", "work"], refusal: null },
        },
      ],
    });
    let writes: WriteView[] = [];

    mockApi(
      makeClientRoutes({
        networks,
        bindings,
        clients: () => [namedOnlyClient, conflictClient, inheritClient],
        writes: () => writes,
        extra: [
          {
            method: "POST",
            path: "/unifi/writes",
            body: (c: Call) => {
              const body = c.body as { edge: string; generation: string; op: WriteView["op"] };
              if ("set_profiles" in body.op) {
                const sp = body.op.set_profiles;
                inheritClient = makeClient({
                  ...inheritClient,
                  profiles: sp.profile ? [sp.profile] : [],
                  allowed: sp.allowed ?? [],
                });
              }
              const receipt = makeWrite({
                id: `w-${writes.length + 1}`,
                edge: body.edge,
                generation: body.generation,
                op: body.op,
                state: "verified",
                verified_read: `r-${writes.length + 2}`,
                verified_at: T1,
                activation: [{ edge: body.edge, active: true }],
              });
              writes = [receipt, ...writes];
              return reply(202, receipt);
            },
          },
        ],
      }),
    );

    // 1. Table shows named-only access without discarding it, shows each effective profile once with readable names,
    // and shows conflict without rendering "None" on refused named access.
    const namedView = renderLive("/client-devices/e1%7Cc-named");
    const namedRow = (await screen.findByRole("link", { name: "Named Only Tablet" })).closest("tr")!;
    expect(within(namedRow).getByText("Kids").closest("td")).toHaveTextContent(/^Kids$/);
    const inheritRow = screen.getByRole("link", { name: "Living Room TV" }).closest("tr")!;
    for (const name of ["Home", "Work"]) expect(within(inheritRow).getByText(name)).toHaveClass("profile");
    const ov = await findPanel("Overview");
    expect(within(ov).getByText("Named DoH / DoT access only")).toBeInTheDocument();
    expect(within(ov).getByRole("link", { name: "Kids" })).toBeInTheDocument();
    namedView.unmount();

    const conflictView = renderLive("/client-devices/e1%7Cc-conflict");
    const conflictOv = await findPanel("Overview");
    expect(await within(conflictOv).findByText("Conflicting default profiles")).toBeInTheDocument();
    expect(within(conflictOv).getByText(/Refused — Several profiles of its own/)).toBeInTheDocument();
    // In the list, a sign beside its profiles says what comes of them: by mouse, by keyboard and to a screen reader.
    const conflictRow = screen.getByRole("link", { name: "Conflict Phone" }).closest("tr")!;
    for (const name of ["Home", "Kids"]) expect(within(conflictRow).getByText(name)).toHaveClass("profile");
    const refused = "Conflicting default profiles. Ordinary DNS is refused.";
    const sign = within(conflictRow).getByRole("button", { name: refused });
    act(() => sign.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(refused);
    act(() => sign.blur());
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    fireEvent.change(await screen.findByRole("searchbox", { name: "Search client devices" }), { target: { value: "conflicting" } });
    expect(screen.getByRole("link", { name: "Conflict Phone" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Living Room TV" })).not.toBeInTheDocument();
    conflictView.unmount();

    // 2. Settings starts with the name, as on other resources, then shows what comes from the network.
    const inheritView = renderLive("/client-devices/e1%7Cc-inherit/settings");
    const settings = await findPanel("Settings");
    const defaultProfile = () => within(settings).getByRole("combobox", { name: "Default profile" });
    await waitFor(() => expect(within(defaultProfile()).getByText("Home")).toHaveClass("profile"));
    expect(within(settings).getByRole("group", { name: "Default profile · Network default" })).toBeInTheDocument();
    expect(within(settings).getByText(/Also from the network/)).toHaveTextContent("Also from the network: Work");
    expect(within(settings).getAllByRole("heading").map((h) => h.textContent)).toEqual(["Client settings", "Profiles"]);

    // A profile of its own replaces the network’s; the reset brings those back without sending anything.
    await selectChoiceOption(settings, /Default profile/, "Kids");
    const own = within(settings).getByRole("group", { name: "Default profile · Overridden" });
    expect(within(settings).queryByText(/Also from the network/)).not.toBeInTheDocument();
    const reset = within(own).getByRole("button", { name: "Reset Default profile to default" });
    expect(reset).toHaveAttribute("title", "Reset to Network default · Home");
    fireEvent.click(reset);
    expect(within(defaultProfile()).getByText("Home")).toBeInTheDocument();
    expect(within(settings).queryByRole("button", { name: "Queue UniFi change" })).not.toBeInTheDocument();

    // Add explicit additional profile (Kids) while keeping Network default (inherit).
    function toggleProfile(option: HTMLElement) {
      fireEvent.pointerDown(option);
      fireEvent.click(option);
    }
    const additional = () => within(settings).getByRole("combobox", { name: "Additional profiles" });
    expect(additional()).toHaveTextContent("None");
    fireEvent.click(additional());
    const kids = await screen.findByRole("option", { name: "Kids" });
    toggleProfile(kids);
    const work = screen.getByRole("option", { name: "Work" });
    toggleProfile(work);
    expect(within(kids).getByText("Kids")).toHaveClass("profile", "teal");
    expect(within(additional()).getByText("Kids")).toHaveClass("profile", "teal");
    expect(within(additional()).getByText("Work")).toHaveClass("profile", "teal");
    expect(kids).toHaveAttribute("aria-selected", "true");
    const home = screen.getByRole("option", { name: "Home" });
    toggleProfile(home);
    expect(within(additional()).getByText("+1")).toBeInTheDocument();
    toggleProfile(home);
    toggleProfile(work);
    fireEvent.keyDown(work, { key: "Escape" });
    fireEvent.click(within(settings).getByRole("button", { name: "Queue UniFi change" }));
    await waitFor(() => expect(writes).toHaveLength(1));
    await waitFor(() => expect(additional()).toBeEnabled());

    // Cancel brings a removed profile back.
    fireEvent.click(additional());
    const savedKids = await screen.findByRole("option", { name: "Kids", selected: true });
    toggleProfile(savedKids);
    fireEvent.keyDown(savedKids, { key: "Escape" });
    expect(additional()).toHaveTextContent("None");
    fireEvent.click(within(settings).getByRole("button", { name: "Cancel" }));
    expect(additional()).toHaveTextContent("Kids");
    inheritView.unmount();
  });
});

it.each([
  ["its network has no profile", "network_unassigned", [], ["Picket doesn’t answer this device"]],
  ["it may only name a profile over encrypted DNS", "network_unassigned", ["kids"], ["Picket doesn’t answer this device’s ordinary DNS"]],
  ["it has a profile of its own there, which it does answer", null, [], []],
])("warns in a client's settings that Picket doesn't answer it when %s", async (_, refusal, named, warnings) => {
  const ordinary = refusal ? { profile: null, selected: null, refusal } : { profile: "kids", selected: "group_profile", refusal };
  const client = makeClient({
    effective: [{ edge: "e1", assignment: "a1", ordinary, named: { profiles: named, refusal: null } }],
  });
  mockApi(
    makeClientRoutes({
      clients: () => [client],
      networks: [{ edge: "e1", generation: "g1", id: "net-lan", name: "Lab", bindings: [] }],
    }),
  );
  renderLive("/client-devices/e1%7Cc1/settings");
  const settings = within(await findPanel("Settings"));
  await settings.findByRole("combobox", { name: "Default profile" });
  expect(settings.queryAllByText(/^Picket doesn’t answer/).map((title) => title.textContent)).toEqual(warnings);
  if (warnings.length) expect(await settings.findByRole("link", { name: "Lab" })).toHaveAttribute("href", "/networks/net-lan");
});
