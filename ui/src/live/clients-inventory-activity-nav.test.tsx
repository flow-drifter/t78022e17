import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Alert, AllowGrant, KnownDevice, SeenDevice, TempAllowView } from "@/api/types";
import { mockApi, reply, type Call } from "@/test/mock-api";
import {
  deferred,
  findPanel,
  makeClient,
  makeClientRoutes,
  makeDevice,
  makeEdgeStatus,
  makeSeen,
  renderLive,
  T0,
  T1,
  T_FUT,
} from "./clients-test-fixtures";

describe("Client inventory hygiene, scoping, recovery, Activity, temp allows, and navigation (#1255-#1261)", () => {
  it("lists Core's client devices without UniFi infrastructure, preserving reused-IP and cross-gateway clients (#1255, #1256, #1367)", async () => {
    const gw = makeDevice({ id: "gw-1", mac: "02:00:00:00:00:01", name: "Core UDM", is_gateway: true, type: "udm" });
    const ap = makeDevice({ id: "ap-1", mac: "02:00:00:00:00:02", name: "Hallway AP", ips: ["192.0.2.2"] });
    const sw = makeDevice({ id: "sw-1", mac: "02:00:00:00:00:03", name: "Core Switch", type: "usw" });

    // Core leaves e1's equipment out of `clients_only` results; the UI no longer filters it.
    const seenRows: SeenDevice[] = [
      // Same controller ID on ANOTHER gateway (e2) is a genuine client, NOT e1's AP.
      makeSeen({ edge: "e2", key: "02:00:00:00:99:02", mac: "02:00:00:00:99:02", id: "ap-1", dhcp_name: "Cabin Laptop", queries: 4 }),
      // Reused IP address-only observed client (shares 192.0.2.2 with e1 AP): must NOT be excluded by IP!
      makeSeen({ edge: "e1", key: "192.0.2.2", mac: null, id: null, addresses: ["192.0.2.2", "192.0.2.99"], queries: 3 }),
      // Roaming client seen on both e1 and e2 with separate per-gateway counts.
      makeSeen({ edge: "e1", key: "02:00:00:00:05:55", mac: "02:00:00:00:05:55", id: "c-roam-e1", addresses: ["192.0.2.50", "192.0.2.51"], queries: 2, blocked: 1 }),
      makeSeen({ edge: "e2", key: "02:00:00:00:05:55", mac: "02:00:00:00:05:55", id: "c-roam-e2", addresses: ["198.51.100.50"], queries: 7, blocked: 0 }),
    ];
    const offlineRoamE1 = makeClient({
      edge: "e1",
      id: "c-roam-e1",
      mac: "02:00:00:00:05:55",
      name: "Roaming Tablet",
      ips: [],
      active: false,
    });
    const roamE2 = makeClient({
      edge: "e2",
      id: "c-roam-e2",
      mac: "02:00:00:00:05:55",
      name: "Roaming Tablet Cabin",
      ips: ["198.51.100.50"],
      active: true,
    });

    const api = mockApi(
      makeClientRoutes({
        edges: [
          { id: "e1", name: "Office gateway", gateway_id: "gw-1", online: true },
          { id: "e2", name: "Cabin gateway", gateway_id: null, online: true },
        ],
        clients: () => [offlineRoamE1, roamE2],
        unifiDevices: () => [gw, ap, sw],
        seen: () => ({
          items: seenRows,
          next_cursor: null,
          total: seenRows.length,
          range: { clipped: true, from: T0, to: T1, retained_from: T0, complete: true },
          complete: true,
          inventory_complete: true,
        }),
      }),
    );

    const view = renderLive("/clients");
    expect(await screen.findByRole("link", { name: "Roaming Tablet" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Cabin Laptop" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "192.0.2.2" })).toBeInTheDocument();

    expect(screen.queryByText(gw.mac!)).not.toBeInTheDocument();
    expect(screen.getByText(/Showing 4 clients \(4 active since /)).toBeInTheDocument();
    expect(screen.queryByText("Showing retained range")).not.toBeInTheDocument();

    // Requested per_edge=true and clients_only=true on /devices for gateway-faithful client counts.
    expect(
      api.calls.some(
        (c) => c.path === "/devices" && c.query.get("per_edge") === "true" && c.query.get("clients_only") === "true",
      ),
    ).toBe(true);
    const e1Row = screen.getByRole("link", { name: "Roaming Tablet" }).closest("tr")!;
    const e2Row = screen.getByRole("link", { name: "Roaming Tablet Cabin" }).closest("tr")!;
    expect(within(e1Row).getByText("2 (1 blocked)")).toBeInTheDocument();
    expect(within(e2Row).getByText("7 (0 blocked)")).toBeInTheDocument();

    // Opening offline controller row distinguishes Current addresses ("None reported") from Observed addresses.
    fireEvent.click(screen.getByRole("link", { name: "Roaming Tablet" }));
    const ov = await findPanel("Overview");
    expect(await within(ov).findByText("None reported")).toBeInTheDocument();
    expect(within(ov).getByText("192.0.2.50, 192.0.2.51")).toBeInTheDocument();
    expect(within(ov).queryByText("Showing retained range")).not.toBeInTheDocument();
    view.unmount();

    // Opening a direct /clients/<edge>|<ap-id> link guides to the proper UniFi Devices inspector.
    const equipView = renderLive("/clients/e1%7Cap-1");
    expect(await screen.findByText("Listed under UniFi Devices")).toBeInTheDocument();
    const openEquip = screen.getByRole("link", { name: /Hallway AP.*Open in UniFi Devices/i });
    expect(openEquip).toHaveAttribute("href", "/unifi/dev%3Ae1%3Aap-1");
    equipView.unmount();
  });

  it("handles read ordering, partial failures, expired observed deep links, and separated offline/stale/pending notices (#1258)", async () => {
    const clientsGate = deferred();
    const seenGate = deferred();
    let clientsFail = false;

    mockApi(
      makeClientRoutes({
        clients: async () => {
          await clientsGate.promise;
          if (clientsFail) return reply(503, { error: { code: "unavailable", message: "clients down" } });
          return [makeClient({ id: "c1", name: "Studio Mac" })];
        },
        seen: async () => {
          await seenGate.promise;
          return { items: [], next_cursor: null, total: 0, complete: true };
        },
        refuses: { clients: true },
      }),
    );

    // 1. Observed resolves empty BEFORE controller finishes -> must stay loading, never flash empty!
    const orderView = renderLive("/clients");
    seenGate.resolve();
    await waitFor(() => expect(screen.getByText("Loading client devices…")).toBeInTheDocument());
    expect(screen.queryByText("No client devices seen yet.")).not.toBeInTheDocument();

    clientsFail = true;
    clientsGate.resolve();
    expect(await screen.findByText("Could not load UniFi client inventory")).toBeInTheDocument();
    expect(screen.queryByText("No client devices seen yet.")).not.toBeInTheDocument();
    clientsFail = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("link", { name: "Studio Mac" })).toBeInTheDocument();
    orderView.unmount();

    // 1b. When Core has not read a gateway's UniFi inventory, its equipment may be listed and the
    // active count is approximate; once read, Core leaves the equipment out (#1255, #1367).
    let inventoryRead = false;
    const unreadAp = makeSeen({
      edge: "e1",
      key: "02:00:00:00:00:99",
      mac: "02:00:00:00:00:99",
      addresses: ["192.0.2.99"],
      queries: 5,
    });
    const equipApi = mockApi(
      makeClientRoutes({
        seen: () =>
          inventoryRead
            ? { items: [], next_cursor: null, total: 0, complete: true, inventory_complete: true }
            : { items: [unreadAp], next_cursor: null, total: 1, complete: true, inventory_complete: false },
      }),
    );
    const equipView = renderLive("/clients");
    expect(await screen.findByText("UniFi inventory not read for every gateway")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "02:00:00:00:00:99" })).toBeInTheDocument();
    expect(screen.getByText(/\(about 1 active/)).toBeInTheDocument();
    // The equipment list feeds uplink names only; the rows come from Core's client list.
    expect(equipApi.calls.some((c) => c.path === "/unifi/devices")).toBe(true);
    inventoryRead = true;
    await equipView.qc.invalidateQueries({ queryKey: ["devices"] });
    await waitFor(() => expect(screen.queryByRole("link", { name: "02:00:00:00:00:99" })).not.toBeInTheDocument());
    expect(screen.queryByText("UniFi inventory not read for every gateway")).not.toBeInTheDocument();
    equipView.unmount();

    // 2. Expired observed-client deep link (422 range_not_retained) falls back to retained lookup and resolves!
    const retainedClient = makeSeen({
      edge: "e1",
      key: "192.0.2.88",
      addresses: ["192.0.2.88"],
      dhcp_name: "Legacy Printer",
      queries: 4,
    });
    mockApi(
      makeClientRoutes({
        seen: (c: Call) => {
          if (c.query.get("from")) {
            return reply(422, {
              error: { code: "range_not_retained", message: "Range before retained history.", retained_from: T0 },
            });
          }
          return { items: [retainedClient], next_cursor: null, total: 1, complete: true };
        },
        refuses: { seen: true },
      }),
    );
    const expiredView = renderLive("/clients/e1%7C192.0.2.88?from=2025-01-01T00:00:00Z&to=2025-01-02T00:00:00Z");
    const expiredOv = await findPanel("Overview");
    expect(await within(expiredOv).findByRole("heading", { name: "Legacy Printer" })).toBeInTheDocument();
    expiredView.unmount();

    // 3. Offline gateway + stale controller snapshot + pending assignment, plus active status with stale data.
    mockApi(
      makeClientRoutes({
        edges: [{ id: "e1", name: "Office gateway", gateway_id: "gw-1", online: false }],
        clients: () => [makeClient({ id: "c1", name: "Studio Mac" })],
        status: () => ({
          edges: [
            makeEdgeStatus({
              ready: false,
              state: "pending",
              site: { id: "site-1", name: "Default", freshness: "stale", observed_at: T0, clients_left_out: 0 },
            }),
          ],
        }),
      }),
    );
    const statusView = renderLive("/clients/e1%7Cc1");
    const ov = await findPanel("Overview");
    expect(await within(ov).findByText("Gateway offline")).toBeInTheDocument();
    expect(within(ov).getByText("Stale controller snapshot")).toBeInTheDocument();
    expect(within(ov).getByText("Assignment pending gateway activation")).toBeInTheDocument();
    expect(within(ov).getByRole("heading", { name: "Studio Mac" })).toBeInTheDocument();
    statusView.unmount();

    mockApi(
      makeClientRoutes({
        edges: [{ id: "e1", name: "Office gateway", gateway_id: "gw-1", online: true }],
        clients: () => [makeClient({ id: "c1", name: "Studio Mac" })],
        status: () => ({
          edges: [
            makeEdgeStatus({
              ready: false,
              state: "active",
              site: { id: "site-1", name: "Default", freshness: "stale", observed_at: T0, clients_left_out: 0 },
            }),
          ],
        }),
      }),
    );
    const activeStaleView = renderLive("/clients/e1%7Cc1");
    const activeStaleOv = await findPanel("Overview");
    expect(await within(activeStaleOv).findByText("Stale controller snapshot")).toBeInTheDocument();
    expect(within(activeStaleOv).queryByText("Gateway offline")).not.toBeInTheDocument();
    expect(within(activeStaleOv).getByRole("heading", { name: "Studio Mac" })).toBeInTheDocument();
    activeStaleView.unmount();
  });

  it("says how many offline clients of large sites aren't listed", async () => {
    const site = { id: "site-1", name: "Default", freshness: "fresh" as const, observed_at: T0 };
    let leftOut = [1000, 118];
    mockApi(
      makeClientRoutes({
        edges: [
          { id: "e1", name: "Office gateway", gateway_id: "gw-1", online: true },
          { id: "e2", name: "Attic gateway", gateway_id: "gw-2", online: true },
        ],
        clients: () => [makeClient({ id: "c1", name: "Studio Mac" })],
        status: () => ({
          edges: leftOut.map((n, i) => makeEdgeStatus({ edge: `e${i + 1}`, site: { ...site, clients_left_out: n } })),
        }),
      }),
    );
    const large = renderLive("/clients");
    expect(await screen.findByText(/1,118 more offline clients than Picket/)).toBeInTheDocument();
    leftOut = [0, 0];
    await large.qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    await waitFor(() => expect(screen.queryByText(/more offline clients than Picket/)).not.toBeInTheDocument());
    expect(screen.getByText("Studio Mac")).toBeInTheDocument();
  });

  it("says when no profile answered a client's queries, and from when Core still counts them", async () => {
    const range = { from: "2026-07-01T00:00:00.000Z", to: "2026-07-01T06:00:00.000Z" };
    mockApi(
      makeClientRoutes({
        seen: () => ({ items: [makeSeen({ edge: "e1", key: "192.0.2.90", mac: null, id: null, addresses: ["192.0.2.90"] })] }),
        extra: [
          {
            method: "GET",
            path: "/logs/totals",
            body: {
              from: "2026-07-01T04:00:00.000Z",
              to: range.to,
              total: 3,
              traced: 0,
              by_decision: { allow: 0, block: 0, refused: 3, rewrite: 0, servfail: 0 },
              complete: true,
              step_s: 300,
              over_time: [],
              most: { names: [], blocked_names: [], devices: [], profiles: [] },
            },
          },
          { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
        ],
      }),
    );
    renderLive(`/clients/e1%7C192.0.2.90/activity?${new URLSearchParams(range).toString()}`);
    const activity = within(await findPanel("Activity"));
    const empty = await activity.findByText("No profile answered the 3 queries in this time range.");
    expect(within(empty.closest("section")!).getByText(/^Since /)).toBeInTheDocument();
  });

  it("doesn't say that a client had no queries before its totals are read, or when they fail", async () => {
    const totals = deferred();
    mockApi(
      makeClientRoutes({
        seen: () => ({ items: [makeSeen({ edge: "e1", key: "192.0.2.90", mac: null, id: null, addresses: ["192.0.2.90"] })] }),
        extra: [
          { method: "GET", path: "/logs/totals", body: async () => {
            await totals.promise;
            return reply(500, { error: { code: "internal", message: "totals broke" } });
          } },
          { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
        ],
      }),
    );
    renderLive("/clients/e1%7C192.0.2.90/activity");
    const activity = within(await findPanel("Activity"));
    expect(await activity.findByText("Loading profiles used…")).toBeInTheDocument();
    expect(activity.queryByText("No queries in this time range.")).toBeNull();
    totals.resolve();
    expect(await activity.findByText("Not available")).toBeInTheDocument();
    expect(activity.queryByText("No queries in this time range.")).toBeNull();
  });

  it("renders directly addressable Activity tab with Profiles used, Observed protection history, and address-scoped fallback (#1256, #1259)", async () => {
    const api = mockApi(
      makeClientRoutes({
        clients: () => [makeClient({ id: "c1", name: "Studio Mac" })],
        seen: () => ({
          items: [
            makeSeen({
              edge: "e1",
              key: "192.0.2.90",
              addresses: ["192.0.2.90", "192.0.2.91"],
              dhcp_name: "Multi-IP Box",
              queries: 6,
            }),
          ],
          next_cursor: null,
          total: 1,
          complete: true,
        }),
        extra: [
          {
            method: "GET",
            path: "/logs/totals",
            body: {
              from: T0,
              to: T1,
              total: 12,
              by_decision: { allow: 9, block: 2, refused: 1, rewrite: 0, servfail: 0 },
              complete: true,
              step_s: 300,
              over_time: [],
              most: {
                names: [{ key: "example.org", count: 9 }],
                blocked_names: [{ key: "ads.example", count: 2 }],
                devices: [],
                profiles: [
                  { key: "home", count: 7 },
                  { key: "kids", count: 4 },
                ],
              },
            },
          },
          { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
          {
            method: "GET",
            path: "/devices/c1/protection",
            body: {
              device: "02:00:00:00:01:01",
              complete: false,
              range: { from: T0, to: T1, clipped: true, retained_from: T0, complete: true },
              observed: [
                { edge: "e1", listener: "lan", profile: "kids", selected: "group_profile", queries: 4, last_seen: T1 },
                { edge: "e1", listener: "lan", profile: "home", selected: "network_profile", queries: 7, last_seen: T0 },
                { edge: "e1", listener: "lan", profile: null, selected: "default_none", queries: 1, last_seen: T0 },
              ],
            },
          },
        ],
      }),
    );

    const actView = renderLive("/clients/e1%7Cc1/activity");
    const actPanel = await findPanel("Activity");
    expect(await within(actPanel).findByText("Profiles used")).toBeInTheDocument();
    expect(within(actPanel).getByRole("link", { name: /Home.*7 queries/i })).toBeInTheDocument();
    expect(within(actPanel).getByRole("link", { name: /Kids.*4 queries/i })).toBeInTheDocument();
    expect(await within(actPanel).findByText("Older profiles left out")).toBeInTheDocument();
    expect(within(actPanel).queryByText("Showing retained range")).not.toBeInTheDocument();
    // Core no longer keeps the whole range: the section says from when it counts.
    const used = within(actPanel).getByRole("heading", { name: "Profiles used" }).closest("section")!;
    expect(within(used).getByText(/^Since /)).toBeInTheDocument();
    expect(within(actPanel).getByText(/Its own profile/)).toBeInTheDocument();
    expect(within(actPanel).getByText(/No profile \(refused\)/)).toBeInTheDocument();
    expect(within(actPanel).getByText(/No default profile/)).toBeInTheDocument();
    actView.unmount();

    // Log-only multi-IP device explains address-scoped fallback, lets user switch observed addresses,
    // and never calls /devices/{id}/protection without a controller ID.
    const protCallsBefore = api.calls.filter((c) => c.path.endsWith("/protection")).length;
    const logOnlyView = renderLive("/clients/e1%7C192.0.2.90/activity");
    const logAct = await findPanel("Activity");
    expect(await within(logAct).findByText("Address-scoped activity")).toBeInTheDocument();
    expect(within(logAct).getByText("Profiles used")).toBeInTheDocument();
    const addrChoice = within(logAct).getByRole("combobox", { name: "Observed address" });
    fireEvent.click(addrChoice);
    const opt2 = await screen.findByRole("option", { name: "192.0.2.91" });
    fireEvent.pointerDown(opt2);
    fireEvent.mouseUp(opt2);
    fireEvent.click(opt2);
    await waitFor(() =>
      expect(api.calls.some((c) => c.path === "/logs/totals" && c.query.get("source_addr") === "192.0.2.91")).toBe(true),
    );
    expect(api.calls.filter((c) => c.path.endsWith("/protection"))).toHaveLength(protCallsBefore);
    logOnlyView.unmount();
  });

  it("confirms temporary allow revocation, shows pending/refused at 0 active allows, surfaces truncation, and opens DNS target in Queries (#1260)", async () => {
    const revoked: string[] = [];
    const dnsAllow: TempAllowView = {
      edge: "e1",
      allow_id: "a-dns-1",
      device: "02:00:00:00:01:01",
      device_id: "c1",
      source_addr: "192.0.2.20",
      kind: "dns",
      target: "docs.example.org",
      subdomains: true,
      profile: "kids",
      state: "active",
      revoke_pending: false,
      created_at: T0,
      expires_at: T_FUT,
    };
    const ipAllow: TempAllowView = {
      edge: "e1",
      allow_id: "a-ip-1",
      device: "02:00:00:00:01:01",
      device_id: "c1",
      source_addr: "192.0.2.20",
      kind: "ip",
      target: "198.51.100.10",
      profile: null,
      state: "active",
      revoke_pending: false,
      created_at: T0,
      expires_at: T_FUT,
    };
    const pendingGrant: AllowGrant = {
      id: "g-pend-1",
      edge: "e1",
      record: "rec-1",
      device: "02:00:00:00:01:01",
      device_id: "c1",
      source_addr: "192.0.2.20",
      target: "media.example.org",
      subdomains: true,
      profile: "kids",
      requested_at: T0,
      expires_at: T_FUT,
      state: "requested",
    };

    const extAllow: TempAllowView = {
      edge: "e1",
      allow_id: "a-ext-1",
      device: "02:00:00:00:01:01",
      device_id: "c1",
      source_addr: "192.0.2.20",
      kind: "dns",
      target: "cdn.example.org",
      subdomains: false,
      profile: "kids",
      created_at: T0,
      expires_at: T_FUT,
      state: "active",
      revoke_pending: false,
    };
    const unstatedAllow: TempAllowView = {
      edge: "e1",
      allow_id: "a-unstated-1",
      device: "02:00:00:00:01:01",
      device_id: "c1",
      source_addr: "192.0.2.20",
      kind: "dns",
      target: "old.example.org",
      subdomains: null,
      profile: "kids",
      created_at: T0,
      expires_at: T_FUT,
      state: "active",
      revoke_pending: false,
    };
    const historicalIpOnlyAllow: TempAllowView = {
      edge: "e1",
      allow_id: "a-ip-shared",
      device: null,
      device_id: null,
      source_addr: "192.0.2.55",
      kind: "dns",
      target: "other-host.example",
      profile: "home",
      created_at: T0,
      expires_at: T_FUT,
      state: "active",
      revoke_pending: false,
    };

    let activeList: TempAllowView[] = [];
    let grantsList: AllowGrant[] = [pendingGrant];
    let truncateAllows = false;
    mockApi(
      makeClientRoutes({
        clients: () => [makeClient({ id: "c1", name: "Workstation" })],
        seen: () => ({
          items: [
            makeSeen({
              edge: "e1",
              key: "02:00:00:00:09:55",
              mac: "02:00:00:00:09:55",
              addresses: ["192.0.2.55"],
              queries: 3,
            }),
          ],
          next_cursor: null,
          total: 1,
          complete: true,
        }),
        allows: (c: Call) => {
          if (truncateAllows) {
            const raw = c.query.get("cursor");
            const pageNum = raw ? Number(Buffer.from(raw, "base64url").toString("utf8").replace("p-", "")) : 0;
            const nextCursor = Buffer.from(`p-${pageNum + 1}`).toString("base64url");
            return { items: pageNum === 0 ? activeList : [], next_cursor: nextCursor };
          }
          return { items: activeList, next_cursor: null };
        },
        grants: () => ({ items: grantsList, next_cursor: null }),
        extra: [
          {
            method: "POST",
            path: "/edges/e1/allows/a-dns-1/revoke",
            body: () => {
              revoked.push("a-dns-1");
              activeList = activeList.map((a) => (a.allow_id === "a-dns-1" ? { ...a, revoke_pending: true } : a));
              return { request_id: "req-1" };
            },
          },
        ],
      }),
    );

    // 1. At 0 active allows, pending grant STILL shows in Client Devices table!
    const zeroActiveView = renderLive("/clients");
    const row = (await screen.findByRole("link", { name: "Workstation" })).closest("tr")!;
    expect(within(row).getByText("1 pending")).toBeInTheDocument();
    zeroActiveView.unmount();

    // 2. Active DNS allows whose scope Core reports (one whose grant is off the loaded page, one the
    // extension made with no grant), one whose scope was never reported, an IP allow, and truncation:
    activeList = [dnsAllow, extAllow, unstatedAllow, ipAllow, historicalIpOnlyAllow];
    grantsList = [pendingGrant];
    truncateAllows = true;
    const view = renderLive("/clients/e1%7Cc1");
    const ov = await findPanel("Overview");
    expect(await within(ov).findByText("Temporary access results truncated")).toBeInTheDocument();
    expect(within(ov).getByText("docs.example.org")).toBeInTheDocument();
    expect(within(ov).getByText("cdn.example.org")).toBeInTheDocument();
    expect(within(ov).getByText("198.51.100.10")).toBeInTheDocument();
    expect(within(ov).getAllByText("Kids").length).toBeGreaterThanOrEqual(1);

    // Core's scope, not a grant, sets match=suffix and "Target and subdomains" in the Revoke dialog.
    const dnsCard = within(ov).getByText("docs.example.org").closest<HTMLElement>(".live-card")!;
    const extCard = within(ov).getByText("cdn.example.org").closest<HTMLElement>(".live-card")!;
    const unstatedCard = within(ov).getByText("old.example.org").closest<HTMLElement>(".live-card")!;
    const ipCard = within(ov).getByText("198.51.100.10").closest<HTMLElement>(".live-card")!;
    const queryLink = within(dnsCard).getByRole("link", { name: /Open in Queries/i });
    expect(queryLink.getAttribute("href")).toContain("edge=e1");
    expect(queryLink.getAttribute("href")).toContain("device=c1");
    expect(queryLink.getAttribute("href")).toContain("qname=docs.example.org");
    expect(queryLink.getAttribute("href")).toContain("match=suffix");
    expect(within(ipCard).queryByRole("link", { name: /Open in Queries/i })).not.toBeInTheDocument();
    expect(ipCard).toHaveTextContent("This IP address only");

    // An extension-made allow with no grant has its exact scope from Core.
    expect(extCard).toHaveTextContent("Exact target only");
    expect(within(extCard).getByRole("link", { name: /Open in Queries/i }).getAttribute("href")).toContain("match=exact");
    fireEvent.click(within(extCard).getByRole("button", { name: "Revoke" }));
    const extDlg = await screen.findByRole("dialog");
    expect(extDlg).toHaveTextContent("Exact target only");
    fireEvent.click(within(extDlg).getByRole("button", { name: "Cancel" }));

    // A scope never reported is said to be unknown, and Queries isn't narrowed to either match.
    expect(unstatedCard).toHaveTextContent("Scope not reported by the gateway");
    expect(within(unstatedCard).getByRole("link", { name: /Open in Queries/i }).getAttribute("href")).not.toContain(
      "match=",
    );

    // Cancel sends nothing; Confirm sends exactly once.
    fireEvent.click(within(dnsCard).getByRole("button", { name: "Revoke" }));
    const dlg = await screen.findByRole("dialog");
    expect(dlg).toHaveTextContent("Revoke temporary allow?");
    expect(dlg).toHaveTextContent("docs.example.org");
    expect(dlg).toHaveTextContent("Target and subdomains");
    fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
    expect(revoked).toEqual([]);

    fireEvent.click(within(dnsCard).getByRole("button", { name: "Revoke" }));
    const confirmDlg = await screen.findByRole("dialog");
    fireEvent.click(within(confirmDlg).getByRole("button", { name: "Revoke allow" }));
    expect(await screen.findByText("Temporary allow revoke requested")).toBeInTheDocument();
    expect(revoked).toEqual(["a-dns-1"]);
    view.unmount();

    // 3. MAC-keyed observed-only client must NEVER claim or offer Revoke on an address-only allow sharing a historical IP (#1256).
    truncateAllows = false;
    const macObservedView = renderLive("/clients/e1%7C02%3A00%3A00%3A00%3A09%3A55");
    const macOv = await findPanel("Overview");
    expect(await within(macOv).findByText("No active temporary allows or recent grants.")).toBeInTheDocument();
    expect(within(macOv).queryByText("other-host.example")).not.toBeInTheDocument();
    macObservedView.unmount();
  });

  it("shows connection/hostname/uplinks, Connected clients on equipment, refused-allow device link, and safe /devices/<id> resolver (#1261)", async () => {
    const sw = makeDevice({ id: "sw-1", mac: "02:00:00:00:00:03", name: "Core Switch", type: "usw" });
    const ap = makeDevice({ id: "ap-1", mac: "02:00:00:00:00:02", name: "Hallway AP", type: "uap" });
    const wiredClient = makeClient({
      id: "c1",
      mac: "02:00:00:00:01:01",
      name: "Alias Name",
      hostname: "real-host",
      wired: true,
      uplink: { switch_mac: sw.mac, port: 4, port_name: "Desk Jack" },
    });
    const wifiClient = makeClient({
      id: "c2",
      mac: "02:00:00:00:01:02",
      name: "Phone",
      hostname: "phone-wifi",
      wired: false,
      active: false,
      uplink: { ap_mac: ap.mac, essid: "Home-5G" },
    });
    const knownDevices: KnownDevice[] = [
      { id: "c1", edge: "e1", mac: wiredClient.mac ?? "", name: "Alias Name", unifi_device: false },
      { id: "sw-1", edge: "e1", mac: sw.mac!, name: "Core Switch", unifi_device: true },
      { id: "shared-id", edge: "e1", mac: "02:00:00:00:08:01", name: "Office Shared", unifi_device: false },
      { id: "shared-id", edge: "e2", mac: "02:00:00:00:08:02", name: "Cabin Shared", unifi_device: false },
    ];
    const refusedAlert: Alert = {
      id: 77,
      kind: "temporary_allow_refused",
      dedupe_key: "temporary_allow_refused:e1:g-ref-1",
      type: "operational",
      severity: "warning",
      area: "health",
      state: "open",
      resolved_by_hand: false,
      title: "Temporary allow refused",
      details: {
        edge: "e1",
        grant: "g-ref-1",
        record: "rec-77",
        device: "02:00:00:00:01:01",
        name: "blocked.example",
        code: "bypass_off",
      },
      edge: "e1",
      first_seen: T0,
      last_seen: T0,
      count: 1,
    };

    mockApi(
      makeClientRoutes({
        edges: [
          { id: "e1", name: "Office gateway", gateway_id: "gw-1", online: true },
          { id: "e2", name: "Cabin gateway", gateway_id: null, online: true },
        ],
        clients: () => [wiredClient, wifiClient],
        unifiDevices: () => [sw, ap],
        knownDevices,
        grants: () => ({
          items: [
            {
              id: "g-ref-1",
              edge: "e1",
              record: "rec-77",
              device: "02:00:00:00:01:01",
              device_id: "c1",
              source_addr: "192.0.2.20",
              target: "blocked.example",
              subdomains: false,
              requested_at: T0,
              expires_at: T_FUT,
              state: "refused",
              refusal: "bypass_off",
              alert_id: 77,
            },
          ],
          next_cursor: null,
        }),
        extra: [
          { method: "GET", path: "/alerts/77", body: { alert: refusedAlert, history: [], history_dropped: 0 } },
        ],
      }),
    );

    // 1. Client table sorting, hostname when aliased, and verified uplink link.
    const cliView = renderLive("/clients/e1%7Cc1");
    const ov = await findPanel("Overview");
    expect(await within(ov).findByText("real-host")).toBeInTheDocument();
    expect(within(ov).getByText("Wired · Port 4 (Desk Jack)")).toBeInTheDocument();
    const uplinkLink = within(ov).getByRole("link", { name: /Core Switch.*Uplink switch/i });
    expect(uplinkLink).toHaveAttribute("href", "/unifi/dev%3Ae1%3Asw-1");

    // Sort Client column descending and verify aria-sort updates.
    const clientHeader = screen.getByRole("columnheader", { name: /Client/i });
    expect(clientHeader).toHaveAttribute("aria-sort", "ascending");
    fireEvent.click(within(clientHeader).getByRole("button"));
    expect(clientHeader).toHaveAttribute("aria-sort", "descending");
    cliView.unmount();

    // 2. UniFi equipment inspector exposes Connected clients linking back to the client.
    const swView = renderLive("/unifi/dev%3Ae1%3Asw-1");
    expect(await screen.findByText("Connected clients (1)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Alias Name.*Online · Desk Jack/i })).toHaveAttribute("href", "/clients/e1%7Cc1");
    swView.unmount();

    // 3. Refused temporary allow alert links directly to the verified client device.
    const alertView = renderLive("/alerts/77");
    expect(await screen.findByRole("link", { name: /Alias Name.*Client device/i })).toHaveAttribute("href", "/clients/e1%7Cc1");
    alertView.unmount();

    // 4. Cross-inventory /devices/<id> resolver redirects uniquely, disambiguates collisions without guessing, and scopes with ?edge=.
    const uniqueView = renderLive("/devices/sw-1");
    await waitFor(() => expect(window.location.pathname).toBe("/unifi/dev%3Ae1%3Asw-1"));
    uniqueView.unmount();

    const ambigView = renderLive("/devices/shared-id");
    expect(await screen.findByText("Multiple gateways list this device ID")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Office Shared/i })).toHaveAttribute("href", "/clients/e1%7Cshared-id");
    expect(screen.getByRole("link", { name: /Cabin Shared/i })).toHaveAttribute("href", "/clients/e2%7Cshared-id");
    ambigView.unmount();

    const scopedView = renderLive("/devices/shared-id?edge=e2");
    await waitFor(() => expect(window.location.pathname).toBe("/clients/e2%7Cshared-id"));
    scopedView.unmount();
  });
});
