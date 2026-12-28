import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { AllowGrant, ProfileUsage, TempAllowView, UnifiClientView, UnifiDeviceView } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import {
  findUnifiDevice,
  profileMemberTarget,
  unifiClientKey,
  unifiClientRowId,
  unifiDeviceKey,
  unifiDeviceRowId,
} from "./unifi-identity";

const T0 = "2026-12-19T10:00:00Z";
const T1 = "2026-12-19T11:00:00Z";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

function makeStationCommon(edge: string, id: string, mac: string, name: string, ip: string, selected: string) {
  return {
    edge,
    generation: "g1",
    id,
    mac,
    name,
    ips: [ip],
    profiles: ["kids"],
    allowed: [] as string[],
    effective: [
      {
        edge,
        assignment: "lease-1",
        ordinary: { profile: "kids", selected, refusal: null },
        named: { profiles: ["kids"], refusal: null },
      },
    ],
  };
}

function makeClient(overrides: Partial<UnifiClientView> = {}): UnifiClientView {
  const edge = overrides.edge ?? "e1";
  return {
    ...makeStationCommon(edge, "cli-e1", "aa:bb:cc:dd:ee:10", "Office Tablet", "192.168.10.20", "group_profile"),
    hostname: "office-tablet",
    network_id: "lan",
    active: true,
    wired: false,
    groups: [],
    ...overrides,
  };
}

function makeDevice(overrides: Partial<UnifiDeviceView> = {}): UnifiDeviceView {
  const edge = overrides.edge ?? "e1";
  return {
    ...makeStationCommon(edge, "ap-shared", "bb:00:00:00:00:01", "Office AP", "192.168.10.2", "device_tag"),
    model: "U6-Pro",
    type: "uap",
    is_gateway: false,
    connected: true,
    adoption: "adopted",
    ...overrides,
  };
}

function baseProfileRoutes() {
  return [
    {
      method: "GET" as const,
      path: "/profiles",
      body: { items: [{ id: "kids", name: "Kids", upstream_group: "cf" }], next_cursor: null },
    },
    {
      method: "GET" as const,
      path: "/upstream-groups",
      body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null },
    },
    { method: "GET" as const, path: "/bundles", body: { items: [], next_cursor: null } },
    { method: "GET" as const, path: "/forward-zones", body: { items: [], next_cursor: null } },
  ];
}

describe("shared UniFi destination identity helpers (#1063)", () => {
  it("prefers controller IDs, normalizes MAC fallbacks, and isolates identical IDs or MACs across gateways", () => {
    expect(unifiClientKey({ id: "cli-1", mac: "AA:BB:CC:DD:EE:10", ips: ["192.168.10.20"] })).toBe("cli-1");
    expect(unifiClientKey({ id: null, mac: "AA:BB:CC:DD:EE:10", ips: ["192.168.10.20"] })).toBe("aa:bb:cc:dd:ee:10");
    expect(unifiClientKey({ id: "", mac: "", ips: ["192.168.10.20"] })).toBe("192.168.10.20");
    expect(unifiClientRowId({ edge: "e1", id: "cli-1", mac: "aa:bb:cc:dd:ee:10" })).toBe("e1|cli-1");
    expect(unifiClientRowId({ edge: "e2", id: "cli-1", mac: "aa:bb:cc:dd:ee:10" })).toBe("e2|cli-1");

    expect(unifiDeviceKey({ id: "ap-1", mac: "BB:00:00:00:00:01" })).toBe("ap-1");
    expect(unifiDeviceKey({ id: null, mac: "BB:00:00:00:00:01" })).toBe("bb:00:00:00:00:01");
    expect(unifiDeviceRowId({ edge: "e1", id: "ap-1", mac: "bb:00:00:00:00:01" })).toBe("dev:e1:ap-1");
    expect(unifiDeviceRowId({ edge: "e2", id: "ap-1", mac: "bb:00:00:00:00:01" })).toBe("dev:e2:ap-1");

    expect(
      profileMemberTarget({ edge: "e1", kind: "client_group", id: "cli-1", mac: "aa:bb:cc:dd:ee:10" }),
    ).toEqual({ page: "clients", id: "e1|cli-1" });
    expect(
      profileMemberTarget({ edge: "e1", kind: "device_tag", id: "ap-1", mac: "bb:00:00:00:00:01" }),
    ).toEqual({ page: "unifi", id: "dev:e1:ap-1" });

    const devE1 = makeDevice({ edge: "e1", id: "ap-shared", mac: "bb:00:00:00:00:01", name: "Office AP" });
    const devE2 = makeDevice({ edge: "e2", id: "ap-shared", mac: "bb:00:00:00:00:01", name: "Cabin AP" });
    expect(findUnifiDevice([devE1, devE2], "e1", "ap-shared")?.name).toBe("Office AP");
    expect(findUnifiDevice([devE1, devE2], "e2", "ap-shared")?.name).toBe("Cabin AP");
    expect(findUnifiDevice([devE1, devE2], "e2", "BB:00:00:00:00:01")?.name).toBe("Cabin AP");
    expect(findUnifiDevice([devE1], "e2", "ap-shared")).toBeUndefined();
  });
});

describe("profile member links and unknown-vs-empty access states (#1063)", () => {
  it("opens clients and infrastructure devices by controller ID and keeps overlapping addresses isolated across gateways", async () => {
    const clients: UnifiClientView[] = [
      makeClient({
        edge: "e1",
        id: "cli-e1",
        mac: "aa:bb:cc:dd:ee:10",
        name: "Office Tablet",
        ips: ["192.168.10.20"],
      }),
      makeClient({
        edge: "e2",
        id: "cli-e2",
        mac: "aa:bb:cc:dd:ee:20",
        name: "Cabin Tablet",
        ips: ["192.168.10.20"],
      }),
      makeClient({
        edge: "e1",
        id: null,
        mac: "aa:bb:cc:dd:ee:30",
        name: "Legacy Printer",
        ips: ["192.168.10.30"],
      }),
    ];
    const devices: UnifiDeviceView[] = [
      makeDevice({
        edge: "e1",
        id: "ap-shared",
        mac: "bb:00:00:00:00:01",
        name: "Office AP",
        ips: ["192.168.10.2"],
      }),
      makeDevice({
        edge: "e2",
        id: "ap-shared",
        mac: "bb:00:00:00:00:02",
        name: "Cabin AP",
        ips: ["192.168.10.2"],
      }),
      makeDevice({
        edge: "e1",
        id: "gw-e1",
        mac: "dd:00:00:00:00:01",
        name: "Office UDM",
        model: "UDM-Pro",
        type: "udm",
        is_gateway: true,
        ips: ["192.168.10.1"],
      }),
    ];
    const usage: ProfileUsage[] = [
      {
        profile: "kids",
        name: "Kids",
        edges: ["e1", "e2"],
        bindings: [],
        objects: [],
        members: [
          { edge: "e1", kind: "client_group", role: "profile", mac: "aa:bb:cc:dd:ee:10", id: "cli-e1", name: "Office Tablet" },
          { edge: "e2", kind: "client_group", role: "profile", mac: "aa:bb:cc:dd:ee:20", id: "cli-e2", name: "Cabin Tablet" },
          { edge: "e1", kind: "client_group", role: "allow", mac: "aa:bb:cc:dd:ee:30", id: null, name: "Legacy Printer" },
          { edge: "e1", kind: "device_tag", role: "profile", mac: "bb:00:00:00:00:01", id: "ap-shared", name: "Office AP" },
          { edge: "e2", kind: "device_tag", role: "profile", mac: "bb:00:00:00:00:02", id: "ap-shared", name: "Cabin AP" },
          { edge: "e1", kind: "device_tag", role: "allow", mac: "dd:00:00:00:00:01", id: "gw-e1", name: "Office UDM" },
        ],
      },
    ];

    mockApi([
      ...baseProfileRoutes(),
      { method: "GET", path: "/unifi/profile-usage", body: usage },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            { id: "e1", name: "Office", gateway_id: "gw-e1", status: { edge: "e1", online: true, last_seen: T0, conditions: [] } },
            { id: "e2", name: "Cabin", gateway_id: "gw-e2", status: { edge: "e2", online: true, last_seen: T0, conditions: [] } },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/clients",
        body: (c: Call) => {
          const edge = c.query.get("edge");
          return edge ? clients.filter((item) => item.edge === edge) : clients;
        },
      },
      {
        method: "GET",
        path: "/unifi/devices",
        body: (c: Call) => {
          const edge = c.query.get("edge");
          return edge ? devices.filter((item) => item.edge === edge) : devices;
        },
      },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    ]);

    const { unmount } = renderLive("/profiles/kids/assignments");
    const officeTabletLink = await screen.findByRole("link", { name: /Office Tablet/i });
    expect(await screen.findByText("0 networks, 6 devices")).toBeInTheDocument();
    const cabinTabletLink = screen.getByRole("link", { name: /Cabin Tablet/i });
    const printerLink = screen.getByRole("link", { name: /Legacy Printer/i });
    const officeApLink = screen.getByRole("link", { name: /Office AP/i });
    const cabinApLink = screen.getByRole("link", { name: /Cabin AP/i });
    const gatewayLink = screen.getByRole("link", { name: /Office UDM/i });

    expect(officeTabletLink).toHaveAttribute("href", "/clients/e1%7Ccli-e1");
    expect(cabinTabletLink).toHaveAttribute("href", "/clients/e2%7Ccli-e2");
    expect(printerLink).toHaveAttribute("href", "/clients/e1%7Caa%3Abb%3Acc%3Add%3Aee%3A30");
    expect(officeApLink).toHaveAttribute("href", "/unifi/dev%3Ae1%3Aap-shared");
    expect(cabinApLink).toHaveAttribute("href", "/unifi/dev%3Ae2%3Aap-shared");
    expect(gatewayLink).toHaveAttribute("href", "/unifi/dev%3Ae1%3Agw-e1");

    // 1. Client on e2 (overlapping 192.168.10.20 with e1) opens Cabin Tablet, never Office Tablet or not found.
    fireEvent.click(cabinTabletLink);
    expect(await screen.findByRole("heading", { name: "Cabin Tablet" })).toBeInTheDocument();
    expect(screen.getByText("aa:bb:cc:dd:ee:20")).toBeInTheDocument();
    expect(screen.queryByText("Client not found")).not.toBeInTheDocument();
    const cabinClientRow = screen.getByRole("link", { name: "Cabin Tablet" }).closest("tr");
    expect(cabinClientRow).toHaveAttribute("aria-selected", "true");

    // 2. Navigate back to profile assignments and open AP on e2 (same controller ID ap-shared & IP 192.168.10.2 as e1).
    window.history.pushState(null, "", "/profiles/kids/assignments");
    window.dispatchEvent(new PopStateEvent("popstate"));
    const assignments2 = await screen.findByText("Clients and UniFi devices");
    fireEvent.click(within(assignments2.closest("section")!).getByRole("link", { name: /Cabin AP/i }));
    expect(await screen.findByRole("heading", { name: "Cabin AP" })).toBeInTheDocument();
    expect(screen.getByText("bb:00:00:00:00:02")).toBeInTheDocument();
    expect(screen.queryByText("UniFi device not found")).not.toBeInTheDocument();
    const cabinApRow = screen.getByRole("link", { name: "Cabin AP" }).closest("tr");
    expect(cabinApRow).toHaveAttribute("aria-selected", "true");

    // 3. Navigate back and open Office AP on e1.
    window.history.pushState(null, "", "/profiles/kids/assignments");
    window.dispatchEvent(new PopStateEvent("popstate"));
    const assignments3 = await screen.findByText("Clients and UniFi devices");
    fireEvent.click(within(assignments3.closest("section")!).getByRole("link", { name: /Office AP/i }));
    expect(await screen.findByRole("heading", { name: "Office AP" })).toBeInTheDocument();
    expect(screen.getByText("bb:00:00:00:00:01")).toBeInTheDocument();

    // 4. Navigate back and open Gateway device on e1.
    window.history.pushState(null, "", "/profiles/kids/assignments");
    window.dispatchEvent(new PopStateEvent("popstate"));
    const assignments4 = await screen.findByText("Clients and UniFi devices");
    fireEvent.click(within(assignments4.closest("section")!).getByRole("link", { name: /Office UDM/i }));
    expect(await screen.findByRole("heading", { name: "Office UDM" })).toBeInTheDocument();
    expect(screen.getByText("Edge-verified gateway-originated traffic only")).toBeInTheDocument();

    // 5. Navigate back and open Legacy Printer (no controller ID, MAC fallback).
    window.history.pushState(null, "", "/profiles/kids/assignments");
    window.dispatchEvent(new PopStateEvent("popstate"));
    const assignments5 = await screen.findByText("Clients and UniFi devices");
    fireEvent.click(within(assignments5.closest("section")!).getByRole("link", { name: /Legacy Printer/i }));
    expect(await screen.findByRole("heading", { name: "Legacy Printer" })).toBeInTheDocument();
    expect(screen.getByText("aa:bb:cc:dd:ee:30")).toBeInTheDocument();

    // 6. Direct MAC-based URLs resolve strictly within the named gateway and never bleed across gateways,
    // and bare unscoped IDs do not arbitrarily pick across gateways when ambiguous.
    window.history.pushState(null, "", "/clients/e1%7Caa%3Abb%3Acc%3Add%3Aee%3A10");
    window.dispatchEvent(new PopStateEvent("popstate"));
    expect(await screen.findByRole("heading", { name: "Office Tablet" })).toBeInTheDocument();
    expect(screen.getByText("aa:bb:cc:dd:ee:10")).toBeInTheDocument();

    window.history.pushState(null, "", "/clients/e2%7Caa%3Abb%3Acc%3Add%3Aee%3A10");
    window.dispatchEvent(new PopStateEvent("popstate"));
    expect(
      await screen.findByText("Picket couldn't match this identifier to a listed client or to recent query records."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Office Tablet" })).not.toBeInTheDocument();

    window.history.pushState(null, "", "/unifi/dev%3Ae1%3Abb%3A00%3A00%3A00%3A00%3A01");
    window.dispatchEvent(new PopStateEvent("popstate"));
    expect(await screen.findByRole("heading", { name: "Office AP" })).toBeInTheDocument();
    expect(screen.getByText("bb:00:00:00:00:01")).toBeInTheDocument();

    window.history.pushState(null, "", "/unifi/dev%3Ae2%3Abb%3A00%3A00%3A00%3A00%3A01");
    window.dispatchEvent(new PopStateEvent("popstate"));
    expect(await screen.findByText("UniFi device not found")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Office AP" })).not.toBeInTheDocument();

    unmount();

    // Bare client URL without gateway prefix refuses ambiguous controller IDs shared across gateways.
    mockApi([
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          makeClient({ edge: "e1", id: "cli-shared", mac: "aa:bb:cc:dd:ee:10", name: "Office Tablet" }),
          makeClient({ edge: "e2", id: "cli-shared", mac: "aa:bb:cc:dd:ee:20", name: "Cabin Tablet" }),
        ],
      },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    ]);
    const bareView = renderLive("/clients/cli-shared");
    expect(
      await screen.findByText("Picket couldn't match this identifier to a listed client or to recent query records."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Office Tablet" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Cabin Tablet" })).not.toBeInTheDocument();
    bareView.unmount();
  });

  it("distinguishes loading, errors, stale results and confirmed zero for profile assignments across failed refresh and recovery", async () => {
    const firstAllUsage = deferred<ProfileUsage[]>();
    const firstProfileUsage = deferred<ProfileUsage[]>();
    let mode: "hold" | "fail-initial" | "populated" | "fail-refresh" | "empty" | "fail-refresh-empty" = "hold";

    const populatedUsage: ProfileUsage[] = [
      {
        profile: "kids",
        name: "Kids",
        edges: ["e1"],
        bindings: [
          {
            id: "b-1",
            edge: "e1",
            object: "lan",
            profile: "kids",
            additional: false,
            name: "Home LAN",
            name_at_bind: "Home LAN",
            renamed: false,
            state: "active",
            created_at: T0,
            updated_at: T0,
          },
        ],
        objects: [],
        members: [
          {
            edge: "e1",
            kind: "client_group",
            role: "profile",
            mac: "aa:bb:cc:dd:ee:10",
            id: "cli-e1",
            name: "Office Tablet",
          },
        ],
      },
    ];

    mockApi([
      ...baseProfileRoutes(),
      {
        method: "GET",
        path: "/unifi/profile-usage",
        refuses: true,
        body: async (c: Call) => {
          const isSingle = Boolean(c.query.get("profile"));
          if (mode === "hold") {
            await (isSingle ? firstProfileUsage.promise : firstAllUsage.promise);
            return reply(503, { error: { code: "unavailable", message: "controller snapshot unavailable" } });
          }
          if (mode === "fail-initial" || mode === "fail-refresh" || mode === "fail-refresh-empty") {
            return reply(503, { error: { code: "unavailable", message: "controller snapshot unavailable" } });
          }
          if (mode === "empty") return [];
          return populatedUsage;
        },
      },
    ]);

    const { qc } = renderLive("/profiles/kids/assignments");

    // 1. Loading state: neither table nor assignments tab claims zero/Unused.
    expect(await screen.findByText("Loading profile assignments…")).toBeInTheDocument();
    expect(screen.queryByText(/No UniFi networks, clients or devices/i)).not.toBeInTheDocument();
    const profileRow = screen.getByRole("link", { name: /Kids/i }).closest("tr")!;
    expect(within(profileRow).queryByText("Unused")).not.toBeInTheDocument();

    // 2. Initial read fails: shows error + Retry, cell says "Unknown", never empty-state or Unused.
    firstAllUsage.resolve([]);
    firstProfileUsage.resolve([]);
    await waitFor(() =>
      expect(screen.getAllByText("Could not load profile assignments")).toHaveLength(2),
    );
    expect(within(profileRow).getByText("Unknown")).toBeInTheDocument();
    expect(screen.queryByText(/No UniFi networks, clients or devices/i)).not.toBeInTheDocument();
    expect(within(profileRow).queryByText("Unused")).not.toBeInTheDocument();

    // 3. Recovery loads real assignments.
    mode = "populated";
    for (const btn of screen.getAllByRole("button", { name: "Retry" })) {
      fireEvent.click(btn);
    }
    expect(await screen.findByRole("link", { name: /Office Tablet/i })).toBeInTheDocument();
    expect(await within(profileRow).findByText("1 network, 1 device")).toBeInTheDocument();

    // 4. Failed refresh keeps stale results visibly marked and offers Retry.
    mode = "fail-refresh";
    await qc.invalidateQueries({ queryKey: ["unifi", "profile-usage"] });
    expect(await screen.findByText("Could not refresh profile assignments")).toBeInTheDocument();
    expect(await screen.findByText("Showing last loaded assignments")).toBeInTheDocument();
    expect(within(profileRow).getByText("1 network, 1 device (stale)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Office Tablet/i })).toBeInTheDocument();

    // 5. Retry recovers to confirmed zero assignments.
    mode = "empty";
    for (const btn of screen.getAllByRole("button", { name: "Retry" })) {
      fireEvent.click(btn);
    }
    expect(
      await screen.findByText("No UniFi networks, clients or devices currently reference this profile."),
    ).toBeInTheDocument();
    expect(await within(profileRow).findByText("Unused")).toBeInTheDocument();
    expect(screen.queryByText("Showing last loaded assignments")).not.toBeInTheDocument();

    // 6. Failed refresh when last loaded snapshot was empty is marked stale, not confirmed empty.
    mode = "fail-refresh-empty";
    await qc.invalidateQueries({ queryKey: ["unifi", "profile-usage"] });
    expect(await screen.findByText("Showing last loaded assignments")).toBeInTheDocument();
    expect(
      screen.getByText("No UniFi networks, clients or devices were listed in the last loaded assignments."),
    ).toBeInTheDocument();
    expect(within(profileRow).getByText("Unused (stale)")).toBeInTheDocument();
    expect(
      screen.queryByText("No UniFi networks, clients or devices currently reference this profile."),
    ).not.toBeInTheDocument();

    // 7. Final recovery clears stale banners.
    mode = "empty";
    for (const btn of screen.getAllByRole("button", { name: "Retry" })) {
      fireEvent.click(btn);
    }
    expect(
      await screen.findByText("No UniFi networks, clients or devices currently reference this profile."),
    ).toBeInTheDocument();
    expect(within(profileRow).getByText("Unused")).toBeInTheDocument();
  });

  it("distinguishes loading, errors, stale refresh and recovery for client temporary access", async () => {
    const firstAllowsPage = deferred<boolean>();
    const firstAllowsInspector = deferred<boolean>();
    const firstGrants = deferred<boolean>();

    let allowsMode: "hold-fail" | "empty" | "active" | "fail" = "hold-fail";
    let grantsMode: "hold-fail" | "fail" | "refused" | "empty" = "hold-fail";

    const activeAllow: TempAllowView = {
      edge: "e1",
      allow_id: "allow-1",
      device: "aa:bb:cc:dd:ee:10",
      device_id: "cli-e1",
      source_addr: "192.168.10.20",
      kind: "dns",
      target: "allowed.example",
      profile: "kids",
      state: "active",
      revoke_pending: false,
      expires_at: T1,
    };
    const matchingGrant: AllowGrant = {
      id: "grant-1",
      edge: "e1",
      record: "rec-1",
      source_addr: "192.168.10.20",
      device: "aa:bb:cc:dd:ee:10",
      device_id: "cli-e1",
      target: "refused.example",
      subdomains: false,
      requested_at: T0,
      expires_at: T1,
      state: "refused",
      refusal: "bypass_off",
      alert_id: 88,
    };

    mockApi([
      { method: "GET", path: "/unifi/clients", body: [makeClient()] },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e1", name: "Office", status: { edge: "e1", online: true, conditions: [] } }], next_cursor: null },
      },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/profiles", body: { items: [{ id: "kids", name: "Kids" }], next_cursor: null } },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/temp-allows",
        refuses: true,
        body: async (c: Call) => {
          if (allowsMode === "hold-fail") {
            await (c.query.get("edge") ? firstAllowsInspector.promise : firstAllowsPage.promise);
            return reply(503, { error: { code: "unavailable", message: "temp allows store unavailable" } });
          }
          if (allowsMode === "fail") {
            return reply(503, { error: { code: "unavailable", message: "temp allows store unavailable" } });
          }
          return { items: allowsMode === "active" ? [activeAllow] : [], next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/allow-grants",
        refuses: true,
        body: async () => {
          if (grantsMode === "hold-fail") {
            await firstGrants.promise;
            return reply(503, { error: { code: "unavailable", message: "grant history unavailable" } });
          }
          if (grantsMode === "fail") {
            return reply(503, { error: { code: "unavailable", message: "grant history unavailable" } });
          }
          return { items: grantsMode === "refused" ? [matchingGrant] : [], next_cursor: null };
        },
      },
    ]);

    const { qc } = renderLive("/clients/e1%7Ccli-e1");

    // 1. Loading state: does not claim empty temporary access.
    expect(await screen.findByText("Loading temporary access…")).toBeInTheDocument();
    expect(screen.queryByText("No active temporary allows or recent grants.")).not.toBeInTheDocument();
    const clientRow = screen.getByRole("link", { name: "Office Tablet" }).closest("tr")!;
    expect(within(clientRow).getByText("Loading temporary access count…").closest("output")).toHaveClass("loading-text");

    // 2. Initial read fails: table cell says "Unknown" (distinct from "—") and inspector shows errors without empty copy.
    firstAllowsPage.resolve(true);
    firstAllowsInspector.resolve(true);
    firstGrants.resolve(true);
    expect(await screen.findByText("Could not load temporary allows")).toBeInTheDocument();
    expect(await screen.findByText("Could not load active temporary allows")).toBeInTheDocument();
    expect(await screen.findByText("Could not load temporary allow grants")).toBeInTheDocument();
    expect(within(clientRow).getByText("Unknown")).toBeInTheDocument();
    expect(screen.queryByText("No active temporary allows or recent grants.")).not.toBeInTheDocument();

    // 3. Recovery via Retry loads active allow + refused grant.
    allowsMode = "active";
    grantsMode = "refused";
    for (const btn of screen.getAllByRole("button", { name: "Retry" })) {
      fireEvent.click(btn);
    }
    expect(await screen.findByText("allowed.example")).toBeInTheDocument();
    expect(await screen.findByText("refused.example")).toBeInTheDocument();
    expect(clientRow).toHaveTextContent("1 active · 1 refused");
    expect(within(clientRow).getByText("1 refused")).toHaveClass("red");

    // 4. Failed refresh on active allows keeps stale allow visible + marks both table and inspector stale.
    allowsMode = "fail";
    await qc.invalidateQueries({ queryKey: ["temp-allows"] });
    expect(await screen.findByText("Could not refresh temporary allows")).toBeInTheDocument();
    expect(await screen.findByText("Showing last loaded active temporary allows")).toBeInTheDocument();
    expect(clientRow).toHaveTextContent("1 active · 1 refused (stale)");
    expect(screen.getByText("allowed.example")).toBeInTheDocument();

    // 5. Retry alone recovers the failed active-allows refresh without needing manual invalidation,
    // and the refused grant stays visible in the client table even at 0 active allows.
    allowsMode = "empty";
    for (const btn of screen.getAllByRole("button", { name: "Retry" })) {
      fireEvent.click(btn);
    }
    await waitFor(() =>
      expect(screen.queryByText("Showing last loaded active temporary allows")).not.toBeInTheDocument(),
    );
    expect(screen.queryByText("Could not refresh temporary allows")).not.toBeInTheDocument();
    expect(screen.queryByText("allowed.example")).not.toBeInTheDocument();
    expect(screen.getByText("refused.example")).toBeInTheDocument();
    expect(within(clientRow).getByText("1 refused")).toBeInTheDocument();

    // Clear grants to confirmed empty, then fail both refreshes to verify stale-empty vs confirmed-empty.
    grantsMode = "empty";
    await qc.invalidateQueries({ queryKey: ["allow-grants"] });
    expect(await screen.findByText("No active temporary allows or recent grants.")).toBeInTheDocument();

    // 6. Failed refresh on both queries when last loaded was empty marks results stale, not confirmed empty.
    allowsMode = "fail";
    grantsMode = "fail";
    await Promise.all([
      qc.invalidateQueries({ queryKey: ["temp-allows"] }),
      qc.invalidateQueries({ queryKey: ["allow-grants"] }),
    ]);
    expect(await screen.findByText("Showing last loaded active temporary allows")).toBeInTheDocument();
    expect(await screen.findByText("Showing last loaded temporary allow grants")).toBeInTheDocument();
    expect(
      screen.getByText("No active temporary allows or recent grants were listed in the last loaded results."),
    ).toBeInTheDocument();
    expect(within(clientRow).getByText("None (stale)")).toBeInTheDocument();
    expect(screen.queryByText("No active temporary allows or recent grants.")).not.toBeInTheDocument();

    // 7. Recovery via Retry alone restores confirmed empty state.
    allowsMode = "empty";
    grantsMode = "empty";
    for (const btn of screen.getAllByRole("button", { name: "Retry" })) {
      fireEvent.click(btn);
    }
    await waitFor(() =>
      expect(screen.getByText("No active temporary allows or recent grants.")).toBeInTheDocument(),
    );
    expect(screen.queryByText("Showing last loaded active temporary allows")).not.toBeInTheDocument();
    expect(screen.queryByText("Showing last loaded temporary allow grants")).not.toBeInTheDocument();
  });

  it("keeps stale refused allows and client details on refresh error and distinguishes inventory errors from not found", async () => {
    let deviceFail = true;
    let clientFail = true;
    let profileFail = true;
    let edgeGrantsMode: "refused" | "fail" | "empty" = "refused";

    mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            { id: "e1", name: "Office", gateway_id: "gw-e1", status: { edge: "e1", online: true, last_seen: T0, conditions: [] } },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges/e1/status",
        body: { edge: "e1", name: "Office", online: true, last_seen: T0, conditions: [] },
      },
      { method: "GET", path: "/unifi/controllers", body: [] },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/network-policies", body: [] },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/unifi/networks", body: [] },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/profiles",
        refuses: true,
        body: () =>
          profileFail
            ? reply(503, { error: { code: "unavailable", message: "profiles read failed" } })
            : { items: [{ id: "kids", name: "Kids", upstream_group: "cf" }], next_cursor: null },
      },
      { method: "GET", path: "/devices", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/unifi/devices",
        refuses: true,
        body: () =>
          deviceFail
            ? reply(503, { error: { code: "unavailable", message: "device inventory failed" } })
            : [makeDevice()],
      },
      {
        method: "GET",
        path: "/unifi/clients",
        refuses: true,
        body: () =>
          clientFail
            ? reply(503, { error: { code: "unavailable", message: "client inventory failed" } })
            : [makeClient()],
      },
      {
        method: "GET",
        path: "/allow-grants",
        refuses: true,
        body: () => {
          if (edgeGrantsMode === "fail") {
            return reply(503, { error: { code: "unavailable", message: "refused grants unavailable" } });
          }
          if (edgeGrantsMode === "empty") return { items: [], next_cursor: null };
          return {
            items: [
              {
                id: "g-refused",
                edge: "e1",
                record: "rec-9",
                source_addr: "192.168.10.20",
                device: "aa:bb:cc:dd:ee:10",
                device_id: "cli-e1",
                target: "denied.example",
                subdomains: false,
                requested_at: T0,
                expires_at: T1,
                state: "refused",
                refusal: "bypass_off",
                alert_id: 91,
              },
            ],
            next_cursor: null,
          };
        },
      },
    ]);

    // 1. Profile load failure shows error + Retry, not "Profile not found".
    const profView = renderLive("/profiles/kids");
    expect(await screen.findByText("Could not load profile")).toBeInTheDocument();
    expect(screen.queryByText("Profile not found")).not.toBeInTheDocument();
    profileFail = false;
    const profNote = screen.getByText("Could not load profile").closest<HTMLElement>(".note")!;
    fireEvent.click(within(profNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Kids" })).toBeInTheDocument();
    profView.unmount();

    // 2. UniFi device load failure shows error + Retry, not "UniFi device not found".
    const devView = renderLive("/unifi/dev%3Ae1%3Aap-shared");
    expect(await screen.findByText("Could not load UniFi device")).toBeInTheDocument();
    expect(screen.queryByText("UniFi device not found")).not.toBeInTheDocument();
    deviceFail = false;
    const devNote = screen.getByText("Could not load UniFi device").closest<HTMLElement>(".note")!;
    fireEvent.click(within(devNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Office AP" })).toBeInTheDocument();
    devView.unmount();

    // 3. Client load failure shows error + Retry, and subsequent failed refresh keeps stale client details until Retry.
    const cliView = renderLive("/clients/e1%7Ccli-e1");
    expect(await screen.findByText("Could not load client")).toBeInTheDocument();
    expect(screen.queryByText("Client not found")).not.toBeInTheDocument();
    clientFail = false;
    const cliNote = screen.getByText("Could not load client").closest<HTMLElement>(".note")!;
    fireEvent.click(within(cliNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Office Tablet" })).toBeInTheDocument();

    clientFail = true;
    await cliView.qc.invalidateQueries({ queryKey: ["unifi", "clients"] });
    expect(await screen.findByText("Showing last loaded client details")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Office Tablet" })).toBeInTheDocument();
    clientFail = false;
    const staleCliNote = screen.getByText("Showing last loaded client details").closest<HTMLElement>(".note")!;
    fireEvent.click(within(staleCliNote).getByRole("button", { name: "Retry" }));
    await waitFor(() =>
      expect(screen.queryByText("Showing last loaded client details")).not.toBeInTheDocument(),
    );
    cliView.unmount();

    // 4. Gateway temporary allow grants keep stale items on failed refresh and recover on Retry.
    const edgeView = renderLive("/unifi/e1");
    expect(await screen.findByText("denied.example")).toBeInTheDocument();
    edgeGrantsMode = "fail";
    await edgeView.qc.invalidateQueries({ queryKey: ["allow-grants"] });
    expect(await screen.findByText("Showing last loaded temporary allow grants")).toBeInTheDocument();
    expect(screen.getByText("denied.example")).toBeInTheDocument();
    edgeGrantsMode = "empty";
    const staleRefusedNote = screen
      .getByText("Showing last loaded temporary allow grants")
      .closest<HTMLElement>(".note")!;
    fireEvent.click(within(staleRefusedNote).getByRole("button", { name: "Retry" }));
    await waitFor(() =>
      expect(screen.queryByText("Showing last loaded temporary allow grants")).not.toBeInTheDocument(),
    );
    expect(screen.queryByText("denied.example")).not.toBeInTheDocument();
    edgeView.unmount();
  });
});
