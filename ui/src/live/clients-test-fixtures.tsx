import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type {
  BindingView,
  KnownDevice,
  NetworkView,
  ProfileDef,
  SeenDevice,
  UnifiClientView,
  UnifiDeviceView,
  UnifiEdgeStatus,
  WriteView,
} from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import type { Call, Route } from "@/test/mock-api";
import { LiveApp } from "./app";

export const T0 = "2026-12-19T10:00:00Z";
export const T1 = "2026-12-19T10:05:00Z";
export const T2 = "2026-12-19T10:10:00Z";
export const T_FUT = "2099-12-19T12:00:00Z";

export function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

export function findPanel(name: "Overview" | "Activity" | "Settings"): Promise<HTMLElement> {
  return waitFor(() => {
    const el = document.querySelector(`[data-panel="${name}"]`);
    if (!(el instanceof HTMLElement)) throw new Error(`Missing panel ${name}`);
    return el;
  });
}

export function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

export function makeEdgeStatus(overrides: Partial<UnifiEdgeStatus> = {}): UnifiEdgeStatus {
  return {
    edge: "e1",
    name: "Office gateway",
    controller: {
      edge: "e1",
      generation: "g1",
      updated_at: T0,
      url: "https://192.0.2.1",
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
    site: { id: "site-1", name: "Default", freshness: "fresh", clients_left_out: 0, observed_at: T0, read_id: "r1" },
    state: "active",
    ...overrides,
  };
}

export function makeClient(overrides: Partial<UnifiClientView> = {}): UnifiClientView {
  return {
    edge: "e1",
    generation: "g1",
    id: "c1",
    mac: "02:00:00:00:01:01",
    name: "Desk Laptop",
    hostname: "desk-laptop",
    ips: ["192.0.2.20"],
    network_id: "net-lan",
    active: true,
    wired: false,
    groups: [],
    profiles: [],
    allowed: [],
    effective: [
      {
        edge: "e1",
        assignment: "a1",
        ordinary: { profile: "home", selected: "network_profile", refusal: null },
        named: { profiles: ["home"], refusal: null },
      },
    ],
    ...overrides,
  };
}

export function makeDevice(overrides: Partial<UnifiDeviceView> = {}): UnifiDeviceView {
  return {
    edge: "e1",
    generation: "g1",
    id: "ap-1",
    mac: "02:00:00:00:00:02",
    name: "Hallway AP",
    model: "U6-Pro",
    type: "uap",
    is_gateway: false,
    connected: true,
    adoption: "adopted",
    ips: ["192.0.2.2"],
    profiles: [],
    allowed: [],
    effective: [],
    ...overrides,
  };
}

export function makeSeen(overrides: Partial<SeenDevice> & Pick<SeenDevice, "key">): SeenDevice {
  return {
    edge: "e1",
    id: null,
    mac: null,
    macs: [],
    addresses: [],
    dhcp_name: null,
    ptr: null,
    queries: 5,
    blocked: 1,
    last_seen: T1,
    ...overrides,
  };
}

export function makeWrite(overrides: Partial<WriteView> & Pick<WriteView, "id" | "op">): WriteView {
  return {
    edge: "e1",
    generation: "g1",
    requested_at: T1,
    state: "requested",
    error: null,
    created: null,
    reported_at: null,
    verified_read: null,
    verified_at: null,
    activation: [{ edge: "e1", active: false }],
    ...overrides,
  };
}

export function makeClientRoutes(opts: {
  clients?: () => unknown;
  unifiDevices?: () => unknown;
  seen?: (c: Call) => unknown;
  status?: () => unknown;
  writes?: () => unknown;
  profiles?: () => unknown;
  knownDevices?: KnownDevice[];
  networks?: NetworkView[];
  bindings?: BindingView[];
  allows?: (c: Call) => unknown;
  grants?: (c: Call) => unknown;
  edges?: Array<{ id: string; name: string; gateway_id?: string | null; online?: boolean }>;
  refuses?: { clients?: boolean; devices?: boolean; seen?: boolean; status?: boolean; writes?: boolean; profiles?: boolean };
  extra?: Route[];
}): Route[] {
  const edges = (opts.edges ?? [{ id: "e1", name: "Office gateway", gateway_id: "gw-1", online: true }]).map((e) => ({
    id: e.id,
    name: e.name,
    gateway_id: e.gateway_id ?? null,
    status: { edge: e.id, online: e.online ?? true, conditions: [] },
  }));
  const defaultProfiles: ProfileDef[] = [
    { id: "home", name: "Home", upstream_group: "cf" },
    { id: "kids", name: "Kids", upstream_group: "cf" },
    { id: "work", name: "Work", upstream_group: "cf" },
  ];
  return [
    { method: "GET", path: "/unifi/clients", refuses: opts.refuses?.clients, body: opts.clients ?? (() => []) },
    { method: "GET", path: "/unifi/devices", refuses: opts.refuses?.devices, body: opts.unifiDevices ?? (() => []) },
    {
      method: "GET",
      path: "/devices",
      refuses: opts.refuses?.seen,
      body: opts.seen ?? (() => ({ items: [], next_cursor: null, total: 0, complete: true })),
    },
    { method: "GET", path: "/edges", body: { items: edges, next_cursor: null } },
    { method: "GET", path: "/unifi/networks", body: opts.networks ?? [] },
    { method: "GET", path: "/unifi/bindings", body: opts.bindings ?? [] },
    { method: "GET", path: "/unifi/known-devices", body: opts.knownDevices ?? [] },
    {
      method: "GET",
      path: "/unifi/status",
      refuses: opts.refuses?.status,
      body: opts.status ?? (() => ({ edges: [makeEdgeStatus()] })),
    },
    { method: "GET", path: "/unifi/writes", refuses: opts.refuses?.writes, body: opts.writes ?? (() => []) },
    {
      method: "GET",
      path: "/profiles",
      refuses: opts.refuses?.profiles,
      body: opts.profiles ?? (() => ({ items: defaultProfiles, next_cursor: null })),
    },
    { method: "GET", path: "/temp-allows", body: opts.allows ?? (() => ({ items: [], next_cursor: null })) },
    { method: "GET", path: "/allow-grants", body: opts.grants ?? (() => ({ items: [], next_cursor: null })) },
    { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    ...(opts.extra ?? []),
  ];
}

export async function selectChoiceOption(container: HTMLElement, label: RegExp, optionName: string) {
  const combo = await within(container).findByRole("combobox", { name: label });
  fireEvent.click(combo);
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}
