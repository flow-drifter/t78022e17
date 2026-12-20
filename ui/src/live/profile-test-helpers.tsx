import { fireEvent, render, screen, within } from "@testing-library/react";
import { makeQueryClient } from "@/lib/query-client";
import type { Route } from "@/test/mock-api";
import { LiveApp } from "./app";

export function renderProfileLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

export function makeTestProfile(id: string, name: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    name,
    dns_name: id,
    colour: "teal",
    upstream_group: "cf",
    block: [],
    allow: [],
    trial_bundles: [],
    forward_zones: [],
    lookup_providers: [],
    block_response: { type: "null_ip", ttl: 60 },
    temporary_allows: { self_service: false, ips: false, max_duration: "1d" },
    ...overrides,
  };
}

export function makeTestResolved(
  profile: Record<string, unknown>,
  revision = "rev-1",
  storedOverride?: Record<string, unknown>,
) {
  return {
    stored: storedOverride ?? {
      id: profile.id,
      name: profile.name,
      dns_name: profile.dns_name,
      colour: profile.colour,
      upstream_group: profile.upstream_group,
      block: profile.block,
      allow: profile.allow,
      trial_bundles: profile.trial_bundles,
      forward_zones: profile.forward_zones,
      lookup_providers: profile.lookup_providers,
      block_response: profile.block_response,
      ...(profile.query_log !== undefined ? { query_log: profile.query_log } : {}),
    },
    effective: profile,
    inherited: {},
    revision,
  };
}

export function makeDeferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

export async function chooseComboboxOption(
  comboboxName: RegExp | string,
  optionName: RegExp | string,
  container?: HTMLElement,
) {
  const scope = container ? within(container) : screen;
  const trigger = scope.getByRole("combobox", { name: comboboxName });
  fireEvent.click(trigger);
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerMove(opt);
  fireEvent.mouseEnter(opt);
  fireEvent.pointerDown(opt);
  fireEvent.mouseDown(opt);
  fireEvent.pointerUp(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}

export function emptyProfileSupportRoutes(profileId?: string): Route[] {
  const routes: Route[] = [
    { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/unifi/profile-usage", body: [] },
    { method: "GET", path: "/unifi/known-devices", body: [] },
    { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    {
      method: "GET",
      path: "/logs/totals",
      body: {
        total: 0,
        by_decision: {},
        complete: true,
        over_time: [],
        most: { names: [], blocked_names: [], devices: [], profiles: [] },
      },
    },
  ];
  if (profileId) {
    routes.push({
      method: "GET",
      path: `/profiles/${profileId}/reach`,
      body: { profile: profileId, devices: [], by_reason: {}, devices_total: 0, complete: true },
    });
  }
  return routes;
}
