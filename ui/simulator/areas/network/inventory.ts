// What UniFi has, as Core lists it: networks, clients, devices, and what each profile serves.
import type { Core } from "../../core";
import { uuid } from "../../ids";
import { notFound, type Schemas } from "../../routes";
import { SECOND } from "../../time";
import type { Device, Network } from "../../world";
import { NO_DEFAULT, seenBy } from "./unifi";

const MODEL = { Gateway: "udm", Switch: "usw", "Access point": "uap" } as const;
const ROLES = ["profile", "allow"] as const;
/** UniFi gets a new profile's groups and tags this much later. */
const GROUPS_MS = 4 * SECOND;

const unifiOf = (core: Core) => core.areas.network.unifi;

/** The gateways a list is asked for: one of them, or all whose controller was read. */
function edgesOf(core: Core, edge: string | undefined): Set<string> {
  if (edge !== undefined && !core.config.edges.has(edge)) throw notFound("edge");
  return new Set(unifiOf(core).read(edge));
}

const generationOf = (core: Core, edge: string) => unifiOf(core).controllers.get(edge)?.generation ?? "";

function networkView(core: Core, n: Network): Schemas["NetworkView"] {
  const unifi = unifiOf(core);
  const index = core.world.networks.indexOf(n) + 1;
  return {
    id: n.id, edge: n.edge, generation: generationOf(core, n.edge), name: n.name, vlan: n.vlan, purpose: n.purpose, enabled: !n.disabled,
    subnets: [...(n.subnet ? [n.subnet] : []), ...(n.ipv6 ? [`2001:db8:${index}::1/64`] : [])], ipv6_pd: n.ipv6, vpn: n.vpn ?? null, tunnel: n.tunnel ?? null,
    bindings: unifi.bindingsOf(n.edge, n.id).map((b) => unifi.bindingView(b)),
  };
}

export function networks(core: Core, edge: string | undefined): Schemas["NetworkView"][] {
  const edges = edgesOf(core, edge);
  return core.world.networks.filter((n) => edges.has(n.edge)).map((n) => networkView(core, n));
}

function effective(core: Core, d: Device): Schemas["EffectiveView"][] {
  const { assignment, named, profile, refusal, selected } = core.areas.network.accessOf(d);
  if (!assignment || refusal === "assignment_expired") return [];
  return [{ edge: d.edge, assignment, ordinary: { profile, refusal, selected }, named: { profiles: named, refusal: named.length > 0 ? null : refusal } }];
}

/** The id of a profile's client group or device tag in UniFi. */
const groupId = (edge: string, role: string, profile: string) => uuid(`group:${edge}:${role}:${profile}`);

const shared = (core: Core, d: Device) => ({
  id: d.id, edge: d.edge, generation: generationOf(core, d.edge), mac: d.mac, ips: [d.address, ...d.more], uplink: d.uplink,
  profiles: d.profiles, allowed: d.allowed, effective: effective(core, d), last_seen: Math.floor(seenBy(core, d) / SECOND),
});

export function clients(core: Core, edge: string | undefined): Schemas["ClientView"][] {
  const edges = edgesOf(core, edge);
  return core.world.devices.filter((d) => !d.equipment && edges.has(d.edge)).map((d) => ({
    ...shared(core, d),
    name: d.name === d.hostname ? null : d.name,
    hostname: d.hostname,
    active: d.active && core.gatewayOnline(d.edge),
    wired: d.uplink?.switch_mac !== undefined,
    network_id: d.network ?? null,
    groups: [...d.profiles.map((p) => groupId(d.edge, "profile", p)), ...d.allowed.map((p) => groupId(d.edge, "allow", p))],
    oui: null,
  }));
}

export function devices(core: Core, edge: string | undefined): Schemas["DeviceView"][] {
  const edges = edgesOf(core, edge);
  return core.world.devices.flatMap((d) => (d.equipment && edges.has(d.edge) ? [{
    ...shared(core, d),
    name: d.name,
    model: d.equipment,
    type: MODEL[d.equipment],
    is_gateway: d.equipment === "Gateway",
    adoption: d.pending ? "pending" as const : "adopted" as const,
    architecture: "aarch64",
    connected: d.active && core.gatewayOnline(d.edge),
    icon: null,
  }] : []));
}

export function knownDevices(core: Core): Schemas["KnownDevice"][] {
  const edges = edgesOf(core, undefined);
  return core.world.devices.filter((d) => edges.has(d.edge)).map((d) => ({ edge: d.edge, id: d.id, mac: d.mac, name: d.name, unifi_device: d.equipment !== undefined }));
}

/** Whether UniFi has the groups of a profile yet. */
export const hasGroups = (core: Core, profile: string) =>
  profile === NO_DEFAULT || core.now() - (core.areas.network.trials.createdAt(profile) ?? 0) >= GROUPS_MS;

function members(core: Core, edges: ReadonlySet<string>): Map<string, Schemas["ProfileMember"][]> {
  const out = new Map<string, Schemas["ProfileMember"][]>();
  for (const d of core.world.devices) {
    if (!edges.has(d.edge)) continue;
    const kind = d.equipment ? "device_tag" as const : "client_group" as const;
    for (const role of ROLES) {
      for (const profile of role === "profile" ? d.profiles : d.allowed) {
        const list = out.get(profile) ?? [];
        list.push({ edge: d.edge, id: d.id, kind, mac: d.mac, name: d.name, role });
        out.set(profile, list);
      }
    }
  }
  return out;
}

/** What each profile serves through UniFi: one of them, or all. */
export function profileUsage(core: Core, profile: string | undefined): Schemas["ProfileUsage"][] {
  const unifi = unifiOf(core);
  const edges = edgesOf(core, undefined);
  const inGroups = members(core, edges);
  const every = new Set([...core.config.profiles.ids(), ...unifi.bindings.map((b) => b.profile)]);
  const ids = profile === undefined ? [...every].sort((a, b) => a.localeCompare(b)) : [profile];
  return ids.map((id) => {
    const bindings = unifi.bindings.filter((b) => b.profile === id).map((b) => unifi.bindingView(b));
    const mine = inGroups.get(id) ?? [];
    const state = hasGroups(core, id) ? "ready" as const : "missing" as const;
    const objects = [...edges].flatMap((edge) => (["client_group", "device_tag"] as const).flatMap((kind) =>
      ROLES.filter((role) => id !== NO_DEFAULT || role === "profile").map((role) => ({ edge, kind, role, state }))));
    return {
      profile: id,
      name: core.config.profiles.get(id)?.name ?? null,
      edges: [...new Set([...bindings, ...mine].map((x) => x.edge))].sort((a, b) => a.localeCompare(b)),
      bindings,
      objects,
      members: mine,
    };
  });
}
