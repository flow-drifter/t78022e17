// Simulated controllers, one per connected edge. All writes, including policy previews, stay in
// this demo instance.
import type {
  BindingChanges, BindingView, ClientView, ControllerBody, ControllerView,
  DeviceContext, DeviceView, EdgeStatus, EffectiveView, GroupView, NetworkPolicy, NetworkPolicyBody,
  NetworkView, PolicyRow, PreviewView, StatusView, WriteBody, WriteView,
} from "../src/api/schema";
import type { SeenDevice } from "../src/api/types";
import type { Answer } from "./api";
import { intents } from "./intents";
import type { DemoState } from "./seed";

const home = "e-home";
const cabin = "e-cabin";
/** Each edge's controller has one site. */
const sites: Record<string, { id: string; name: string }> = {
  [home]: { id: "home", name: "Home" },
  [cabin]: { id: "cabin", name: "Cabin" },
};
/** UniFi object IDs, which a real controller gives as UUIDs. */
export const ids = {
  main: "17ead656-8770-4e69-9b67-0a8b415df2e7",
  guests: "7a01a071-f262-4116-8224-626ffecb7141",
  lab: "b0053f85-acb2-4ac7-b285-199fb5acea26",
  family: "e9c68645-69dd-4480-8a7f-f7218f71b238",
  work: "4222e8f3-8954-454c-b7b2-36bcb8003473",
  infra: "053a3234-f291-4ad0-bbf7-3160aa4b9adc",
  cabinLan: "1db0981e-6823-4a8a-91b3-00ff8c683d43",
  cabinTag: "6266ce97-a971-44f5-8c0e-35e7875304c6",
};
/** A client's or device's ID; `n` is the last byte of its usual MAC. */
const stationId = (n: number) => "5d1c7a40-3b8e-4f26-9a71-" + (0x6e0b52c4d900 + n).toString(16);
const mac = (n: number) => "02:00:00:00:00:" + n.toString(16).padStart(2, "0");
const port = (n: number, label: string) => ({ switch_mac: mac(2), port: n, port_name: label });
const desk = port(7, "Office desk");
const iso = (ms: number) => new Date(ms).toISOString();
const ok = (body: unknown, status = 200): Answer => ({ body, status });
const refuse = (message: string): Answer => ({ status: 409, body: { error: { code: "conflict", message } } });

export const homePolicies: NetworkPolicy[] = [
  { network: ids.main, redirect: "check", ipv6: "reject", destination: "enforce" },
  { network: ids.guests, redirect: "check", ipv6: "reject", destination: "monitor" },
];

type Station = (ClientView | DeviceView) & { mac: string; name: string };

export function seedUniFi(devices: SeenDevice[], now: number, consoleIcon?: string) {
  const seen = Math.floor(now / 1000) - 30;
  const controller = (edge: string, url: string): ControllerView => ({
    generation: "demo-" + edge, edge, url, api_key_secret: "unifi_key",
    api_key_set: true, refresh_s: 300, max_age_s: 86400, updated_at: iso(now),
  });
  const controllers: Record<string, ControllerView> = {
    [home]: controller(home, "https://console.example"),
    [cabin]: controller(cabin, "https://cabin.example"),
  };
  const base = { edge: home, generation: controllers[home].generation };
  const atCabin = { edge: cabin, generation: controllers[cabin].generation };
  const networks: NetworkView[] = [
    { ...base, id: ids.main, name: "Home", vlan: 1, subnets: ["192.0.2.1/24"], ipv6_pd: true, enabled: true, bindings: [] },
    { ...base, id: ids.guests, name: "Guest Wi-Fi", vlan: 20, subnets: ["198.51.100.1/24"], enabled: true, bindings: [] },
    { ...base, id: ids.lab, name: "Lab", vlan: 40, subnets: ["203.0.113.1/24"], enabled: true, bindings: [] },
  ];
  const groups: GroupView[] = [
    { ...base, id: ids.family, name: "Family devices", kind: "client_group", members: [], bindings: [] },
    { ...base, id: ids.work, name: "Work", kind: "client_group", members: [], bindings: [] },
    { ...base, id: ids.infra, name: "Network infrastructure", kind: "device_tag", members: [], bindings: [] },
  ];
  networks.push({ ...atCabin, id: ids.cabinLan, name: "Cabin LAN", vlan: 1, enabled: true, bindings: [] });
  groups.push({ ...atCabin, kind: "device_tag", id: ids.cabinTag, name: "Gateway", members: [], bindings: [] });
  const bindings: BindingView[] = [];
  function bind(object: string, profile: string, additional = false) {
    const row = [...networks, ...groups].find(r => r.id === object)!;
    bindings.push({
      id: "binding-" + bindings.length, edge: row.edge, object, name: row.name, name_at_bind: row.name ?? object,
      kind: "kind" in row ? row.kind : "network", profile, additional, state: "active",
      created_at: iso(now), updated_at: iso(now), misleading_name: false, renamed: false,
    });
  }
  bind(ids.main, "default");
  bind(ids.main, "guests", true);
  bind(ids.guests, "guests");
  bind(ids.family, "kids");
  bind(ids.work, "guests");
  bind(ids.infra, "default");

  bind(ids.cabinLan, "default");
  bind(ids.cabinTag, "default");
  const stations: Station[] = [];
  const prefixes = { main: "192.0.2.", lab: "203.0.113.", guests: "198.51.100." };
  function client(n: number, name: string, network: keyof typeof prefixes, uplink: ClientView["uplink"], groups: string[] = [], device?: SeenDevice) {
    stations.push({
      ...base, id: stationId(n), name, icon: device?.dhcp_name === "kids-console" ? consoleIcon : undefined, mac: device?.mac ?? mac(n), hostname: device?.dhcp_name ?? device?.key ?? name.toLowerCase().replaceAll(" ", "-"),
      ips: device?.addresses ?? [prefixes[network] + n],
      groups, network_id: ids[network], active: n !== 25, wired: !!uplink?.switch_mac, uplink,
      last_seen: n === 25 ? seen - 3600 : seen, effective: [],
    });
  }
  client(20, "Office workstation", "main", desk);
  client(21, "Build VM", "main", desk);
  client(22, "Test VM", "main", desk);
  client(23, "Kids console", "main", port(5, "Living room"), [ids.family], devices.find(d => d.dhcp_name === "kids-console"));
  client(24, "Family tablet", "main", { ap_mac: mac(3), essid: "Home" }, [ids.family], devices.find(d => d.dhcp_name === "emma-tablet"));
  client(25, "Guest laptop", "guests", { ap_mac: mac(3), essid: "Guest" });
  client(26, "Lab sensor", "lab", port(8, "Workbench"));
  client(27, "Living room TV", "main", port(4, "TV cabinet"), [], devices.find(d => d.dhcp_name === "living-room-tv"));
  client(28, "Family laptop", "main", { ap_mac: mac(3), essid: "Home" }, [ids.family, ids.work]);
  const infrastructure = [
    { name: "Home gateway", model: "Gateway" },
    { name: "Office switch", model: "Switch", uplink: { switch_mac: mac(1), port: 1 } },
    { name: "Hall access point", model: "Access point", uplink: port(3, "Hall access point") },
    { name: "New access point", model: "Access point", uplink: port(4, "New access point"), pending: true },
  ];
  for (const [i, { name, model, uplink, pending }] of infrastructure.entries()) {
    stations.push({
      ...base, id: stationId(i + 1), mac: mac(i + 1), name, model, uplink,
      is_gateway: model === "Gateway", adoption: pending ? "pending" : "adopted", tags: pending ? [] : [ids.infra],
      connected: true, ips: ["192.0.2." + (i + 1)], last_seen: seen, effective: [],
    });
  }
  stations.push(
    { ...atCabin, id: stationId(50), name: "Cabin gateway", mac: mac(50), is_gateway: true, adoption: "adopted",
      tags: [ids.cabinTag], connected: false, last_seen: seen - 11520, effective: [] },
    { ...atCabin, id: stationId(51), name: "Weather station", mac: mac(51), network_id: ids.cabinLan,
      active: false, groups: [], wired: true, uplink: { switch_mac: mac(50), port: 2 }, last_seen: seen - 11520, effective: [] },
  );
  return {
    controllers, networks, groups, bindings, stations, revision: 42,
    suspended: new Set<string>(), writes: [] as WriteView[], contexts: new Map<string, DeviceContext>(), alerts: new Map<number, DeviceContext>(),
  };
}

type Inventory = ReturnType<typeof seedUniFi>;
const memberships = (d: Station) => "tags" in d ? d.tags : d.groups ?? [];
const assignment = (u: Inventory) => "demo-" + u.revision;

function groupAccess(profiles: string[], networkProfile?: string): EffectiveView["ordinary"] {
  if (profiles.length === 1) return { profile: profiles[0], selected: "group_profile" };
  if (networkProfile && profiles.includes(networkProfile)) return { profile: networkProfile, selected: "groups_include_network" };
  return { refusal: "group_conflict" };
}

function access(d: Station, bindings: BindingView[], revision: string, edge = home): EffectiveView {
  const member = bindings.filter(b => b.state === "active" && memberships(d).includes(b.object));
  const profiles = [...new Set(member.map(b => b.profile))];
  const base = { edge, assignment: revision };
  const blocked = (refusal: string) => ({ ...base, ordinary: { refusal }, named: { profiles: [], refusal } });
  if ("tags" in d) {
    if (d.adoption === "pending") return blocked("pending_adoption");
    if (profiles.length !== 1) return blocked(profiles.length ? "tag_conflict" : "device_untagged");
    return { ...base, ordinary: { profile: profiles[0], selected: "device_tag" }, named: { profiles, selected: "named_tag" } };
  }
  const network = bindings.filter(b => b.state === "active" && b.object === d.network_id);
  const profile = network.find(b => !b.additional)?.profile;
  if (profiles.length) {
    return { ...base, ordinary: groupAccess(profiles, profile), named: { profiles, selected: "named_group" } };
  }
  if (!profile) return blocked("network_unassigned");
  return { ...base, ordinary: { profile, selected: "network_profile" }, named: { profiles: network.map(b => b.profile), selected: "named_network" } };
}

// Keep a snapshot for each retained query. The console moved from the office to the
// living room an hour ago, after the answers that the delayed feed alert reports.
export function captureQueries(s: DemoState) {
  const u = s.unifi;
  for (const r of s.logs) {
    if (r.edge !== home || !r.device) continue;
    const d = u.stations.find(d => d.edge === home && (d.mac === r.device || ("hostname" in d && d.hostname === r.device)));
    if (!d || "tags" in d) continue;
    const earlier = d.hostname === "kids-console" && Date.parse(r.ts) < s.startedAt - 3600000;
    const link: ClientView["uplink"] = earlier ? desk : d.uplink;
    const policy = access(d, u.bindings, earlier ? "home-41" : assignment(u));
    const facts = { mac: d.mac, device_key: "mac:" + d.mac, assignment: policy.assignment, network: d.network_id,
      selected: policy.ordinary.selected };
    Object.assign(r, facts);
    const neighbours = u.stations.filter(other => other !== d && link?.port != null &&
      other.uplink?.port === link.port && other.uplink.switch_mac === link.switch_mac)
      .map(other => ({ name: other.name, mac: other.mac, device: "tags" in other }));
    u.contexts.set(r.id, {
      ...facts, ...link, site: sites[home].id, edge: r.edge, record: r.id, at: r.ts, source_addr: r.source_addr, profile: r.profile,
      name: d.name, icon: d.icon, wired: d.wired, identity: "observed", location: "observed", confidence: "observed",
      located_at: r.ts, resolved_at: r.ts, membership: [...memberships(d)], membership_at: r.ts, flags: [], neighbours,
      parents: [
        ...(link?.ap_mac ? [{ mac: link.ap_mac, name: "Hall access point" }] : []),
        { mac: mac(2), name: "Office switch", port: link?.port ?? 3, port_name: link?.port_name ?? "Hall" },
        { mac: mac(1), name: "Home gateway", port: 1 },
      ],
    });
  }
}

/** `GET unifi/status`: every edge with a controller. */
function delivery(s: DemoState, now: number): StatusView {
  const u = s.unifi;
  const observed = iso(now - 30000);
  const edges: EdgeStatus[] = s.edges.flatMap(({ def, online }) => {
    const controller = def.id ? u.controllers[def.id] : undefined;
    if (!def.id || !controller) return [];
    const read = {
      edge: def.id, complete: true, started_at: observed, observed_at: observed, received_at: observed,
      read_id: assignment(u), capabilities: { role: "admin" as const, groups: true, tags: true, port_history: true, nat: true, adoption: true },
    };
    const site = sites[def.id];
    return [{ edge: def.id, name: def.name || def.id, controller, last_read: read, last_complete_read: read,
      writes_enabled: true,
      site: { id: site?.id, name: site?.id, desc: site?.name, read_id: read.read_id, observed_at: observed, age_s: 30,
        expires_at: iso(now - 30000 + 1000 * controller.max_age_s), freshness: "fresh" },
      assignment: assignment(u), applied: online ? assignment(u) : null, state: online ? "active" : "pending",
      lease_observed_at: observed, lease_expires_at: iso(now - 30000 + 1000 * controller.max_age_s) }];
  });
  return { edges };
}

function policyKey(edge: string, generation: string, network: string) {
  return JSON.stringify([edge, generation, network]);
}

function policies(s: DemoState, status: StatusView, now: number): PolicyRow[] {
  return status.edges.flatMap(e => {
    const settings = s.edges.find(x => x.def.id === e.edge)?.def.unifi;
    return s.unifi.networks.filter(n => n.edge === e.edge).map(n => {
      const policy: NetworkPolicy = settings?.networks?.find(p => p.network === n.id) ??
        { network: n.id ?? "", redirect: "off", destination: "off", ipv6: "reject" };
      const redirect = (policy.redirect ?? "off") !== "off";
      const dns = redirect ? "redirect" : "off";
      const suspended = s.unifi.suspended.has(policyKey(e.edge, n.generation, policy.network)) && settings?.networks?.some(p => p.network === n.id);
      return {
        edge: e.edge, generation: n.generation, network: n.id ?? "", name: n.name, policy,
        editable: true, off_only: false, can_manage: e.writes_enabled, status_at: iso(now - 30000),
        suspended: suspended ? "Confirm this policy on the replacement controller." : null,
        nat: !suspended && policy.redirect === "manage" ? [{ family: "ipv4", state: "verified", at: now / 1000 }] : [],
        status: suspended || e.state !== "active" ? null : { ...policy, families: (["ipv4","ipv6"] as const).map(family => ({
          family, destination: policy.destination === "off" ? "off" : "active",
          dns: redirect && family === "ipv6" && policy.ipv6 === "reject" ? "reject" : dns,
          target: redirect && family === "ipv4" ? n.subnets?.[0].split("/")[0] + ":5340" : null,
        })) },
      } satisfies PolicyRow;
    });
  });
}

function editBindings(u: Inventory, change: BindingChanges, now: number) {
  const next = u.bindings.filter(b => !change.delete?.includes(b.id));
  for (const [i, edit] of (change.upsert ?? []).entries()) {
    const row = [...u.networks, ...u.groups].find(r => r.id === edit.object && r.edge === edit.edge);
    if (!row || edit.generation !== u.controllers[edit.edge]?.generation) return null;
    const old = next.findIndex(b => b.id === edit.id);
    const binding: BindingView = {
      ...edit, id: edit.id ?? "new-" + u.revision + "-" + i, state: "active", additional: !!edit.additional,
      name: row.name, name_at_bind: row.name ?? edit.object, renamed: false, misleading_name: false,
      created_at: next[old]?.created_at ?? iso(now), updated_at: iso(now),
    };
    if (old < 0 && edit.id) return null;
    if (next.some((b, at) => at !== old && b.edge === binding.edge &&
      b.kind === binding.kind && b.object === binding.object &&
      ((!b.additional && !binding.additional) || b.profile === binding.profile))) return null;
    if (old < 0) next.push(binding);
    else next[old] = binding;
  }
  if (next.some(b => b.additional && !next.some(parent => parent.edge === b.edge && parent.object === b.object && !parent.additional))) return null;
  return next;
}

function preview(u: Inventory, bindings: BindingView[], edge: string): PreviewView {
  const before = assignment(u);
  const old = u.bindings.filter(b => b.edge === edge);
  const next = bindings.filter(b => b.edge === edge);
  const changes = u.stations.filter(d => d.edge === edge).flatMap(d => {
    const a = access(d, old, before, edge), b = access(d, next, before, edge);
    if (JSON.stringify(a) === JSON.stringify(b)) return [];
    return [{ kind: "tags" in d ? "device" : "client", id: d.mac, name: d.name, before: a, after: b }];
  });
  return { bindings, edges: [{ edge, read_id: before, before, changes, truncated: false }] };
}

function write(u: Inventory, { op, generation, edge }: WriteBody, status: StatusView, now: number): Answer {
  const controller = u.controllers[edge];
  if (generation !== controller?.generation) return refuse("Controller writes unavailable.");
  const id = "change-" + u.revision;
  if ("create_group" in op) {
    u.groups.push({ ...op.create_group, edge, generation, id, members: [], bindings: [] });
  } else if ("rename_client" in op) {
    const client = u.stations.find(d => d.edge === edge && d.mac === op.rename_client.mac);
    if (!client || "tags" in client) return refuse("Client unavailable.");
    client.name = op.rename_client.name || client.hostname || client.mac;
  } else {
    const delta = "set_client_groups" in op ? op.set_client_groups : op.set_device_tags;
    const d = u.stations.find(d => d.edge === edge && d.mac === delta.mac);
    if (!d || ("tags" in d) !== ("set_device_tags" in op)) return refuse("Device unavailable.");
    const keep = memberships(d).filter(k => !delta.remove?.includes(k));
    const next = [...new Set([...keep, ...(delta.add ?? [])])];
    if ("tags" in d) d.tags = next;
    else d.groups = next;
  }
  u.revision++;
  const receipt: WriteView = { id, edge, op, state: "verified", requested_at: iso(now),
    created: "create_group" in op ? id : null, verified_at: iso(now),
    activation: status.edges.filter(e => e.edge === edge).map(e => ({ edge: e.edge, active: e.state === "active" })) };
  u.writes.unshift(receipt);
  return ok(receipt, 202);
}

function readInventory(s: DemoState, resource: string, id: string | undefined, q: URLSearchParams, status: StatusView, now: number): Answer {
  const u = s.unifi;
  const edge = q.get("edge");
  const selected = status.edges.filter(e => !edge || e.edge === edge);
  const bindings = u.bindings.filter(b => selected.some(e => e.edge === b.edge));
  const inScope = (row: { edge: string }) => selected.some(e => e.edge === row.edge);
  const bound = (object?: string) => bindings.filter(b => b.object === object);
  switch (resource) {
    case "controllers": {
      if (!id) return ok(Object.values(u.controllers));
      const c = u.controllers[id];
      return c ? ok(c) : { status: 404, body: { error: { code: "not_found", message: "The edge has no controller." } } };
    }
    case "status": return ok(status);
    case "writes": return ok(u.writes.filter(w => !edge || w.edge === edge));
    case "bindings": return ok(bindings);
    case "profile-usage": return ok(s.profiles.map(p => {
      const rows = bindings.filter(b => b.profile === p.id);
      return { profile: p.id, name: p.name, bindings: rows, edges: [...new Set(rows.map(b => b.edge))] };
    }));
    case "network-policies": return ok(policies(s, status, now).filter(row => !edge || row.edge === edge));
    case "networks": return ok(u.networks.filter(inScope).map(n => ({ ...n, bindings: bound(n.id).filter(b => b.edge === n.edge) })));
    case "groups": return ok(u.groups.filter(inScope).map(g => ({
      ...g, bindings: bound(g.id).filter(b => b.edge === g.edge),
      members: u.stations.filter(d => d.edge === g.edge && memberships(d).includes(g.id)).map(d => d.mac),
    })));
    case "clients":
    case "devices": return ok(u.stations.filter(inScope).filter(d => ("tags" in d) === (resource === "devices")).map(d => ({
      ...d, effective: [access(d, bindings.filter(b => b.edge === d.edge), assignment(u), d.edge)],
    })));
    case "known-devices": return ok(listed(s).map(d => ({ id: d.id, edge: d.edge, mac: d.mac, name: d.name })));
    default: return refuse("Unavailable in this demo.");
  }
}

/** The clients and devices of the edges that have a controller. */
const listed = (s: DemoState) => s.unifi.stations.filter(d => s.unifi.controllers[d.edge]);

/** The controllers' ID of the client or device with this MAC; null when none lists it. */
export const deviceIdOf = (s: DemoState, mac: unknown): string | null => listed(s).find(d => d.mac === mac)?.id ?? null;

/** The MAC of the client or device with this ID; null when no controller lists it. */
export const deviceMacOf = (s: DemoState, id: string | null): string | null => listed(s).find(d => d.id === id)?.mac ?? null;

/** The same console, key and trust: what it said can still be believed. */
function sameController(previous: ControllerView | undefined, c: ControllerBody): previous is ControllerView {
  return previous?.url === c.url && previous.api_key_secret === c.api_key_secret &&
    (previous.pin_sha256 ?? null) === (c.pin_sha256 ?? null) && (previous.trust_store ?? null) === (c.trust_store ?? null);
}

/** Another controller on `edge`: its objects, bindings, policies and writes start over. */
function replaceController(s: DemoState, edge: string, generation: string) {
  const u = s.unifi;
  for (const item of [...u.networks, ...u.groups, ...u.stations]) if (item.edge === edge) item.generation = generation;
  u.bindings = u.bindings.map(b => b.edge === edge ? { ...b, state: "controller_changed" } : b);
  const def = s.edges.find(e => e.def.id === edge)?.def;
  for (const p of def?.unifi?.networks ?? []) u.suspended.add(policyKey(edge, generation, p.network));
  u.writes = u.writes.filter(w => w.edge !== edge);
}

function configureController(s: DemoState, method: string, edge: string, body: unknown, now: number, revision: string | null): Answer {
  const u = s.unifi;
  if (!s.edges.some(e => e.def.id === edge)) return refuse("No such edge.");
  if (method === "DELETE") {
    if (!u.controllers[edge]) return { status: 404, body: { error: { code: "not_found", message: "The edge has no controller." } } };
    delete u.controllers[edge];
    return ok(undefined, 204);
  }
  if (method !== "PUT") return refuse("Invalid controller change.");
  const c = body as ControllerBody;
  const previous = u.controllers[edge];
  const current = previous ? previous.generation + "@" + previous.updated_at : "new";
  if (revision && revision !== current) return refuse("Reload the controller settings before saving.");
  let generation: string;
  if (sameController(previous, c)) {
    generation = previous.generation;
  } else {
    generation = "demo-" + ++u.revision;
    replaceController(s, edge, generation);
  }
  u.controllers[edge] = { ...c, edge, generation, refresh_s: c.refresh_s ?? 300, max_age_s: c.max_age_s ?? 86400,
    api_key_set: true, updated_at: iso(now) };
  return ok(u.controllers[edge]);
}

function savePolicy(s: DemoState, request: NetworkPolicyBody, status: StatusView, now: number): Answer {
  const settings = s.edges.find(e => e.def.id === request.edge)?.def.unifi;
  const connected = status.edges.find(e => e.edge === request.edge);
  if (!settings || request.generation !== connected?.controller.generation ||
    !s.unifi.networks.some(n => n.id === request.policy.network && n.edge === request.edge)) return refuse("Refresh the network.");
  if (request.policy.redirect === "manage" && !connected.writes_enabled) return refuse("Controller writes unavailable.");
  s.unifi.suspended.delete(policyKey(request.edge, request.generation, request.policy.network));
  settings.networks = [...(settings.networks ?? []).filter(p => p.network !== request.policy.network), request.policy];
  const intent = intents(s, "edges").get(request.edge);
  if (intent) intent.unifi = structuredClone(settings);
  return ok(policies(s, status, now).find(p => p.edge === request.edge && p.network === request.policy.network));
}

function previewBindings(u: Inventory, change: BindingChanges, now: number): Answer {
  const target = change.upsert?.[0] ?? u.bindings.find(b => b.id === change.delete?.[0]);
  const next = editBindings(u, change, now);
  return next && target ? ok(preview(u, next, target.edge)) : refuse("Refresh the assignment.");
}

function saveBindings(u: Inventory, change: BindingChanges, now: number): Answer {
  const next = editBindings(u, change, now);
  if (!next) return refuse("Refresh the assignment.");
  const added = next.filter(b => !u.bindings.includes(b));
  u.bindings = next;
  u.revision++;
  return ok(added);
}

export function uniFi(s: DemoState, method: string, seg: string[], q: URLSearchParams, body: unknown, now: number): Answer {
  const u = s.unifi, [, resource, id] = seg;
  const status = delivery(s, now);
  if (method === "GET") return readInventory(s, resource, id, q, status, now);
  if (resource === "controllers" && id) return configureController(s, method, id, body, now, q.get("revision"));
  if (resource === "writes") return write(u, body as WriteBody, status, now);
  if (resource === "network-policies" && method === "PUT") return savePolicy(s, body as NetworkPolicyBody, status, now);
  if (resource === "preview") return previewBindings(u, body as BindingChanges, now);
  if (resource === "bindings") {
    if (!q.has("read_id")) return ok({ error: { code: "bad_request", message: "A preview read is required." } }, 400);
    if (q.get("read_id") !== assignment(u)) return ok({ error: { code: "snapshot_changed", message: "Preview again after the inventory change." } }, 409);
    return saveBindings(u, body as BindingChanges, now);
  }
  return refuse("Unavailable in this demo.");
}
