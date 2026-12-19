import { required } from "./required";
// Simulated controllers, one per connected edge. All writes, including policy previews, stay in
// this demo instance.
import type {
  BindingChanges, BindingView, ClientView, ControllerBody, ControllerView,
  DeviceContext, DeviceView, EdgeStatus, EffectiveView, NetworkPolicy, NetworkPolicyBody,
  NetworkView, PolicyRow, PreviewView, ProfileMember, ProfileObject, StatusView, WriteBody, WriteOp, WriteView,
} from "../src/api/schema";
import type { SeenDevice } from "../src/api/types";
import type { Answer } from "./api";
import { intents } from "./intents";
import type { DemoState } from "./seed";
import { getEdgeDns } from "./system";

// Reserved profile ID representing an explicit refusal of default DNS while keeping the
// network's DNS redirect in effect (mapped to UniFi group/tag `Picket:Default:none`).
export const NO_DEFAULT = "none";
const home = "e-home";
const office = "e-office";
const cabin = "e-cabin";
/** Each edge's controller has one site. */
const sites: Record<string, { id: string; name: string }> = {
  [home]: { id: "home", name: "Home" },
  [office]: { id: "office", name: "Office" },
  [cabin]: { id: "cabin", name: "Cabin" },
};
/** UniFi object IDs, which a real controller gives as UUIDs. */
export const ids = {
  main: "17ead656-8770-4e69-9b67-0a8b415df2e7",
  guests: "7a01a071-f262-4116-8224-626ffecb7141",
  lab: "b0053f85-acb2-4ac7-b285-199fb5acea26",
  cabinLan: "1db0981e-6823-4a8a-91b3-00ff8c683d43",
};
/** A client's or device's ID; `n` is the last byte of its usual MAC. */
const stationId = (n: number) => "5d1c7a40-3b8e-4f26-9a71-" + (0x6e0b52c4d900 + n).toString(16);
export const mac = (n: number) => "02:00:00:00:00:" + n.toString(16).padStart(2, "0");
const port = (n: number, label: string) => ({ switch_mac: mac(2), port: n, port_name: label });
const desk = port(7, "Office desk");
const iso = (ms: number) => new Date(ms).toISOString();
const ok = (body: unknown, status = 200): Answer => ({ body, status });
const refuse = (message: string): Answer => ({ status: 409, body: { error: { code: "conflict", message } } });

export const homePolicies: NetworkPolicy[] = [
  { network: ids.main, ipv6: "reject", destination: "enforce" },
  { network: ids.guests, ipv6: "reject", destination: "monitor" },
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
  const base = { edge: home, generation: required(controllers[home], "home controller").generation };
  const atCabin = { edge: cabin, generation: required(controllers[cabin], "cabin controller").generation };
  const networks: NetworkView[] = [
    { ...base, id: ids.main, name: "Home", vlan: 1, subnets: ["192.0.2.1/24"], ipv6_pd: true, enabled: true, bindings: [] },
    { ...base, id: ids.guests, name: "Guest Wi-Fi", vlan: 20, subnets: ["198.51.100.1/24"], enabled: true, bindings: [] },
    { ...base, id: ids.lab, name: "Lab", vlan: 40, subnets: ["203.0.113.1/24"], enabled: true, bindings: [] },
  ];
  networks.push({ ...atCabin, id: ids.cabinLan, name: "Cabin LAN", vlan: 1, enabled: true, bindings: [] });
  const bindings: BindingView[] = [];
  function bind(object: string, profile: string, additional = false) {
    const row = networks.find(r => r.id === object)!;
    bindings.push({
      id: "binding-" + bindings.length, edge: row.edge, object, name: row.name, name_at_bind: row.name ?? object,
      profile, additional, state: "active",
      created_at: iso(now), updated_at: iso(now), renamed: false,
    });
  }
  bind(ids.main, "default");
  bind(ids.main, "guests", true);
  bind(ids.guests, "guests");
  bind(ids.cabinLan, "default");
  const stations: Station[] = [];
  const prefixes = { main: "192.0.2.", lab: "203.0.113.", guests: "198.51.100." };
  function client(n: number, name: string, network: keyof typeof prefixes, uplink: ClientView["uplink"], own: { profiles?: string[]; allowed?: string[] } = {}, device?: SeenDevice) {
    stations.push({
      ...base, id: stationId(n), name, icon: device?.dhcp_name === "kids-console" ? consoleIcon : undefined, mac: device?.mac ?? mac(n), hostname: device?.dhcp_name ?? device?.key ?? name.toLowerCase().replaceAll(" ", "-"),
      ips: device?.addresses ?? [prefixes[network] + n],
      profiles: [], allowed: [], ...own, network_id: ids[network], active: n !== 25, wired: !!uplink?.switch_mac, uplink,
      last_seen: n === 25 ? seen - 3600 : seen, effective: [],
    });
  }
  client(20, "Office workstation", "main", desk);
  client(21, "Build VM", "main", desk);
  client(22, "Test VM", "main", desk);
  client(23, "Kids console", "main", port(5, "Living room"), { profiles: ["kids"] }, devices.find(d => d.dhcp_name === "kids-console"));
  client(24, "Family tablet", "main", { ap_mac: mac(3), essid: "Home" }, { profiles: ["kids"] }, devices.find(d => d.dhcp_name === "emma-tablet"));
  client(25, "Guest laptop", "guests", { ap_mac: mac(3), essid: "Guest" });
  client(26, "Lab sensor", "lab", port(8, "Workbench"));
  client(27, "Living room TV", "main", port(4, "TV cabinet"), { allowed: ["kids"] }, devices.find(d => d.dhcp_name === "living-room-tv"));
  client(28, "Family laptop", "main", { ap_mac: mac(3), essid: "Home" }, { profiles: ["kids", "guests"] });
  const infrastructure = [
    { name: "Home gateway", model: "Gateway" },
    { name: "Office switch", model: "Switch", uplink: { switch_mac: mac(1), port: 1 } },
    { name: "Hall access point", model: "Access point", uplink: port(3, "Hall access point") },
    { name: "New access point", model: "Access point", uplink: port(4, "New access point"), pending: true },
  ];
  for (const [i, { name, model, uplink, pending }] of infrastructure.entries()) {
    stations.push({
      ...base, id: stationId(i + 1), mac: mac(i + 1), name, model, uplink,
      is_gateway: model === "Gateway", adoption: pending ? "pending" : "adopted", profiles: pending ? [] : ["default"], allowed: [],
      connected: true, ips: ["192.0.2." + (i + 1)], last_seen: seen, effective: [],
    });
  }
  stations.push(
    { ...atCabin, id: stationId(50), name: "Cabin gateway", mac: mac(50), ips: ["192.168.7.1"], is_gateway: true, adoption: "adopted",
      profiles: ["default"], allowed: [], connected: false, last_seen: seen - 11520, effective: [] },
    { ...atCabin, id: stationId(51), name: "Weather station", mac: mac(51), ips: ["192.168.7.12"], network_id: ids.cabinLan,
      active: false, profiles: [], allowed: [], wired: true, uplink: { switch_mac: mac(50), port: 2 }, last_seen: seen - 11520, effective: [] },
  );
  return {
    // Office's controller was removed: core still knows its gateway.
    gateways: { [home]: stationId(1), [cabin]: stationId(50), [office]: stationId(60) } as Record<string, string>,
    controllers, networks, bindings, stations, revision: 42,
    suspended: new Set<string>(), writes: [] as WriteView[], contexts: new Map<string, DeviceContext>(), alerts: new Map<number, DeviceContext>(),
  };
}

type Inventory = ReturnType<typeof seedUniFi>;
const isDevice = (d: Station): d is Station & DeviceView => "adoption" in d;
const assignment = (u: Inventory) => "demo-" + u.revision;

function resolveOrdinaryAccess(
  profiles: string[],
  profile: string | undefined,
  device: boolean,
): EffectiveView["ordinary"] {
  if (profiles.length > 1) return { refusal: device ? "tag_conflict" : "group_conflict" };
  let selected: "device_tag" | "group_profile" | "network_profile" = "network_profile";
  if (profiles.length) selected = device ? "device_tag" : "group_profile";
  const chosen = profiles[0] ?? profile;
  if (chosen === NO_DEFAULT) return { refusal: "default_none", selected };
  if (chosen) return { profile: chosen, selected };
  return { refusal: device ? "device_untagged" : "network_unassigned" };
}

function access(d: Station, bindings: BindingView[], revision: string, edge = home): EffectiveView {
  const { profiles, allowed } = d;
  const base = { edge, assignment: revision };
  const device = isDevice(d);
  if (device && d.adoption === "pending") {
    return { ...base, ordinary: { refusal: "pending_adoption" }, named: { profiles: [], refusal: "pending_adoption" } };
  }
  const network = device ? [] : bindings.filter(b => b.state === "active" && b.object === d.network_id);
  const profile = network.find(b => !b.additional)?.profile;
  const ordinary = resolveOrdinaryAccess(profiles, profile, device);
  const inherited = profiles.length || !profile ? [] : network.map(b => b.profile);
  const named = [...new Set([...inherited, ...profiles, ...allowed])].filter(id => id !== NO_DEFAULT).sort((a, b) => a.localeCompare(b));
  return { ...base, ordinary, named: { profiles: named, refusal: named.length ? null : ordinary.refusal } };
}

/** The profile a client or device gets now, and why; the reason it gets none otherwise. */
export const ordinaryAccess = (u: Inventory, d: Station) => access(d, u.bindings, assignment(u), d.edge).ordinary;

/** The UniFi devices between a client or device and its gateway, nearest first. */
function parentsOf(u: Inventory, uplink: Station["uplink"]): DeviceContext["parents"] {
  const above = u.stations.find(d => uplink && d.mac === (uplink.ap_mac ?? uplink.switch_mac));
  if (!above) return [];
  return [{ mac: above.mac, name: above.name, port: uplink?.port, port_name: uplink?.port_name }, ...parentsOf(u, above.uplink)];
}

// Keep a snapshot for each retained query. The console moved from the office to the
// living room an hour ago, after the answers that the delayed feed alert reports.
export function captureQueries(s: DemoState) {
  const u = s.unifi;
  const seen = new Set(s.logs);
  const apply = (r: DemoState["logs"][number], storeContext: boolean) => {
    const d = u.stations.find(d => d.edge === r.edge && d.mac === r.device);
    if (!d) return;
    const client = isDevice(d) ? undefined : d;
    const earlier = client?.hostname === "kids-console" && Date.parse(r.ts) < s.startedAt - 3600000;
    const link = earlier ? desk : d.uplink;
    const policy = access(d, u.bindings, earlier ? "home-41" : assignment(u), d.edge);
    const facts = { mac: d.mac, device_key: "mac:" + d.mac, assignment: policy.assignment, network: client?.network_id,
      selected: policy.ordinary.selected, refusal: policy.ordinary.refusal };
    Object.assign(r, facts);
    if (!storeContext) return;
    const located = link ? "observed" : "unknown";
    const neighbours = u.stations.filter(other => other !== d && link?.port != null &&
      other.uplink?.port === link.port && other.uplink.switch_mac === link.switch_mac)
      .map(other => ({ name: other.name, mac: other.mac, device: isDevice(other) }));
    u.contexts.set(r.id, {
      ...facts, ...link, site: required(sites[d.edge], "site").id, edge: r.edge, record: r.id, at: r.ts, source_addr: r.source_addr, profile: r.profile,
      name: d.name, icon: client?.icon, device: !client, wired: !!link?.switch_mac, identity: "observed", location: located, confidence: located,
      located_at: link ? r.ts : null, resolved_at: r.ts, membership: [...d.profiles, ...d.allowed], membership_at: r.ts, flags: [], neighbours,
      parents: parentsOf(u, link),
    });
  };
  for (const r of s.logs) apply(r, true);
  for (const r of s.traffic) if (!seen.has(r)) apply(r, false);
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
      read_id: assignment(u), capabilities: { groups: true, tags: true, port_history: true, nat: true, adoption: true },
    };
    const site = sites[def.id] ?? { id: def.id, name: def.name || def.id };
    return [{ edge: def.id, name: def.name || def.id, controller, last_read: read, last_complete_read: read,
      ready: true,
      site: { id: site.id, name: site.id, desc: site.name, read_id: read.read_id, observed_at: observed, age_s: 30,
        expires_at: iso(now - 30000 + 1000 * controller.max_age_s), freshness: "fresh" },
      assignment: assignment(u), applied: online ? assignment(u) : null, state: online ? "active" : "pending",
      lease_observed_at: observed, lease_expires_at: iso(now - 30000 + 1000 * controller.max_age_s) }];
  });
  return { edges };
}

function policyKey(edge: string, generation: string, network: string) {
  return JSON.stringify([edge, generation, network]);
}

function dnsListenerPort(s: DemoState): number | null {
  return getEdgeDns(s).port;
}

function isDefaultPolicy(p: NetworkPolicy): boolean {
  return (p.destination ?? "off") === "off" &&
    (p.ipv6 ?? "reject") === "reject" &&
    (p.add_entries ?? true) === true &&
    (p.granularity ?? "per_device") === "per_device" &&
    (p.on_full ?? "reply_anyway") === "reply_anyway" &&
    (p.confirm_before_answer ?? false) === false;
}

function policies(s: DemoState, status: StatusView, now: number): PolicyRow[] {
  return status.edges.flatMap(e => {
    const settings = s.edges.find(x => x.def.id === e.edge)?.def.unifi;
    const dnsPort = dnsListenerPort(s);
    return s.unifi.networks.filter(n => n.edge === e.edge).map(n => {
      const policy: NetworkPolicy = settings?.networks?.find(p => p.network === n.id) ??
        { network: n.id ?? "", destination: "off", ipv6: "reject" };
      const redirect = s.unifi.bindings.some(b => b.edge === e.edge && b.object === n.id && !b.additional && b.state === "active");
      const dns = redirect ? "redirect" : "off";
      const suspended = s.unifi.suspended.has(policyKey(e.edge, n.generation, policy.network)) && settings?.networks?.some(p => p.network === n.id);
      const host = n.subnets?.[0]?.split("/")[0]?.trim() || null;
      const ipv4Target = redirect && host && dnsPort !== null ? `${host}:${dnsPort}` : null;
      const verified = redirect && e.state === "active" && !suspended && ipv4Target !== null;
      return {
        edge: e.edge, generation: n.generation, network: n.id ?? "", name: n.name, policy, redirect,
        editable: true, off_only: false, status_at: iso(now - 30000),
        suspended: suspended ? "Confirm this policy on the replacement controller." : null,
        nat: verified ? [{ family: "ipv4", state: "verified", at: now / 1000 }] : [],
        status: suspended || e.state !== "active" ? null : { ...policy, redirect, families: (["ipv4","ipv6"] as const).map(family => ({
          family, destination: policy.destination === "off" ? "off" : "active",
          dns: redirect && family === "ipv6" && policy.ipv6 === "reject" ? "reject" : dns,
          target: family === "ipv4" ? ipv4Target : null,
        })) },
      } satisfies PolicyRow;
    });
  });
}

function bindingToken(u: Inventory, scope: { edge: string; object: string }): string {
  return `${assignment(u)}:${scope.edge}:${scope.object}`;
}

function resolveUpsertScope(
  u: Inventory,
  edit: NonNullable<BindingChanges["upsert"]>[number],
): { edge: string; object: string } | "bad_scope" | "missing" {
  if (edit.id) {
    const existing = u.bindings.find(b => b.id === edit.id);
    if (!existing) return "missing";
    if (existing.edge !== edit.edge || existing.object !== edit.object) return "bad_scope";
  }
  return { edge: edit.edge, object: edit.object };
}

function bindingScope(u: Inventory, change: BindingChanges): { edge: string; object: string } | "bad_scope" | "missing" {
  let scope: { edge: string; object: string } | null = null;
  const take = (next: { edge: string; object: string }): boolean => {
    if (scope === null) { scope = next; return true; }
    return scope.edge === next.edge && scope.object === next.object;
  };
  for (const id of change.delete ?? []) {
    const existing = u.bindings.find(b => b.id === id);
    if (!existing) return "missing";
    if (!take({ edge: existing.edge, object: existing.object })) return "bad_scope";
  }
  for (const edit of change.upsert ?? []) {
    const resolved = resolveUpsertScope(u, edit);
    if (typeof resolved === "string") return resolved;
    if (!take(resolved)) return "bad_scope";
  }
  return scope ?? "bad_scope";
}

function bindingConflicts(next: BindingView[], old: number, binding: BindingView): boolean {
  return next.some(
    (b, at) =>
      at !== old &&
      b.edge === binding.edge &&
      b.object === binding.object &&
      ((!b.additional && !binding.additional) || b.profile === binding.profile),
  );
}

function applyBindingEdit(
  u: Inventory,
  next: BindingView[],
  edit: NonNullable<BindingChanges["upsert"]>[number],
  i: number,
  now: number,
): boolean {
  const row = u.networks.find(r => r.id === edit.object && r.edge === edit.edge);
  if (!row || edit.generation !== u.controllers[edit.edge]?.generation) return false;
  if (edit.additional && edit.profile === NO_DEFAULT) return false;
  const old = next.findIndex(b => b.id === edit.id);
  const prev = old >= 0 ? next[old] : undefined;
  if (old < 0 && edit.id) return false;
  if (prev && (prev.edge !== edit.edge || prev.object !== edit.object)) return false;
  const binding: BindingView = {
    ...edit,
    id: edit.id ?? "new-" + u.revision + "-" + i,
    state: "active",
    additional: !!edit.additional,
    name: row.name,
    name_at_bind: row.name ?? edit.object,
    renamed: false,
    created_at: prev?.created_at ?? iso(now),
    updated_at: iso(now),
  };
  if (bindingConflicts(next, old, binding)) return false;
  if (old < 0) next.push(binding);
  else next[old] = binding;
  return true;
}

function editBindings(u: Inventory, change: BindingChanges, now: number) {
  const next = u.bindings.filter(b => !change.delete?.includes(b.id));
  for (const [i, edit] of (change.upsert ?? []).entries()) {
    if (!applyBindingEdit(u, next, edit, i, now)) return null;
  }
  const hasOrphanAdditional = next.some(
    b => b.additional && !next.some(parent => parent.edge === b.edge && parent.object === b.object && !parent.additional),
  );
  return hasOrphanAdditional ? null : next;
}

function preview(u: Inventory, bindings: BindingView[], scope: { edge: string; object: string }): PreviewView {
  const { edge } = scope;
  const before = assignment(u);
  const token = bindingToken(u, scope);
  const old = u.bindings.filter(b => b.edge === edge);
  const next = bindings.filter(b => b.edge === edge);
  const networkChanges = u.networks.filter(n => n.edge === edge && n.enabled).flatMap(n => {
    const synth: Station = {
      edge, generation: n.generation, id: n.id ?? "", mac: "", name: n.name ?? n.id ?? "",
      network_id: n.id, profiles: [], allowed: [], effective: [],
    };
    const a = access(synth, old, before, edge), b = access(synth, next, before, edge);
    if (JSON.stringify(a) === JSON.stringify(b)) return [];
    return [{ kind: "network", id: n.id ?? "", name: n.name, before: a, after: b }];
  });
  const stationChanges = u.stations.filter(d => d.edge === edge).flatMap(d => {
    const a = access(d, old, before, edge), b = access(d, next, before, edge);
    if (JSON.stringify(a) === JSON.stringify(b)) return [];
    return [{ kind: isDevice(d) ? "device" : "client", id: d.mac, name: d.name, before: a, after: b }];
  });
  return { bindings, edges: [{ edge, read_id: before, token, before, changes: [...networkChanges, ...stationChanges], truncated: false }] };
}

function sameProfileSet(a: readonly string[], b: readonly string[]): boolean {
  const sa = [...new Set(a)].sort((x, y) => x.localeCompare(y));
  const sb = [...new Set(b)].sort((x, y) => x.localeCompare(y));
  return sa.length === sb.length && sa.every((v, i) => v === sb[i]);
}

function renameStillInEffect(u: Inventory, edge: string, mac: string, name: string | undefined, device: boolean): boolean {
  const d = u.stations.find(s => s.edge === edge && s.mac === mac && isDevice(s) === device);
  if (!d) return false;
  const fallback = isDevice(d) ? d.model || "" : d.hostname || mac;
  return d.name === (name || fallback);
}

function writeStillInEffect(u: Inventory, w: WriteView): boolean {
  const op = w.op;
  if ("rename_client" in op) {
    return renameStillInEffect(u, w.edge, op.rename_client.mac, op.rename_client.name, false);
  }
  if ("rename_device" in op) {
    return renameStillInEffect(u, w.edge, op.rename_device.mac, op.rename_device.name, true);
  }
  if ("set_profiles" in op) {
    const d = u.stations.find(s => s.edge === w.edge && s.mac === op.set_profiles.mac);
    if (!d) return false;
    const expectedProfiles = op.set_profiles.profile ? [op.set_profiles.profile] : [];
    const expectedAllowed = (op.set_profiles.allowed ?? []).filter(p => p !== op.set_profiles.profile);
    return sameProfileSet(d.profiles, expectedProfiles) && sameProfileSet(d.allowed, expectedAllowed);
  }
  return true;
}

function withActivation(u: Inventory, w: WriteView, status: StatusView): WriteView {
  const inEffect = writeStillInEffect(u, w);
  return {
    ...w,
    activation: status.edges
      .filter(e => e.edge === w.edge)
      .map(e => ({ edge: e.edge, active: e.state === "active" && inEffect })),
  };
}

function applyWriteOp(u: Inventory, edge: string, op: WriteBody["op"]): { ok: WriteOp } | { err: Answer } {
  if ("rename_client" in op) {
    const client = u.stations.find(d => d.edge === edge && d.mac === op.rename_client.mac);
    if (!client || isDevice(client)) return { err: refuse("Client unavailable.") };
    client.name = op.rename_client.name || client.hostname || client.mac;
    return { ok: op };
  }
  if ("rename_device" in op) {
    const device = u.stations.find(d => d.edge === edge && d.mac === op.rename_device.mac);
    if (!device || !isDevice(device)) return { err: refuse("Device unavailable.") };
    device.name = op.rename_device.name || device.model || "";
    return { ok: op };
  }
  if ("remove_member" in op) {
    return { err: refuse("Every group member has a client record.") };
  }
  const { mac, profile, allowed = [] } = op.set_profiles;
  if (allowed.includes(NO_DEFAULT)) return { err: refuse("none cannot be granted as an additional profile.") };
  const d = u.stations.find(d => d.edge === edge && d.mac === mac);
  if (!d) return { err: refuse("Device unavailable.") };
  d.profiles = profile ? [profile] : [];
  d.allowed = allowed.filter(p => p !== profile);
  return { ok: { set_profiles: { kind: isDevice(d) ? "device_tag" : "client_group", mac, profile, allowed: d.allowed } } };
}

function write(u: Inventory, { op, generation, edge }: WriteBody, status: StatusView, now: number): Answer {
  const controller = u.controllers[edge];
  if (generation !== controller?.generation) return refuse("Controller writes unavailable.");
  const applied = applyWriteOp(u, edge, op);
  if ("err" in applied) return applied.err;
  const id = "change-" + u.revision;
  u.revision++;
  const receipt: WriteView = withActivation(
    u,
    { id, generation, edge, op: applied.ok, state: "verified", requested_at: iso(now), verified_at: iso(now), activation: [] },
    status,
  );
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
    case "writes": return ok(u.writes.filter(w => !edge || w.edge === edge).slice(0, 200).map(w => withActivation(u, w, status)));
    case "bindings": return ok(bindings);
    case "profile-usage": return ok(s.profiles.map(p => {
      const rows = bindings.filter(b => b.profile === p.id);
      const id = p.id ?? "";
      const members = u.stations.filter(inScope).flatMap((d): ProfileMember[] => {
        const member = { edge: d.edge, kind: isDevice(d) ? "device_tag" as const : "client_group" as const, id: d.id, mac: d.mac, name: d.name };
        return [...d.profiles.includes(id) ? [{ ...member, role: "profile" as const }] : [], ...d.allowed.includes(id) ? [{ ...member, role: "allow" as const }] : []];
      });
      const objects = selected.flatMap(e => (["client_group", "device_tag"] as const).flatMap(kind =>
        (["profile", "allow"] as const).map((role): ProfileObject => ({ edge: e.edge, kind, role, state: "ready" }))));
      return { profile: p.id, name: p.name, bindings: rows, objects, members, edges: [...new Set([...rows, ...members].map(b => b.edge))] };
    }));
    case "network-policies": return ok(policies(s, status, now).filter(row => !edge || row.edge === edge));
    case "networks": return ok(u.networks.filter(inScope).map(n => ({ ...n, bindings: bound(n.id).filter(b => b.edge === n.edge) })));
    case "clients":
    case "devices": return ok(u.stations.filter(inScope).filter(d => isDevice(d) === (resource === "devices")).map(d => ({
      ...d, effective: [access(d, bindings.filter(b => b.edge === d.edge), assignment(u), d.edge)],
    })));
    case "known-devices": return ok(listed(s).map(d => ({ id: d.id, edge: d.edge, mac: d.mac, name: d.name, unifi_device: isDevice(d) })));
    default: return refuse("Unavailable in this demo.");
  }
}

/** The clients and devices of the edges that have a controller. */
const listed = (s: DemoState) => s.unifi.stations.filter(d => s.unifi.controllers[d.edge]);

/** The controllers' ID of the client or device with this MAC; null when none lists it. */
export const deviceIdOf = (s: DemoState, mac: unknown): string | null => listed(s).find(d => d.mac === mac)?.id ?? null;

/** The controller's ID of an edge's gateway, kept when its controller is removed; null until one was connected. */
export const gatewayOf = (s: DemoState, edge: string | undefined): string | null => s.unifi.gateways[edge ?? ""] ?? null;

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
  for (const item of [...u.networks, ...u.stations]) if (item.edge === edge) item.generation = generation;
  u.bindings = u.bindings.map(b => b.edge === edge ? { ...b, state: "controller_changed" } : b);
  const def = s.edges.find(e => e.def.id === edge)?.def;
  for (const p of def?.unifi?.networks ?? []) u.suspended.add(policyKey(edge, generation, p.network));
  u.writes = u.writes.filter(w => w.edge !== edge);
}

export function rotateControllersForSecret(s: DemoState, secretName: string, now: number) {
  const u = s.unifi;
  for (const c of Object.values(u.controllers)) {
    if (c.api_key_secret !== secretName) continue;
    const generation = "demo-" + ++u.revision;
    replaceController(s, c.edge, generation);
    u.controllers[c.edge] = { ...c, generation, updated_at: iso(now) };
  }
}

function configureController(s: DemoState, method: string, edge: string, body: unknown, now: number, revision: string | null): Answer {
  const u = s.unifi;
  if (!s.edges.some(e => e.def.id === edge)) return refuse("No such edge.");
  if (method === "DELETE") {
    return { status: 405, body: { error: { code: "method_not_allowed", message: "Controller disconnection is not supported; replace the controller settings instead." } } };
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
  // The first read of an edge's controller lists its gateway.
  if (!u.stations.some(d => d.edge === edge)) {
    const n = 64 + u.stations.length;
    const id = u.gateways[edge] ??= stationId(n);
    u.stations.push({
      edge, generation, id, mac: mac(n), name: `${sites[edge]?.name ?? "New"} gateway`, model: "Gateway", is_gateway: true,
      adoption: "adopted", connected: true, ips: [], last_seen: Math.floor(now / 1000), profiles: ["default"], allowed: [], effective: [],
    });
  }
  return ok(u.controllers[edge]);
}

function savePolicy(s: DemoState, request: NetworkPolicyBody, status: StatusView, now: number): Answer {
  const settings = s.edges.find(e => e.def.id === request.edge)?.def.unifi;
  const connected = status.edges.find(e => e.edge === request.edge);
  if (request.policy.confirm_before_answer && request.policy.add_entries === false) {
    return { status: 422, body: { error: { code: "invalid", message: "confirm_before_answer requires add_entries" } } };
  }
  const hasNetwork = s.unifi.networks.some(n => n.id === request.policy.network && n.edge === request.edge);
  const clearing = isDefaultPolicy(request.policy);
  if (!settings || request.generation !== connected?.controller.generation || (!hasNetwork && !clearing)) {
    return refuse("Refresh the network.");
  }
  s.unifi.suspended.delete(policyKey(request.edge, request.generation, request.policy.network));
  const kept = (settings.networks ?? []).filter(p => p.network !== request.policy.network);
  settings.networks = clearing ? kept : [...kept, request.policy];
  const intent = intents(s, "edges").get(request.edge);
  if (intent) intent.unifi = structuredClone(settings);
  const row = policies(s, status, now).find(p => p.edge === request.edge && p.network === request.policy.network);
  return ok(row ?? {
    edge: request.edge, generation: request.generation, network: request.policy.network,
    policy: request.policy, redirect: false, editable: true, off_only: !hasNetwork,
    suspended: null, nat: [], status: null, status_at: null,
  });
}

function previewBindings(u: Inventory, change: BindingChanges, now: number): Answer {
  const scope = bindingScope(u, change);
  if (scope === "bad_scope") return { status: 400, body: { error: { code: "bad_request", message: "Preview changes must cover one network on one gateway." } } };
  if (scope === "missing") return refuse("Refresh the assignment.");
  const next = editBindings(u, change, now);
  return next ? ok(preview(u, next, scope)) : refuse("Refresh the assignment.");
}

function saveBindings(u: Inventory, change: BindingChanges, token: string | null, now: number): Answer {
  if (!token) return ok({ error: { code: "bad_request", message: "A preview token is required." } }, 400);
  const scope = bindingScope(u, change);
  if (scope === "bad_scope") return { status: 400, body: { error: { code: "bad_request", message: "Binding changes must cover one network on one gateway." } } };
  if (scope === "missing") return refuse("Refresh the assignment.");
  if (token !== bindingToken(u, scope)) {
    return ok({ error: { code: "snapshot_changed", message: "Preview again after the inventory change." } }, 409);
  }
  const next = editBindings(u, change, now);
  if (!next) return refuse("Refresh the assignment.");
  const added = next.filter(b => !u.bindings.includes(b));
  u.bindings = next;
  u.revision++;
  return ok(added);
}

export function uniFi(s: DemoState, method: string, seg: string[], q: URLSearchParams, body: unknown, now: number): Answer {
  const u = s.unifi, [, resource = "", id] = seg;
  const status = delivery(s, now);
  if (method === "GET") return readInventory(s, resource, id, q, status, now);
  if (resource === "controllers" && id) return configureController(s, method, id, body, now, q.get("revision"));
  if (resource === "writes") return write(u, body as WriteBody, status, now);
  if (resource === "network-policies" && method === "PUT") return savePolicy(s, body as NetworkPolicyBody, status, now);
  if (resource === "preview") return previewBindings(u, body as BindingChanges, now);
  if (resource === "bindings") return saveBindings(u, body as BindingChanges, q.get("token"), now);
  return refuse("Unavailable in this demo.");
}
