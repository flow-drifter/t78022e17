import { describe, expect, it } from "vitest";
import type { BindingView, ClientView, DeviceView, PolicyRow, PreviewView, StatusView } from "../src/api/schema";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { seed } from "./seed";
import { ids } from "./unifi";

function demo() {
  const state = seed({ ...wave5, ...core });
  const request = (method: string, path: string, body?: unknown) => {
    const [route, query] = path.split("?");
    return handle(state, method, route, new URLSearchParams(query), body);
  };
  const get = <T,>(path: string) => request("GET", "/unifi/" + path).body as T;
  const status = () => get<StatusView>("status");
  const home = () => status().edges.find(e => e.edge === "e-home")!;
  const clients = () => get<ClientView[]>("clients?edge=e-home");
  return { state, request, status, home, get, clients };
}

describe("UniFi demo", () => {
  it("separates live, offline and unconnected edges and includes named, refused and pending access", () => {
    const { status, get, clients } = demo();
    expect(status().edges.map(e => e.state)).toEqual(["active", "pending"]);
    // Each connected edge reads its own controller.
    expect(status().edges.map(e => e.controller.url)).toEqual(["https://console.example", "https://cabin.example"]);
    expect(get("clients?edge=e-office")).toEqual([]);
    expect(get("clients?edge=e-cabin")).toMatchObject([{ name: "Weather station", effective: [{ edge: "e-cabin" }] }]);
    const byName = (name: string) => clients().find(d => d.name === name)!.effective[0];
    expect(byName("Build VM").named.profiles).toEqual(["default", "guests"]);
    expect(byName("Lab sensor").ordinary.refusal).toBe("network_unassigned");
    expect(byName("Family laptop")).toMatchObject({ ordinary: { refusal: "group_conflict" }, named: { profiles: ["guests", "kids"] } });
    expect(byName("Living room TV")).toMatchObject({ ordinary: { profile: "default" }, named: { profiles: ["default", "guests", "kids"] } });
    const pending = get<DeviceView[]>("devices").find(d => d.adoption === "pending")!;
    expect(pending.effective[0].ordinary.refusal).toBe("pending_adoption");
    expect(get("profile-usage")).toContainEqual(expect.objectContaining({ profile: "default", edges: ["e-home", "e-cabin"] }));
  });

  it("knows a new edge's gateway once its controller is connected and retires obsolete controller deletion (#738 103/121)", () => {
    const { request, get } = demo();
    const { id } = request("POST", "/edges", { name: "Garage", key: "SHA256:" + "A".repeat(43) }).body as { id: string };
    const gateway = (edge: string) => (request("GET", "/edges/" + edge).body as { gateway_id: string | null }).gateway_id;
    expect(gateway(id)).toBeNull();
    request("PUT", "/unifi/controllers/" + id, { url: "https://garage.example", api_key_secret: "unifi_key" });
    const known = gateway(id);
    expect(get("devices?edge=" + id)).toMatchObject([{ id: known, is_gateway: true }]);
    // Core removed DELETE /unifi/controllers/{edge}; replacement via PUT is supported instead.
    expect(request("DELETE", "/unifi/controllers/" + id).status).toBe(405);
    expect(request("PUT", "/unifi/controllers/" + id, { url: "https://garage-v2.example", api_key_secret: "unifi_key" }).status).toBe(200);
    expect(gateway(id)).toBe(known);
    expect(gateway("e-office")).not.toBeNull();
  });

  it("previews a change without saving, then updates only the intended clients", () => {
    const { get, request, home, clients } = demo();
    const binding = get<BindingView[]>("bindings").find(b => b.object === ids.main && !b.additional)!;
    const change = { ...binding, generation: home().controller.generation, profile: "kids" };
    const before = clients();
    const duplicate = { ...change, id: undefined };
    expect(request("POST", "/unifi/preview", { upsert: [duplicate] }).status).toBe(409);
    expect(request("POST", "/unifi/bindings", { upsert: [duplicate] }).status).toBe(400);
    const result = request("POST", "/unifi/preview", { upsert: [change] }).body as PreviewView;
    // Preview lists the network itself in addition to affected devices (#738 item 124).
    expect(result.edges[0].changes.some(c => c.kind === "network" && c.id === ids.main)).toBe(true);
    const names = result.edges[0].changes.map(c => c.name);
    expect(names).toContain("Home");
    expect(names).toContain("Build VM");
    expect(names).not.toContain("Kids console");
    // Multi-network and multi-edge previews/saves are rejected (#738 item 127).
    const otherNet = get<BindingView[]>("bindings").find(b => b.object === ids.guests && !b.additional)!;
    expect(request("POST", "/unifi/preview", {
      upsert: [change, { ...otherNet, generation: home().controller.generation, profile: "kids" }],
    }).status).toBe(400);
    const cabinBinding = get<BindingView[]>("bindings").find(b => b.edge === "e-cabin")!;
    expect(request("POST", "/unifi/preview", {
      upsert: [change, { ...cabinBinding, generation: get<StatusView>("status").edges.find(e => e.edge === "e-cabin")!.controller.generation, profile: "kids" }],
    }).status).toBe(400);
    // Moving an existing binding to another gateway/network or reusing a token across scopes is rejected.
    expect(request("POST", "/unifi/preview", {
      upsert: [{ ...binding, generation: get<StatusView>("status").edges.find(e => e.edge === "e-cabin")!.controller.generation, edge: "e-cabin", object: cabinBinding.object, profile: "kids" }],
    }).status).toBe(400);
    const otherToken = (request("POST", "/unifi/preview", {
      upsert: [{ ...otherNet, generation: home().controller.generation, profile: "kids" }],
    }).body as PreviewView).edges[0].token;
    expect(request("POST", "/unifi/bindings?token=" + encodeURIComponent(otherToken), { upsert: [change] }).status).toBe(409);
    expect(clients()).toEqual(before);
    const url = "/unifi/bindings?token=" + encodeURIComponent(result.edges[0].token);
    expect(request("POST", url, { upsert: [duplicate] }).status).toBe(409);
    expect(request("POST", url, { upsert: [change] }).status).toBe(200);
    expect(request("POST", url, { delete: [binding.id] }).status).toBe(409);
    expect(clients().find(d => d.name === "Build VM")!.effective[0].ordinary.profile).toBe("kids");
    expect(request("DELETE", "/profiles/guests").status).toBe(409);
  });

  it("saves a network's additional profiles together", () => {
    const { get, request, home } = demo();
    const guests = () => get<BindingView[]>("bindings").filter(b => b.object === ids.guests);
    const add = (profile: string) => ({ generation: home().controller.generation, edge: "e-home", object: ids.guests, profile, additional: true });
    // Each save uses the scoped preview token for the Guest network on e-home.
    const url = (payload: { upsert?: unknown[]; delete?: string[] }) => {
      const previewRes = request("POST", "/unifi/preview", payload);
      const token = (previewRes.body as PreviewView).edges?.[0]?.token ?? `${home().last_complete_read!.read_id}:e-home:${ids.guests}`;
      return "/unifi/bindings?token=" + encodeURIComponent(token);
    };
    // One refused change refuses the set.
    const refused = { upsert: [add("kids"), add("guests")] };
    expect(request("POST", url(refused), refused).status).toBe(409);
    expect(guests().map(b => b.profile)).toEqual(["guests"]);
    const valid = { upsert: [add("default"), add("kids")] };
    expect(request("POST", url(valid), valid).status).toBe(200);
    expect(guests().map(b => b.profile)).toEqual(["guests", "default", "kids"]);
    expect(new Set(guests().map(b => b.id)).size).toBe(3);
    const removed = guests().filter(b => b.additional).map(b => b.id);
    const delPayload = { delete: removed };
    expect(request("POST", url(delPayload), delPayload).status).toBe(200);
    expect(guests().map(b => b.profile)).toEqual(["guests"]);
  });

  it("keeps historical evidence when the client moves, is renamed and the record expires", () => {
    const { request, home, clients, state } = demo();
    const device = clients().find(d => d.name === "Kids console")!;
    const alert = state.alerts.find(a => a.kind === "category_answered" && (a.details as { device?: string })?.device === device.mac)!;
    const context = state.unifi.alerts.get(alert.id)!;
    expect(Date.parse(alert.first_seen) - Date.parse(context.at)).toBeGreaterThanOrEqual(48 * 3600000);
    expect(alert.details).toMatchObject({ record: context.record, answered_at: context.at });
    expect(context.port).toBe(7);
    expect(context.neighbours.map(d => d.name)).toContain("Build VM");
    expect(device.uplink?.port).toBe(5);
    expect(state.unifi.contexts.get(context.record!)).toEqual(context);
    expect(state.logs.some(r => r.id === context.record)).toBe(true);
    const write = { generation: home().controller.generation, edge: device.edge, op: { rename_client: { mac: device.mac, name: "Moved console" } } };
    expect(request("POST", "/unifi/writes", write)).toMatchObject({ status: 202, body: { state: "verified" } });
    expect(clients().find(d => d.mac === device.mac)?.name).toBe("Moved console");
    state.logs = [];
    expect(request("GET", "/alerts/" + alert.id + "/evidence").body).toMatchObject({ total: 2 });
    expect(request("GET", "/alerts/" + alert.id).body).toMatchObject({ device_context: { name: "Kids console", port: 7 } });
  });

  it("renames a UniFi device, and shows the model of one without a name", () => {
    const { request, get, home } = demo();
    const devices = () => get<{ mac: string; name: string; edge: string }[]>("devices");
    const device = devices().find(d => d.name === "Office switch")!;
    for (const [name, shown] of [["Desk switch", "Desk switch"], ["", "Switch"]]) {
      const write = { generation: home().controller.generation, edge: device.edge, op: { rename_device: { mac: device.mac, name } } };
      expect(request("POST", "/unifi/writes", write)).toMatchObject({ status: 202, body: { state: "verified" } });
      expect(devices().find(d => d.mac === device.mac)?.name).toBe(shown);
    }
  });

  it("gives a client its own profile in memory, and takes a deleted one away", () => {
    const { request, home, clients } = demo();
    const d = clients().find(d => d.name === "Family laptop")!;
    const config = home().controller;
    const write = { generation: config.generation, edge: d.edge, op: { set_profiles: { mac: d.mac, profile: "kids", allowed: ["guests"] } } };
    expect(request("POST", "/unifi/writes", write).status).toBe(202);
    const now = () => clients().find(c => c.mac === d.mac)!;
    expect(now()).toMatchObject({ profiles: ["kids"], allowed: ["guests"], effective: [{ ordinary: { profile: "kids" }, named: { profiles: ["guests", "kids"] } }] });
    expect(request("DELETE", "/profiles/kids").status).toBe(200);
    expect(now()).toMatchObject({ profiles: [], effective: [{ ordinary: { profile: "default" } }] });
  });

  it("shows family coverage, real listener ports, unverified offline targets, and controller replacement semantics (#738)", () => {
    const { request, get, home } = demo();
    const read = (net = ids.main) => get<PolicyRow[]>("network-policies?edge=e-home").find(n => n.network === net)!;
    expect(read().status?.families?.map(f => f.dns)).toEqual(["redirect", "reject"]);
    // Uses the real edge_dns plain DNS listener port rather than a hardcoded port (#738 item 115).
    const settings = (request("GET", "/settings").body as { settings: { edge_dns?: { port?: number } } }).settings;
    expect(settings.edge_dns?.port).toBe(5335);
    expect(read().status?.families?.find(f => f.family === "ipv4")?.target).toBe(`192.0.2.1:${settings.edge_dns!.port}`);
    // Offline / subnet-less Cabin LAN never reports verified interception or "undefined:..." (#738 item 129).
    const cabinRow = get<PolicyRow[]>("network-policies?edge=e-cabin").find(n => n.network === ids.cabinLan)!;
    expect(cabinRow.nat).toEqual([]);
    expect(cabinRow.status).toBeNull();
    const row = read();
    expect(row.nat[0].state).toBe("verified");
    const change = { ...row, policy: { ...row.policy, destination: "monitor" } };
    expect(request("PUT", "/unifi/network-policies", change).status).toBe(200);
    // Clearing Guest Wi-Fi policy removes it so it does not come back suspended after rotation (#738 item 126).
    const guestRow = read(ids.guests);
    expect(request("PUT", "/unifi/network-policies", {
      ...guestRow,
      policy: { network: ids.guests, destination: "off", ipv6: "reject" },
    }).status).toBe(200);
    request("PUT", "/unifi/controllers/e-home", { ...home().controller, url: "https://other.example" });
    expect(read().suspended).toBeTruthy();
    expect(read().status).toBeNull();
    expect(read(ids.guests).suspended).toBeNull();
    expect(request("PUT", "/unifi/network-policies", change).status).toBe(409);
    // Verify assignment identities and nonzero counts after controller rotation (#738 item 123).
    const bindings = get<BindingView[]>("bindings");
    const homeBindings = bindings.filter(b => b.edge === "e-home");
    const cabinBindings = bindings.filter(b => b.edge === "e-cabin");
    expect(homeBindings.length).toBeGreaterThan(0);
    expect(cabinBindings.length).toBeGreaterThan(0);
    expect(new Set(homeBindings.map(b => b.object))).toEqual(new Set([ids.main, ids.guests]));
    expect(cabinBindings.map(b => b.object)).toEqual([ids.cabinLan]);
    expect(homeBindings.every(b => b.state === "controller_changed")).toBe(true);
    expect(cabinBindings.every(b => b.state === "active")).toBe(true);
  });

  it("recalculates write activation on undo, offline state, and past 200 writes (#738 110/112/125)", () => {
    const { state, request, get, home, clients } = demo();
    const d = clients().find(c => c.name === "Build VM")!;
    const gen = home().controller.generation;
    const first = request("POST", "/unifi/writes", {
      generation: gen, edge: "e-home", op: { set_profiles: { mac: d.mac, profile: "kids", allowed: [] } },
    });
    expect(first.status).toBe(202);
    const firstId = (first.body as { id: string }).id;
    expect(get<{ id: string; activation: { active: boolean }[] }[]>("writes?edge=e-home")[0]).toMatchObject({
      id: firstId, activation: [{ active: true }],
    });
    // Undoing the change flips the earlier write's activation to false (#738 item 125).
    expect(request("POST", "/unifi/writes", {
      generation: gen, edge: "e-home", op: { set_profiles: { mac: d.mac, profile: null, allowed: [] } },
    }).status).toBe(202);
    const writes = get<{ id: string; activation: { active: boolean }[] }[]>("writes?edge=e-home");
    expect(writes.find(w => w.id === firstId)?.activation[0]?.active).toBe(false);
    // When the edge stops applying (offline), activation flips to false (#738 item 112).
    const newestId = writes[0]!.id;
    expect(writes[0]!.activation[0]?.active).toBe(true);
    state.edges.find(e => e.def.id === "e-home")!.online = false;
    expect(get<{ id: string; activation: { active: boolean }[] }[]>("writes?edge=e-home").find(w => w.id === newestId)?.activation[0]?.active).toBe(false);
    state.edges.find(e => e.def.id === "e-home")!.online = true;
    // Past 200 later writes, list stays bounded at 200 and newest still reports accurately (#738 item 110).
    for (let i = 0; i < 205; i++) {
      expect(request("POST", "/unifi/writes", {
        generation: gen, edge: "e-home", op: { rename_client: { mac: d.mac, name: `Build VM ${i}` } },
      }).status).toBe(202);
    }
    const afterMany = get<{ id: string; activation: { active: boolean }[] }[]>("writes?edge=e-home");
    expect(afterMany).toHaveLength(200);
    expect(afterMany[0]!.activation[0]?.active).toBe(true);
    expect(afterMany[1]!.activation[0]?.active).toBe(false);
  });
});
