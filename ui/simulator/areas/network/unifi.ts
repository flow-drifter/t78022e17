// What Core keeps of each gateway's UniFi controller: its connection and reads, which profile each network gives, and
// what that makes of every client and device. The networks and devices themselves are the world's.
import type { Core } from "../../core";
import { drawn, hash, mac, random, seedOf, uuid } from "../../ids";
import { Refusal, type Schemas } from "../../routes";
import { DAY, HOUR, iso, MINUTE, SECOND } from "../../time";
import { LEFT_REDIRECT, NETWORK, SECRET, type Device, type Gateway, type Network } from "../../world";
import type { Access } from "../network";

/** How long a gateway takes to apply what Core sends it. */
export const APPLY_MS = 3 * SECOND;
/** An explicit refusal of a default profile. */
export const NO_DEFAULT = "none";

export interface Controller extends Omit<Schemas["ControllerView"], "api_key_set" | "updated_at"> {
  updatedAt: number;
  /** When its first complete read ended; the others follow at its refresh interval. */
  firstRead?: number;
  /** A read out of turn, after a write. */
  extraRead?: number;
  /** Since when it refuses Picket's key. */
  refusedSince?: number;
}

export interface Binding {
  id: string;
  edge: string;
  generation: string;
  object: string;
  profile: string;
  additional: boolean;
  nameAtBind: string;
  createdAt: number;
  updatedAt: number;
}

/** A DNS redirect that nothing wants any more but is still in UniFi. */
export interface LeftRedirect {
  edge: string;
  network: string;
  marker: string;
  rule: string;
  generation: string;
  at: number;
  /** Picket removes its own; one it can't prove its own waits for a person. */
  why: "remove_pending" | "released" | "unproven";
}

type PolicyDef = Schemas["NetworkPolicy"];

/** The items by a key, in their order. */
export function groupBy<T>(items: readonly T[], keyOf: (item: T) => string): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const item of items) {
    const list = out.get(keyOf(item));
    if (list) list.push(item);
    else out.set(keyOf(item), [item]);
  }
  return out;
}

const key = (edge: string, network: string) => `${edge}/${network}`;
export const samePolicy = (a: PolicyDef, b: PolicyDef) => {
  const all = (p: PolicyDef) => JSON.stringify([p.network, p.destination ?? "off", p.add_entries ?? true, p.granularity ?? "per_device", p.on_full ?? "reply_anyway", p.confirm_before_answer ?? false]);
  return all(a) === all(b);
};
export const isDefaultPolicy = (p: PolicyDef) => samePolicy(p, { network: p.network });

export class Unifi {
  readonly #core: Core;
  readonly controllers = new Map<string, Controller>();
  bindings: Binding[] = [];
  left: LeftRedirect[] = [];
  /** The policies as a person confirmed them, under which controller. */
  readonly #approved = new Map<string, { generation: string; policy: PolicyDef; at: number }>();
  /** What each gateway was last told of its clients: its number, its id, and since when. */
  readonly #assignments = new Map<string, { n: number; id: string; before: string; at: number }>();
  readonly #networks = new Map<string, Network>();
  #bound = new Map<string, Binding[]>();
  #drawn = 0;

  constructor(core: Core) {
    this.#core = core;
    for (const n of core.world.networks) this.#networks.set(key(n.edge, n.id), n);
    for (const g of core.world.gateways) if (g.controller) this.#seedController(g);
    for (const n of core.world.networks) this.#seedNetwork(n);
    const [home] = this.controllers.values();
    if (home) {
      this.left.push({ edge: home.edge, generation: home.generation, network: NETWORK.guestLab, ...LEFT_REDIRECT, at: core.startedAt - 2 * DAY, why: "released" });
    }
    if (core.sample === "full") this.#seedRare();
    this.#index();
  }

  #seedController({ id, name }: Gateway) {
    const { startedAt } = this.#core;
    const home = this.controllers.size === 0;
    this.controllers.set(id, {
      edge: id,
      url: `https://${name.split(" ")[0]?.toLowerCase() ?? id}.console.example`,
      api_key_secret: home ? SECRET.homeController : SECRET.cabinController,
      generation: random(`generation:${id}`, 16),
      trust_store: null,
      pin_sha256: random(`certificate:${id}`, 64),
      refresh_s: 300,
      max_age_s: 86_400,
      updatedAt: startedAt - 30 * DAY,
      firstRead: startedAt - 45 * SECOND,
      ...(name === "Annex" ? { refusedSince: startedAt - 30 * HOUR } : {}),
    });
    this.#tell(id, startedAt - DAY);
  }

  #seedNetwork(n: Network) {
    const at = this.#core.startedAt - 30 * DAY;
    if (n.profile) this.#addBinding(n, n.profile, false, at);
    for (const p of n.additional) this.#addBinding(n, p, true, at);
    const generation = this.controllers.get(n.edge)?.generation;
    if (n.destination !== "off" && generation) this.#approved.set(key(n.edge, n.id), { generation, policy: { network: n.id, destination: n.destination }, at });
  }

  #addBinding(n: Network, profile: string, additional: boolean, at: number) {
    this.bindings.push({
      id: this.bindingId(), edge: n.edge, generation: this.controllers.get(n.edge)?.generation ?? "", object: n.id,
      profile, additional, nameAtBind: n.name, createdAt: at, updatedAt: at,
    });
  }

  /** Assignments that no longer fit what UniFi has: a renamed and a deleted network, another controller, a deleted profile. */
  #seedRare() {
    const floor = (n: number) => this.#core.world.networks.find((x) => x.name.startsWith(`Floor ${n}`));
    const own = (n: number) => this.bindings.find((b) => b.object === floor(n)?.id && !b.additional);
    const [renamed, replaced, deleted, template] = [own(1), own(2), own(4), own(5)];
    if (renamed) renamed.nameAtBind = "Reception";
    if (replaced) replaced.generation = random("generation:earlier", 16);
    if (deleted) deleted.profile = "former-team";
    if (template) this.bindings.push({ ...template, id: this.bindingId(), object: uuid("network:old-lab"), nameAtBind: "Old lab" });
    const unconfirmed = floor(8);
    if (unconfirmed) this.#approved.delete(key(unconfirmed.edge, unconfirmed.id));
    // Two networks without a profile: on one the redirect can't be proven Picket's, and the other's gateway is offline.
    for (const [n, why] of [[11, "unproven"], [33, "remove_pending"]] as const) {
      const network = floor(n);
      if (network) this.#leave(network.edge, network.id, why, this.#core.startedAt - 4 * HOUR);
    }
  }

  #index() {
    this.#bound = groupBy(this.bindings, (b) => key(b.edge, b.object));
  }

  readonly bindingId = () => drawn("b", `binding:${this.#drawn++}`);

  network = (edge: string, id: string | undefined) => this.#networks.get(key(edge, id ?? ""));
  bindingsOf = (edge: string, network: string) => this.#bound.get(key(edge, network)) ?? [];

  /** The latest moment a gateway could have acted at. */
  #seenAt(edge: string): number {
    return this.#core.gatewayOnline(edge) ? this.#core.now() : (this.#core.lastSeen(edge) ?? -Infinity);
  }

  /** Whether the gateway has applied something that it was sent at that time. */
  reached = (edge: string, at: number) => at + APPLY_MS <= this.#seenAt(edge);

  /** When the last complete read of the controller ended; undefined before the first. */
  readAt(edge: string): number | undefined {
    const c = this.controllers.get(edge);
    if (c?.firstRead === undefined) return undefined;
    if (c.refusedSince !== undefined) return c.refusedSince;
    const every = c.refresh_s * SECOND;
    const turn = c.firstRead + Math.floor((this.#seenAt(edge) - c.firstRead) / every) * every;
    return Math.max(turn, c.extraRead ?? 0);
  }

  /** Until when what was read may give access. */
  leaseEnds(edge: string): number | undefined {
    const at = this.readAt(edge);
    return at === undefined ? undefined : at + (this.controllers.get(edge)?.max_age_s ?? 0) * SECOND;
  }

  /** The gateways whose controller was read, as the inventory lists have them: one of them, or all. */
  read(edge?: string): string[] {
    return [...this.controllers.keys()].filter((id) => (edge === undefined || id === edge) && this.readAt(id) !== undefined);
  }

  /** A recent complete read, as Core wants one before it writes to the controller. */
  refuseIfStale(edge: string) {
    const c = this.controllers.get(edge);
    const at = this.readAt(edge);
    if (!c || at === undefined || this.#core.now() - at >= 3 * c.refresh_s * SECOND) {
      throw new Refusal(409, "stale_read", "no recent complete read of the controller: wait for the next one");
    }
  }

  assignment = (edge: string) => this.#assignments.get(edge);
  appliedAssignment(edge: string): string | null {
    const a = this.#assignments.get(edge);
    if (!a) return null;
    return this.reached(edge, a.at) ? a.id : a.before;
  }

  #tell(edge: string, at: number) {
    const last = this.#assignments.get(edge);
    const n = (last?.n ?? 41) + 1;
    this.#assignments.set(edge, { n, id: hash(`assignment:${edge}:${n}`), before: last?.id ?? hash(`assignment:${edge}:41`), at });
  }

  /** What a gateway has to know of its clients changed: it applies that a little later. */
  changed(edge: string) {
    this.#index();
    if (!this.controllers.has(edge)) return;
    this.#tell(edge, this.#core.now());
    this.announce(edge);
  }

  /** Tells the pages now, and once the gateway has applied the change. */
  announce(edge: string) {
    const tell = () => {
      this.#core.emit({ type: "edge_status", data: { edge, event: "heartbeat" } });
    };
    tell();
    if (this.#core.gatewayOnline(edge)) this.#core.after(APPLY_MS + 10, tell);
  }

  stateOf(b: Binding): Schemas["BindingState"] {
    if (this.controllers.get(b.edge)?.generation !== b.generation) return "controller_changed";
    if (this.readAt(b.edge) === undefined) return "no_snapshot";
    const network = this.network(b.edge, b.object);
    if (!network) return "object_missing";
    if (network.disabled) return "object_disabled";
    const exists = (x: Binding) => (x.profile === NO_DEFAULT && !x.additional) || this.#core.config.profiles.has(x.profile);
    if (!exists(b)) return "profile_missing";
    const own = this.bindingsOf(b.edge, b.object).some((x) => !x.additional && x.generation === b.generation && exists(x));
    return b.additional && !own ? "needs_network_profile" : "active";
  }

  /** The profile that decides for a network, while it applies. */
  ownBinding = (edge: string, network: string) => this.bindingsOf(edge, network).find((b) => !b.additional && this.stateOf(b) === "active");

  accessOf(device: Device): Access {
    const { edge, profiles } = device;
    const ends = this.leaseEnds(edge);
    const assignment = this.#assignments.get(edge)?.id ?? null;
    const refuse = (refusal: string): Access => ({ profile: null, selected: null, refusal, assignment, named: [] });
    if (ends === undefined) return refuse("assignment_missing");
    if (ends <= this.#core.now()) return refuse("assignment_expired");
    if (device.pending) return refuse("pending_adoption");
    const bound = device.network && !device.equipment ? this.bindingsOf(edge, device.network).filter((b) => this.stateOf(b) === "active") : [];
    const network = bound.find((b) => !b.additional)?.profile;
    const ordinary = this.#ordinary(device, network);
    const inherited = profiles.length > 0 || !network ? [] : bound.map((b) => b.profile);
    const named = [...new Set([...inherited, ...profiles, ...device.allowed])].filter((id) => id !== NO_DEFAULT).sort((a, b) => a.localeCompare(b));
    return { ...ordinary, assignment, named };
  }

  #ordinary({ equipment, profiles }: Device, network: string | undefined): Pick<Access, "profile" | "selected" | "refusal"> {
    if (profiles.length > 1) return { profile: null, selected: null, refusal: equipment ? "tag_conflict" : "group_conflict" };
    let selected = "network_profile";
    if (profiles.length > 0) selected = equipment ? "device_tag" : "group_profile";
    const chosen = profiles[0] ?? network;
    if (chosen === NO_DEFAULT) return { profile: null, selected, refusal: "default_none" };
    if (chosen) return { profile: chosen, selected, refusal: null };
    return { profile: null, selected: null, refusal: equipment ? "device_untagged" : "network_unassigned" };
  }

  // ---- The policies for destinations ----

  approve(edge: string, generation: string, policy: PolicyDef) {
    if (isDefaultPolicy(policy)) this.#approved.delete(key(edge, policy.network));
    else this.#approved.set(key(edge, policy.network), { generation, policy, at: this.#core.now() });
  }

  approvedAt = (edge: string, network: string) => this.#approved.get(key(edge, network))?.at ?? 0;

  /** Why a saved policy doesn't apply now, if it doesn't. */
  suspended(edge: string, p: PolicyDef): string | null {
    if (isDefaultPolicy(p)) return null;
    const c = this.controllers.get(edge);
    if (!c) return "the edge has no UniFi controller: the policy is suspended";
    const a = this.#approved.get(key(edge, p.network));
    if (!a) return "not confirmed: confirm it (PUT unifi/network-policies) for it to apply";
    if (a.generation !== c.generation) return "confirmed under another controller: suspended until it is confirmed again";
    return samePolicy(a.policy, p) ? null : "changed since it was confirmed: suspended until it is confirmed again";
  }

  // ---- Changes ----

  #leave(edge: string, network: string, why: LeftRedirect["why"], at: number) {
    const seed = `${edge}:${network}:${at}`;
    this.left.push({ edge, network, generation: this.controllers.get(edge)?.generation ?? "", marker: random(`marker:${seed}`, 16), rule: uuid(`nat-rule:${seed}`), at, why });
  }

  /** A network lost its own profile: its gateway takes the redirect out of UniFi. */
  leaveRedirect(b: Binding) {
    this.#leave(b.edge, b.object, "remove_pending", this.#core.now());
    const left = this.left.at(-1);
    if (!this.#core.gatewayOnline(b.edge)) return;
    this.#core.after(2 * APPLY_MS, () => {
      this.left = this.left.filter((r) => r !== left);
      this.announce(b.edge);
    });
  }

  /** Another controller, or the same one with other settings. Another key or trust starts a new generation. */
  connect(edge: string, body: Schemas["ControllerBody"]): Controller {
    const core = this.#core;
    const now = core.now();
    const before = this.controllers.get(edge);
    const trust = { api_key_secret: body.api_key_secret, pin_sha256: body.pin_sha256 ?? null, trust_store: body.trust_store ?? null };
    const same = before?.api_key_secret === trust.api_key_secret && before.pin_sha256 === trust.pin_sha256 && before.trust_store === trust.trust_store;
    const next: Controller = {
      ...trust,
      edge,
      url: new URL(body.url).origin,
      generation: same ? before.generation : this.#newGeneration(edge),
      refresh_s: body.refresh_s ?? 300,
      max_age_s: body.max_age_s ?? 86_400,
      updatedAt: now,
      ...(same ? { firstRead: before.firstRead, extraRead: before.extraRead, refusedSince: before.refusedSince } : {}),
    };
    this.#start(next, !same);
    return next;
  }

  /** The API key in this secret changed: a controller that uses it may be another one now, and starts anew. */
  keyChanged(secret: string) {
    for (const c of [...this.controllers.values()].filter((x) => x.api_key_secret === secret)) {
      this.#start({ ...c, generation: this.#newGeneration(c.edge), updatedAt: this.#core.now(), firstRead: undefined, extraRead: undefined, refusedSince: undefined }, true);
    }
  }

  readonly #newGeneration = (edge: string) => random(`generation:${edge}:${this.#drawn++}`, 16);

  #start(c: Controller, anew: boolean) {
    this.controllers.set(c.edge, c);
    this.changed(c.edge);
    if (anew && this.#core.gatewayOnline(c.edge)) this.#core.after(APPLY_MS, () => this.#firstRead(c.edge, c.generation));
  }

  #firstRead(edge: string, generation: string) {
    // Its other settings may have been saved meanwhile.
    const c = this.controllers.get(edge);
    if (c?.generation !== generation) return;
    c.firstRead = this.#core.now();
    const gateway = this.#core.world.gateways.find((g) => g.id === edge);
    if (gateway && !gateway.controller) this.#discover(gateway);
    for (const ended of ["edge_unifi_controller:unauthorized", "edge_unifi_assignment:expired"]) this.#core.areas.alerts.clear(ended.replace(":", `:${edge}:`));
    this.changed(edge);
  }

  /** The first read of a gateway's own controller lists the gateway and its network. */
  #discover(gateway: Gateway) {
    gateway.controller = true;
    const { world } = this.#core;
    const network: Network = {
      id: uuid(`network:${gateway.id}`), edge: gateway.id, name: `${gateway.name} LAN`, vlan: null, purpose: "corporate",
      subnet: "198.51.100.1/25", ipv6: false, additional: [], destination: "off",
    };
    world.networks.push(network);
    this.#networks.set(key(gateway.id, network.id), network);
    world.devices.push({
      id: gateway.device, mac: mac(4, seedOf(gateway.id) % 65_536), name: gateway.name, hostname: "gateway",
      edge: gateway.id, address: "198.51.100.1", more: [], equipment: "Gateway", profiles: [], allowed: [], active: true, seenAgo: 0,
      interest: "infrastructure", busy: 2,
    });
  }

  /** The gateway was deleted: what it left in UniFi can only be removed there. */
  forget(edge: string) {
    const gone = this.bindings.filter((b) => b.edge === edge);
    for (const b of gone) if (!b.additional && this.stateOf(b) === "active") this.#leave(edge, b.object, "unproven", this.#core.now());
    for (const r of this.left) if (r.edge === edge) r.why = "unproven";
    this.bindings = this.bindings.filter((b) => b.edge !== edge);
    this.controllers.delete(edge);
    this.#assignments.delete(edge);
    this.#index();
  }

  /** The groups and tags of a deleted profile go with it. */
  forgetProfile(profile: string) {
    const touched = new Set(this.bindings.filter((b) => b.profile === profile).map((b) => b.edge));
    for (const d of this.#core.world.devices) {
      if (!d.profiles.includes(profile) && !d.allowed.includes(profile)) continue;
      d.profiles = d.profiles.filter((p) => p !== profile);
      d.allowed = d.allowed.filter((p) => p !== profile);
      touched.add(d.edge);
    }
    for (const edge of touched) this.changed(edge);
  }

  controllerView(c: Controller): Schemas["ControllerView"] {
    return {
      edge: c.edge, url: c.url, api_key_secret: c.api_key_secret, generation: c.generation, trust_store: c.trust_store, pin_sha256: c.pin_sha256,
      refresh_s: c.refresh_s, max_age_s: c.max_age_s, updated_at: iso(c.updatedAt), api_key_set: this.#core.areas.system.hasSecret(c.api_key_secret),
    };
  }

  bindingView(b: Binding): Schemas["BindingView"] {
    const name = this.readAt(b.edge) === undefined ? null : (this.network(b.edge, b.object)?.name ?? null);
    return {
      id: b.id, edge: b.edge, object: b.object, profile: b.profile, additional: b.additional, name, name_at_bind: b.nameAtBind,
      renamed: name !== null && name !== b.nameAtBind, state: this.stateOf(b), created_at: iso(b.createdAt), updated_at: iso(b.updatedAt),
    };
  }
}

/** When a device was last seen by its controller. */
export function seenBy(core: Core, d: Device): number {
  const gateway = core.lastSeen(d.edge) ?? core.startedAt;
  return d.active ? gateway - MINUTE / 2 : Math.min(gateway, core.startedAt - d.seenAgo);
}
