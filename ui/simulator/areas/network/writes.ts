// The changes Picket makes in UniFi: a name, or the groups and tags that give a client or device its profiles. The
// gateway sends each to its controller, which accepts it, and a later read shows it.
import type { Core } from "../../core";
import { drawn, mac, random, uuid } from "../../ids";
import { Refusal, type Schemas } from "../../routes";
import { DAY, HOUR, iso, MINUTE } from "../../time";
import { DEVICE, PROFILE, type Device } from "../../world";
import { hasGroups } from "./inventory";
import { NO_DEFAULT, type Unifi } from "./unifi";

type Op = Schemas["WriteOp"];
type Request = Schemas["WriteRequest"];
interface Write {
  id: string;
  edge: string;
  generation: string;
  op: Op;
  at: number;
  state: Schemas["WriteViewState"];
  reportedAt?: number;
  /** When the read that shows it ended. */
  verifiedAt?: number;
  error?: Schemas["ControllerError"];
  created?: string;
}

const ACCEPTED_MS = 1_200;
const VERIFIED_MS = 3_000;
const EXPIRES_MS = 15 * MINUTE;
const LISTED = 200;

const conflict = (code: string, message: string) => new Refusal(409, code, message);
const wrong = (message: string) => new Refusal(422, "invalid", message);
const sorted = (ids: readonly string[]) => [...ids].sort((a, b) => a.localeCompare(b));

export class Writes {
  readonly #core: Core;
  /** Newest first. */
  #all: Write[] = [];
  readonly #removed = new Set<string>();

  constructor(core: Core, unifi: Unifi) {
    this.#core = core;
    const [home] = unifi.controllers.values();
    if (home) this.#seed(home.edge, home.generation);
  }

  #seed(edge: string, generation: string) {
    const { startedAt, sample } = this.#core;
    const add = (ago: number, op: Op, more: Partial<Write> = {}) => {
      const at = startedAt - ago;
      const state = more.state ?? "verified";
      const done = state === "verified" ? { reportedAt: at + ACCEPTED_MS, verifiedAt: at + VERIFIED_MS } : {};
      this.#all.push({ id: drawn("w", `write:${this.#all.length}`), edge, generation, op, at, state, ...done, ...more });
    };
    const profiles = (device: string, profile: string): Op => ({ set_profiles: { kind: "client_group", mac: device, profile, allowed: [] } });
    add(2 * HOUR, profiles(DEVICE.workstation, PROFILE.work));
    add(26 * HOUR, { rename_client: { mac: DEVICE.tv, name: "Living room TV" } });
    add(3 * DAY, profiles(DEVICE.build, PROFILE.guests), { state: "failed", reportedAt: startedAt - 3 * DAY + 900, error: { code: "timeout", detail: "the controller didn't answer within 10 s" } });
    add(4 * DAY, profiles(DEVICE.kidsConsole, PROFILE.kids));
    if (sample !== "full") return;
    add(5 * DAY, { rename_device: { mac: DEVICE.accessPoint, name: "Hall" } }, { state: "expired" });
    add(6 * DAY, { create_group: { kind: "client_group", name: "Picket:Default:work" } }, { created: uuid("group:created") });
    add(6 * DAY, { merge_groups: { kind: "device_tag", name: "Picket:Default:default", keep: uuid("group:kept"), from: uuid("group:merged") } });
    add(7 * DAY, { delete_group: { kind: "client_group", name: "Picket:Default:old", id: uuid("group:old") } });
    for (let n = 1; n <= 210; n++) add(8 * DAY + n * HOUR, { rename_client: { mac: mac(2, n + 1), name: `Workstation ${String(n + 1).padStart(3, "0")}` } });
  }

  list(edge: string | undefined): Schemas["WriteView"][] {
    return this.#all.filter((w) => edge === undefined || w.edge === edge).slice(0, LISTED).map((w) => this.#view(w));
  }

  readonly #device = (edge: string, address: string): Device | undefined => this.#core.world.devices.find((d) => d.edge === edge && d.mac === address);

  /** Whether UniFi still has what the change made. */
  #shows(edge: string, op: Op): boolean {
    if ("rename_client" in op) return this.#device(edge, op.rename_client.mac)?.name === op.rename_client.name;
    if ("rename_device" in op) return this.#device(edge, op.rename_device.mac)?.name === op.rename_device.name;
    if (!("set_profiles" in op)) return true;
    const d = this.#device(edge, op.set_profiles.mac);
    const { profile, allowed = [] } = op.set_profiles;
    return d?.profiles.join() === (profile ?? "") && sorted(d.allowed).join() === sorted(allowed).join();
  }

  #view(w: Write): Schemas["WriteView"] {
    const unifi = this.#core.areas.network.unifi;
    const told = unifi.assignment(w.edge);
    const active = w.state === "verified" && unifi.appliedAssignment(w.edge) === told?.id && this.#shows(w.edge, w.op);
    const waiting = w.state === "requested" && this.#core.now() - w.at >= EXPIRES_MS;
    return {
      id: w.id, edge: w.edge, generation: w.generation, op: w.op, requested_at: iso(w.at), state: waiting ? "expired" : w.state, error: w.error ?? null, created: w.created ?? null,
      reported_at: w.reportedAt === undefined ? null : iso(w.reportedAt),
      verified_at: w.verifiedAt === undefined ? null : iso(w.verifiedAt),
      verified_read: w.verifiedAt === undefined ? null : random(`read:${w.edge}:${w.verifiedAt}`, 16),
      activation: [{ edge: w.edge, active }],
    };
  }

  request({ edge, generation, op }: Schemas["WriteBody"]): Schemas["WriteView"] {
    const core = this.#core;
    const unifi = core.areas.network.unifi;
    if (!core.config.edges.has(edge)) throw wrong(`edge: no edge "${edge}"`);
    const controller = unifi.controllers.get(edge);
    if (!controller) throw conflict("no_controller", `edge "${edge}" has no UniFi controller`);
    if (controller.generation !== generation) throw conflict("controller_changed", "The controller changed. Reload the inventory before requesting a write.");
    unifi.refuseIfStale(edge);
    const now = core.now();
    const write: Write = { id: drawn("w", `write:${now}:${this.#all.length}`), edge, generation, op: this.#checked(edge, op), at: now, state: "requested" };
    this.#all.unshift(write);
    core.after(ACCEPTED_MS, () => {
      Object.assign(write, { state: "accepted", reportedAt: core.now() });
      core.emit({ type: "edge_status", data: { edge, event: "heartbeat" } });
    });
    core.after(VERIFIED_MS, () => this.#settle(write));
    return this.#view(write);
  }

  #checked(edge: string, op: Request): Op {
    if ("remove_member" in op) {
      const { mac: member } = op.remove_member;
      if (this.#device(edge, member) || this.#removed.has(member)) throw conflict("membership_changed", "the client has a record again, or it left the group: nothing is left to remove");
      return op;
    }
    if ("set_profiles" in op) return this.#checkedProfiles(edge, op.set_profiles);
    const rename = "rename_client" in op ? op.rename_client : op.rename_device;
    const d = this.#device(edge, rename.mac);
    if (!d) throw wrong(`op.mac: Picket lists no client "${rename.mac}" of the site`);
    if (new TextEncoder().encode(rename.name).length > 128) throw wrong("op.name: at most 128 bytes, no control characters");
    return op;
  }

  #checkedProfiles(edge: string, { mac: address, profile = null, allowed = [] }: Extract<Request, { set_profiles: unknown }>["set_profiles"]): Op {
    const core = this.#core;
    const d = this.#device(edge, address);
    if (!d) throw wrong(`op.mac: Picket lists no client or device "${address}" of the site`);
    const missing = [...(profile && profile !== NO_DEFAULT ? [profile] : []), ...allowed].find((p) => !core.config.profiles.has(p));
    if (missing !== undefined) throw wrong(`op: no profile "${missing}"`);
    const late = [...(profile ? [profile] : []), ...allowed].find((p) => !hasGroups(core, p));
    if (late !== undefined) throw conflict("not_ready", `"Picket:Default:${late}" isn't in UniFi yet: Picket is creating it, try again shortly`);
    const others = sorted([...new Set(allowed)].filter((p) => p !== profile));
    return { set_profiles: { kind: d.equipment ? "device_tag" : "client_group", mac: address, profile, allowed: others } };
  }

  /** A read shows the change, and the gateway applies what it means a little later. */
  #settle(w: Write) {
    const core = this.#core;
    const unifi = core.areas.network.unifi;
    const now = core.now();
    Object.assign(w, { state: "verified", verifiedAt: now });
    this.#apply(w.edge, w.op);
    const controller = unifi.controllers.get(w.edge);
    if (controller) controller.extraRead = now;
    unifi.changed(w.edge);
  }

  #apply(edge: string, op: Op) {
    if ("remove_member" in op) this.#removeMember(op.remove_member.mac);
    else if ("rename_client" in op || "rename_device" in op) {
      const { mac: address, name } = "rename_client" in op ? op.rename_client : op.rename_device;
      const d = this.#device(edge, address);
      if (d) d.name = name || d.hostname;
    } else if ("set_profiles" in op) this.#setProfiles(edge, op.set_profiles);
  }

  #setProfiles(edge: string, { mac: address, profile, allowed }: Extract<Op, { set_profiles: unknown }>["set_profiles"]) {
    const d = this.#device(edge, address);
    if (!d) return;
    const conflicted = d.profiles.length > 1;
    d.profiles = profile ? [profile] : [];
    d.allowed = allowed ?? [];
    if (conflicted) this.#core.areas.alerts.clear(`edge_unifi_assignment_conflict:${edge}:${d.equipment ? "tag" : "group"}:${d.mac}`);
  }

  #removeMember(member: string) {
    this.#removed.add(member);
    const { alerts } = this.#core.areas;
    for (const a of alerts.all()) {
      const named = JSON.stringify(a.details).includes(member);
      if (a.kind === "unifi_member_without_client" && a.state === "open" && named) alerts.clear(a.dedupe_key);
    }
  }

  forget(edge: string) {
    this.#all = this.#all.filter((w) => w.edge !== edge);
  }
}
