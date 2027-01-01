// Temporary allows: what devices and people were let through to for a time, the requests for them, and their revokes.
import type { Core } from "../../core";
import { blockId, drawn, EDGE_CABIN, EDGE_HOME, random } from "../../ids";
import { pageOf } from "../../paging";
import { found, Refusal, type Call, type Schemas } from "../../routes";
import { DAY, HOUR, iso, MINUTE, rangeOf, rangeUsed, SECOND } from "../../time";
import { DEVICE, PROFILE, type Device } from "../../world";
import { idOf } from "../traffic/record";
import { macOf } from "../traffic/search";
import { allowEligibility } from "./eligibility";

interface Allow {
  id: string;
  edge: string;
  device: Device;
  kind: "dns" | "ip";
  target: string;
  subdomains: boolean;
  profile: string | null;
  created: number;
  expires: number;
  /** When a person asked to end it, and when the gateway did. */
  revokeAsked?: number;
  revoked?: number;
}

interface Grant {
  id: string;
  edge: string;
  record: string;
  device: Device;
  address: string;
  target: string;
  subdomains: boolean;
  profile: string | null;
  asked: number;
  expires: number;
  reported?: number;
  refusal?: string;
  alert?: number;
}

/** How long a connected gateway takes to make an allow or to end one. */
const GATEWAY_MS = 4 * SECOND;
const SHORTEST_S = 60;
const MANY = 130;

/** The sample's allows: when each was made, for how long, and when it was revoked. */
const SEEDS = [
  { mac: DEVICE.tablet, target: "videos.tv.example", profile: PROFILE.kids, ago: 25 * MINUTE, lasts: HOUR },
  { mac: DEVICE.kidsConsole, target: "chat.social.example", profile: PROFILE.kids, ago: 8 * MINUTE, lasts: HOUR },
  { mac: DEVICE.workstation, target: "telemetry.vendor.example", profile: PROFILE.work, ago: 12 * MINUTE, lasts: HOUR },
  { mac: DEVICE.build, target: "203.0.113.180", profile: null, ago: 11 * MINUTE, lasts: HOUR },
  { mac: DEVICE.tablet, target: "videos.tv.example", profile: PROFILE.kids, ago: 5 * HOUR, lasts: HOUR, revokedAfter: 30 * MINUTE },
  { mac: DEVICE.workstation, target: "203.0.113.190", profile: null, ago: 9 * HOUR, lasts: HOUR },
  { mac: DEVICE.kidsConsole, target: "videos.tv.example", profile: PROFILE.kids, ago: 22 * HOUR, lasts: HOUR },
] as const;
const REFUSED = { ago: 12 * MINUTE, code: "bypass_off", reason: "The profile doesn't apply to the device now, or no longer permits temporary allows. The device may be on another network, or the gateway's UniFi data out of date. Ask again once the device is back." };

const isAddress = (target: string) => /^[\d.]+$|:/.test(target);

export class Allows {
  readonly #core: Core;
  /** Newest first. */
  readonly #allows: Allow[] = [];
  readonly #grants: Grant[] = [];
  #count = 0;

  constructor(core: Core) {
    this.#core = core;
    const { startedAt, world } = core;
    const seed = (device: Device | undefined, target: string, more: { ago: number; lasts: number; profile: string | null; revokedAfter?: number }) => {
      if (!device) return;
      const created = startedAt - more.ago;
      const revoked = more.revokedAfter === undefined ? {} : { revokeAsked: created + more.revokedAfter, revoked: created + more.revokedAfter + GATEWAY_MS };
      this.#allows.push({
        id: drawn("a", `allow:${device.mac}:${more.ago}`), edge: device.edge, device, kind: isAddress(target) ? "ip" : "dns", target, subdomains: false,
        profile: more.profile, created, expires: created + more.lasts, ...revoked,
      });
    };
    for (const s of SEEDS) seed(world.devices.find((d) => d.mac === s.mac), s.target, s);
    // As the gateway last reported it. A revoke waits until it is back.
    seed(world.devices.find((d) => d.edge === EDGE_CABIN && !d.equipment), "203.0.113.177", { ago: 4 * HOUR, lasts: 8 * HOUR, profile: null });
    if (core.sample === "full") {
      const clients = world.devices.filter((d) => d.edge === EDGE_HOME && d.network !== undefined);
      for (let n = 1; n <= MANY; n++) {
        seed(clients[(n * 7) % clients.length], n % 3 ? "metrics.shop.example" : `203.0.113.${180 + (n % 20)}`, { ago: DAY + n * 25 * MINUTE, lasts: HOUR, profile: n % 3 ? PROFILE.default : null, ...(n % 5 ? {} : { revokedAfter: 20 * MINUTE }) });
      }
    }
    this.#allows.sort((a, b) => b.created - a.created);
  }

  /** The allow in force for a name that a device asks for. */
  allowFor(device: Device, name: string, at: number): string | undefined {
    return this.#allows.find((a) =>
      a.kind === "dns" && a.device === device && (name === a.target || (a.subdomains && name.endsWith(`.${a.target}`))) &&
      at >= a.created && at < Math.min(a.expires, a.revoked ?? Infinity))?.id;
  }

  /** The query of a request that the gateway refused, for its alert. */
  seedRefusal(raise: (grant: { id: string; record: string; device: Device; address: string; target: string; profile: string | null; at: number } & typeof REFUSED) => number) {
    const at = this.#core.startedAt - REFUSED.ago;
    const q = this.#core.areas.traffic.log.logged(at - 2 * DAY, at).findLast((r) => r.decision === "block" && r.rule && r.device?.mac === DEVICE.guestLaptop);
    if (!q?.device) return;
    const grant = { id: `g-${random("grant:refused", 12)}`, record: idOf(q), device: q.device, address: q.address, target: q.name, profile: q.access.profile };
    const alert = raise({ ...grant, ...REFUSED, at });
    this.#grants.push({ ...grant, edge: q.edge, subdomains: false, asked: at - GATEWAY_MS, expires: at + HOUR, reported: at, refusal: REFUSED.code, alert });
  }

  // ---- What the pages read ----

  #stateOf(a: Allow): { state: Schemas["AllowState"]; ended: number | null } {
    const now = this.#core.now();
    if (a.revoked !== undefined) return { state: "revoked", ended: null };
    if (now < a.expires || (a.revokeAsked !== undefined && !this.#core.gatewayOnline(a.edge))) return { state: "active", ended: null };
    // Only a connected gateway reports that it ended one.
    return { state: this.#core.gatewayOnline(a.edge) ? "ended" : "expired", ended: a.expires };
  }

  views(): Schemas["TempAllowView"][] {
    const time = (at: number | undefined) => (at === undefined ? null : iso(at));
    return this.#allows.map((a) => {
      const { state, ended } = this.#stateOf(a);
      return {
        allow_id: a.id, edge: a.edge, device: a.device.mac, device_id: a.device.id, source_addr: a.device.address, kind: a.kind, target: a.target, subdomains: a.kind === "dns" ? a.subdomains : null,
        profile: a.profile, created_at: iso(a.created), expires_at: iso(a.expires), ended_at: ended === null ? null : iso(ended), state,
        revoke_requested_at: time(a.revokeAsked), revoke_acked_at: time(a.revoked), revoke_pending: a.revokeAsked !== undefined && a.revoked === undefined,
      };
    });
  }

  #grantView(g: Grant): Schemas["AllowGrant"] {
    const allow = this.#allows.find((a) => a.id === g.id);
    return {
      id: g.id, edge: g.edge, record: g.record, block_id: blockId(g.target), device: g.device.mac, device_id: g.device.id, source_addr: g.address, target: g.target, subdomains: g.subdomains, profile: g.profile,
      requested_at: iso(g.asked), expires_at: iso(g.expires), reported_at: g.reported === undefined ? null : iso(g.reported), refusal: g.refusal ?? null, alert_id: g.alert ?? null,
      state: this.#grantState(g, allow), allow_state: allow ? this.#allowState(allow) : null, allow_expires_at: allow ? iso(allow.expires) : null,
    };
  }

  #grantState(g: Grant, allow: Allow | undefined): Schemas["GrantState"] {
    if (g.refusal) return "refused";
    if (allow?.revoked !== undefined) return "revoked";
    if (allow) return "made";
    return this.#core.now() < g.expires ? "requested" : "expired";
  }

  #allowState(a: Allow): Schemas["GrantAllowState"] {
    return a.revokeAsked !== undefined && a.revoked === undefined ? "revoke_pending" : this.#stateOf(a).state;
  }

  grants(): Schemas["AllowGrant"][] {
    return this.#grants.map((g) => this.#grantView(g));
  }

  // ---- Changes ----

  #tell(edge: string, more: Partial<Schemas["TempAllowEvent"]>) {
    const data = { edges: [edge], edges_truncated: false, expired: 0, grants: 0, ingested: 0, revoke_acked: 0, revoke_requested: 0, ...more };
    this.#core.emit({ type: "temp_allow", data });
  }

  ask(edge: string, { record, duration_s, subdomains = false }: Schemas["GrantBody"]): Schemas["GrantAnswer"] {
    const core = this.#core;
    if (duration_s < SHORTEST_S) throw new Refusal(422, "invalid", `duration_s: at least ${SHORTEST_S} seconds`);
    const q = found(core.areas.traffic.query(record), "record (it may be past the query log's retention)");
    if (q.edge !== edge) throw new Refusal(422, "invalid", `record: a record of edge "${q.edge}", not of "${edge}"`);
    const { eligible, reason, max_duration_s } = allowEligibility(core, q);
    if (!eligible || !q.device) throw new Refusal(q.decision === "block" ? 403 : 409, q.decision === "block" ? "forbidden" : "not_a_block", reason ?? "");
    if (duration_s > (max_duration_s ?? 0)) throw new Refusal(409, "too_long", `duration_s: at most ${max_duration_s ?? 0} seconds (profile "${q.access.profile ?? ""}" temporary_allows.max_duration)`);
    const live = this.#grants.find((g) => g.record === record && ["requested", "made"].includes(this.#grantView(g).state) && this.#grantView(g).allow_state !== "ended");
    if (live) return { created: false, grant: this.#grantView(live) };
    const now = core.now();
    const grant: Grant = {
      id: drawn("g", `grant:${record}:${this.#count++}`), edge, record, device: q.device, address: q.address, target: q.name, subdomains, profile: q.access.profile,
      asked: now, expires: now + duration_s * SECOND,
    };
    this.#grants.unshift(grant);
    this.#tell(edge, { grants: 1 });
    if (core.gatewayOnline(edge)) core.after(GATEWAY_MS, () => this.#made(grant));
    return { created: true, grant: this.#grantView(grant) };
  }

  #made(g: Grant) {
    const now = this.#core.now();
    g.reported = now;
    this.#allows.unshift({ id: g.id, edge: g.edge, device: g.device, kind: "dns", target: g.target, subdomains: g.subdomains, profile: g.profile, created: now, expires: g.expires });
    this.#tell(g.edge, { grants: 1, ingested: 1 });
  }

  revoke(edge: string, id: string): Schemas["RequestMade"] {
    const core = this.#core;
    const allow = found(this.#allows.find((a) => a.edge === edge && a.id === id), "temporary allow");
    if (this.#stateOf(allow).state !== "active") throw new Refusal(409, "conflict", "the allow has ended");
    if (allow.revokeAsked === undefined) {
      allow.revokeAsked = core.now();
      this.#tell(edge, { revoke_requested: 1 });
      if (core.gatewayOnline(edge)) {
        core.after(GATEWAY_MS, () => {
          allow.revoked = core.now();
          this.#tell(edge, { revoke_acked: 1 });
        });
      }
    }
    return { request_id: random(`revoke:${id}`, 16) };
  }
}

export function tempAllows(core: Core, { query, now }: Call<"GET /temp-allows">): Schemas["RangedPage4"] {
  const range = query.from ? rangeOf(query, now, core.startedAt - core.areas.system.installedMs()) : undefined;
  const mac = query.device ? macOf(core, "device", query.device) : undefined;
  const inRange = (a: Schemas["TempAllowView"]) => {
    const end = a.revoke_acked_at ?? a.ended_at ?? a.expires_at;
    return !range || (Date.parse(a.created_at ?? "") < range.to && Date.parse(end ?? "") >= range.from);
  };
  const { state = "all" } = query;
  const items = core.areas.alerts.allows.views().filter((a) =>
    (!query.edge || query.edge === "all" || a.edge === query.edge) && (!mac || a.device === mac) && (state === "all" || (a.state === "active") === (state === "active")) && inRange(a));
  return { ...pageOf(items, query, (a) => a.allow_id), range: range ? rangeUsed(range) : null };
}

export function allowGrants(core: Core, { query }: Call<"GET /allow-grants">): Schemas["AllowGrantPage"] {
  // A refused request comes with its alert.
  core.areas.alerts.store.sync();
  const items = core.areas.alerts.allows.grants().filter((g) =>
    (!query.edge || g.edge === query.edge) && (!query.record || g.record === query.record) && (!query.state || g.state === query.state));
  return pageOf(items, query, (g) => g.id);
}
