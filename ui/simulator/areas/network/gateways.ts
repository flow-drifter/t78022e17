// The gateways as Core registers them: their settings, the keys that wait for approval, and the requests they are sent.
import type { EdgeDef } from "../../../src/api/types";
import { RELEASE, type Core } from "../../core";
import { entityRoutes } from "../../entities";
import { drawn, EDGE_OFFICE, fingerprint, random, uuid } from "../../ids";
import { pageOf } from "../../paging";
import { found, invalid, Refusal, type Routes, type Schemas } from "../../routes";
import { DAY, iso, MINUTE, SECOND } from "../../time";
import type { Gateway } from "../../world";
import { summary } from "./gateway-status";

const KEY = /^SHA256:[A-Za-z0-9+/]{43}=?$/;
const RESERVED = new Set(["pending", "all", "each", "new"]);
/** How soon a gateway connects after its key was approved, and runs a request. */
const CONNECT_MS = 3 * SECOND;
const REQUEST_MS = 2_500;

interface Pending {
  key: string;
  name: string | null;
  address: string;
  since: number;
}

interface Request {
  id: string;
  kind: "flush_dns" | "flush_lookups";
  provider: string | null;
  at: number;
  applied: boolean;
}

export class Gateways {
  readonly #core: Core;
  #pending: Pending[] = [];
  readonly #requests = new Map<string, Request[]>();

  constructor(core: Core) {
    this.#core = core;
    for (const g of core.world.gateways) this.#seed(g);
    if (core.sample === "new") return;
    const { startedAt } = core;
    const waits = (name: string | null, address: string, ago: number) =>
      this.#pending.push({ key: fingerprint(`pending:${name ?? address}`), name, address, since: startedAt - ago });
    waits("Workshop", "198.51.100.77", 40 * MINUTE);
    const [home] = core.world.gateways;
    if (home) this.#requests.set(home.id, [{ id: random("request:flush", 16), kind: "flush_dns", provider: null, at: startedAt - 2 * DAY, applied: true }]);
    if (core.sample !== "full") return;
    waits(null, "203.0.113.180", 3 * DAY);
    waits("gateway-of-the-upstairs-annex-with-a-long-descriptive-name", "2001:db8:77::1", 9 * DAY);
    // Registered by hand, and never heard from.
    core.config.edges.save({ id: "gw-7d40c1e9", name: "Boathouse", key: fingerprint("gateway:boathouse"), created_at: iso(startedAt - 4 * DAY) });
    const offline = core.world.gateways.find((g) => g.offlineFor !== undefined);
    if (offline) this.#requests.set(offline.id, [{ id: random("request:waiting", 16), kind: "flush_dns", provider: null, at: startedAt - 90 * MINUTE, applied: false }]);
  }

  #seed(g: Gateway) {
    const { config, world, startedAt } = this.#core;
    const policies = world.networks.filter((n) => n.edge === g.id && n.destination !== "off").map((n) => ({ network: n.id, destination: n.destination }));
    const home = g === world.gateways[0];
    config.edges.save({
      id: g.id, name: g.name, key: fingerprint(`gateway:${g.id}`), created_at: iso(startedAt - 38 * DAY),
      ...(policies.length > 0 ? { unifi: { networks: policies } } : {}),
      ...(home ? { name_reader: true, cache: { size_mib: 16 }, logging: { query_waterfall: true } } : {}),
    });
  }

  /** The keys that wait for a person, the last seen first. */
  pending(): Schemas["PendingEdge"][] {
    // Each tries again every minute.
    const seen = this.#core.now() - ((this.#core.now() - this.#core.startedAt) % MINUTE) - 5 * SECOND;
    return this.#pending.map((p, i) => ({
      key: p.key, key_path: pathOf(p.key), claimed_name: p.name, addr: p.address, first_seen: iso(p.since), last_seen: iso(seen - i * SECOND),
    }));
  }

  dismiss(path: string): string {
    const { key } = found(this.#pending.find((p) => pathOf(p.key) === path), "pending edge with that key");
    this.#pending = this.#pending.filter((p) => p.key !== key);
    return key;
  }

  /** The gateway with this key was let in: if it has been trying to connect, it does so now. */
  admit(edge: string, key: string | undefined, isNew: boolean) {
    const core = this.#core;
    const waiting = this.#pending.find((p) => p.key === key);
    if (!waiting) return;
    this.#pending = this.#pending.filter((p) => p !== waiting);
    if (!isNew) return;
    core.after(CONNECT_MS, () => {
      const def = core.config.edges.get(edge);
      if (!def) return;
      core.world.gateways.push({ id: edge, name: def.name ?? edge, device: uuid(`device:${edge}`), version: RELEASE, controller: false, connectedAt: core.now() });
      core.rollout.begin(edge, core.now());
      core.emit({ type: "edge_status", data: { edge, event: "hello" } });
    });
  }

  requests(edge: string): Schemas["RequestView"][] {
    return (this.#requests.get(edge) ?? []).map((r) => ({
      kind: r.kind, request_id: r.id, provider: r.provider, requested_at: iso(r.at), pending: !r.applied, state: r.applied ? "applied" : "pending",
      retired_at: null, retired_reason: null, version: null,
    }));
  }

  flush(edge: string, provider: string | null): Schemas["RequestMade"] {
    const core = this.#core;
    found(core.config.edges.get(edge), "edge");
    if (provider !== null) {
      found(core.config["lookup-providers"].get(provider), "lookup provider");
      const used = core.config.profiles.list().some((p) => p.lookup_providers?.some((a) => a.provider === provider && a.timing !== "after_answer"));
      if (!used) {
        throw new Refusal(409, "not_on_edge", `lookup provider "${provider}" doesn't run on this edge: no profile uses it for lookups while answering, so the edge keeps no cache of it to flush`);
      }
    }
    const kind = provider === null ? "flush_dns" as const : "flush_lookups" as const;
    const request: Request = { id: random(`request:${edge}:${kind}:${core.now()}`, 16), kind, provider, at: core.now(), applied: false };
    const others = (this.#requests.get(edge) ?? []).filter((r) => r.kind !== kind || r.provider !== provider);
    this.#requests.set(edge, [request, ...others]);
    if (provider !== null) core.areas.dns.lookups.flushOnEdge(edge, provider, request.id);
    if (core.gatewayOnline(edge)) {
      core.after(REQUEST_MS, () => {
        request.applied = true;
        core.emit({ type: "edge_status", data: { edge, event: "heartbeat" } });
      });
    }
    return { request_id: request.id };
  }

  forget(edge: string) {
    const core = this.#core;
    this.#requests.delete(edge);
    // It stops asking, and what it asked before stays in the logs.
    const gateway = core.world.gateways.find((g) => g.id === edge);
    if (gateway && gateway.offlineFor === undefined) gateway.offlineFor = core.startedAt - core.now();
  }
}

/** A key as its address has it: the hash in base64url. */
const pathOf = (key: string) => key.replace(/^SHA256:/, "").replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const normalized = (key: string | undefined) => key?.trim().split("=", 1)[0] ?? "";

/** Core sets how long a gateway keeps its log, whatever the gateway's own settings say. */
function withRetention<T extends Pick<EdgeDef, "logging">>(core: Core, def: T): T {
  return { ...def, logging: { ...def.logging, retention_h: Math.max(1, Math.ceil(core.areas.system.shortTermMs() / (60 * MINUTE))) } };
}

function shown(core: Core, def: EdgeDef): Schemas["EdgeView"] {
  const gateway = core.world.gateways.find((g) => g.id === def.id);
  const known = gateway && core.world.devices.some((d) => d.id === gateway.device);
  // Office's controller was removed, and its gateway's id was kept.
  return { ...withRetention(core, def), status: summary(core, def.id ?? ""), gateway_id: known || def.id === EDGE_OFFICE ? (gateway?.device ?? null) : null };
}

function checked(core: Core, next: EdgeDef, before: EdgeDef | undefined): EdgeDef {
  const id = next.id ?? "";
  const refuse = (field: string, code: string, message: string) => invalid("edge", id, field, message, code);
  if (!before && RESERVED.has(id)) throw refuse("id", "reserved_id", `"${id}" is a path of the API's own`);
  const key = normalized(next.key ?? before?.key);
  if (!KEY.test(key)) throw refuse("key", "bad_key", "the key is its fingerprint: SHA256: and 43 characters (picket-edge key)");
  const other = core.config.edges.list().find((e) => e.id !== id && normalized(e.key) === key);
  if (other) throw refuse("key", "duplicate_key", `edge "${other.name ?? other.id ?? ""}" has the same key`);
  return { ...next, key, created_at: before?.created_at ?? iso(core.now()) };
}

const entity = entityRoutes("edges", {
  check: checked,
  shown,
  saved: (core, next, before) => {
    core.areas.network.gateways.admit(next.id ?? "", next.key, before === undefined);
    return undefined;
  },
  deleted: (core, gone) => {
    const { gateways, unifi, writes } = core.areas.network;
    const id = gone.id ?? "";
    unifi.forget(id);
    writes.forget(id);
    gateways.forget(id);
    return undefined;
  },
});

/** Core's view of a gateway's settings, with the log retention it sends. */
function view(core: Core, resolved: Schemas["View"]): Schemas["View"] {
  const logging = (def: unknown) => (def && typeof def === "object" ? withRetention(core, def) : def);
  return { ...resolved, stored: logging(resolved.stored), effective: logging(resolved.effective) };
}

const newId = (core: Core) => drawn("gw", `gateway:${core.now()}:${core.config.edges.ids().length}`, 8);

export const gatewayRoutes = {
  "GET /edges": entity["GET /edges"],
  "PUT /edges/{id}": entity["PUT /edges/{id}"],
  "DELETE /edges/{id}": entity["DELETE /edges/{id}"],
  "POST /edges": (core, call) => entity["POST /edges"](core, { ...call, body: { ...call.body, id: call.body.id ?? newId(core) } }),
  "GET /edges/{id}/resolved": (core, { path }) => view(core, found(core.config.edges.view(path.id), "edge")),
  "POST /edge-drafts/resolve": (core, { body }) => view(core, core.config.edges.draft(body)),
  "GET /edges/pending": (core, { query }) => pageOf(core.areas.network.gateways.pending(), query, (p) => p.key),
  "DELETE /edges/pending/{fp}": (core, { path }) => {
    core.areas.network.gateways.dismiss(path.fp);
    return undefined;
  },
  "POST /edges/pending/{fp}/approve": (core, call) => {
    const { key } = found(core.areas.network.gateways.pending().find((p) => p.key_path === call.path.fp), "pending edge with that key");
    return entity["POST /edges"](core, { path: undefined, query: undefined, now: call.now, body: { id: newId(core), name: call.body.name, key } });
  },
  "POST /edges/{id}/flush": (core, { path, body }) => core.areas.network.gateways.flush(path.id, body.provider ?? null),
} satisfies Partial<Routes>;
