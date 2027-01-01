// The gateways' UniFi controllers: `GET unifi/status` and the saves of a connection.
import type { Core } from "../../core";
import { random } from "../../ids";
import { Refusal, type Schemas } from "../../routes";
import { iso, SECOND } from "../../time";
import { troubleOf } from "./trouble";

const wrong = (message: string) => new Refusal(422, "invalid", message);
const revisionOf = (c: Schemas["ControllerView"]) => `${c.generation}@${c.updated_at}`;

function siteStatus(core: Core, edge: string): Schemas["SiteStatus"] {
  const unifi = core.areas.network.unifi;
  const at = unifi.readAt(edge);
  if (at === undefined) return { freshness: "missing", clients_left_out: 0, id: null, name: null, desc: null, read_id: null, observed_at: null, age_s: null, expires_at: null };
  const ends = unifi.leaseEnds(edge) ?? at;
  const late = core.now() - at >= 3 * (unifi.controllers.get(edge)?.refresh_s ?? 0) * SECOND;
  const fresh = late ? "stale" : "fresh";
  return {
    id: random(`site:${edge}`, 24), name: "default", desc: core.config.edges.get(edge)?.name ?? null, read_id: random(`read:${edge}:${at}`, 16),
    observed_at: iso(at), age_s: Math.round((core.now() - at) / SECOND), expires_at: iso(ends), freshness: ends <= core.now() ? "expired" : fresh,
    clients_left_out: troubleOf(core, edge).clientsLeftOut ?? 0,
  };
}

function reads(core: Core, edge: string, at: number): Pick<Schemas["EdgeStatus"], "last_read" | "last_complete_read"> {
  const view = (ended: number): Schemas["ReadView"] => ({
    edge, read_id: random(`read:${edge}:${ended}`, 16), complete: true, started_at: iso(ended - 800), observed_at: iso(ended), received_at: iso(ended + 200), version: "10.0.162",
    capabilities: { groups: true, tags: true, port_history: core.sample !== "full", nat: true, adoption: true }, error: null,
  });
  const complete = view(at);
  if (core.areas.network.unifi.controllers.get(edge)?.refusedSince === undefined) return { last_read: complete, last_complete_read: complete };
  const failed = view(core.now() - 40 * SECOND);
  return { last_read: { ...failed, complete: false, error: { code: "unauthorized", detail: "the controller answered 401 to the API key" } }, last_complete_read: complete };
}

function assignmentState(core: Core, edge: string): Schemas["AssignmentState"] {
  const unifi = core.areas.network.unifi;
  const ends = unifi.leaseEnds(edge);
  if (ends === undefined) return "missing";
  if (ends <= core.now()) return "expired";
  return unifi.appliedAssignment(edge) === unifi.assignment(edge)?.id && !troubleOf(core, edge).waiting ? "active" : "pending";
}

/** Every gateway with a controller. */
export function unifiStatus(core: Core): Schemas["StatusView"] {
  const unifi = core.areas.network.unifi;
  return {
    edges: [...unifi.controllers.values()].map((c): Schemas["EdgeStatus"] => {
      const at = unifi.readAt(c.edge);
      const site = siteStatus(core, c.edge);
      const told = at === undefined ? undefined : unifi.assignment(c.edge);
      return {
        edge: c.edge,
        name: core.config.edges.get(c.edge)?.name ?? c.edge,
        controller: unifi.controllerView(c),
        ...(at === undefined ? { last_read: null, last_complete_read: null } : reads(core, c.edge, at)),
        ready: site.freshness === "fresh",
        site,
        assignment: told?.id ?? null,
        applied: unifi.appliedAssignment(c.edge),
        applied_at: told ? iso(told.at) : null,
        state: assignmentState(core, c.edge),
        lease_observed_at: site.observed_at ?? null,
        lease_expires_at: site.expires_at ?? null,
        waiting: troubleOf(core, c.edge).waiting ?? null,
      };
    }),
  };
}

function checkUrl(url: string) {
  const parsed = URL.canParse(url) ? new URL(url) : undefined;
  const plain = parsed?.protocol === "https:" && !parsed.username && !parsed.password && !parsed.search && !parsed.hash && parsed.pathname === "/";
  if (!plain) throw wrong("url: https://<host>[:port], without a path, credentials or query");
}

export function saveController(core: Core, edge: string, body: Schemas["ControllerBody"], revision: string | undefined): Schemas["ControllerView"] {
  const unifi = core.areas.network.unifi;
  if (!core.config.edges.has(edge)) throw wrong(`edge: no edge "${edge}"`);
  const before = unifi.controllers.get(edge);
  if (revision !== undefined && revision !== (before ? revisionOf(unifi.controllerView(before)) : "new")) {
    throw new Refusal(409, "controller_changed", "The controller settings changed. Reload before saving.");
  }
  checkUrl(body.url);
  if (!core.areas.system.hasSecret(body.api_key_secret)) throw wrong(`api_key_secret: no secret "${body.api_key_secret}" (set it with PUT secrets/{name} first)`);
  if (body.pin_sha256 && body.trust_store) throw wrong("pin_sha256: either a pin or a trust store, not both");
  if (body.trust_store && !core.config["trust-stores"].has(body.trust_store)) throw wrong(`trust_store: no trust store "${body.trust_store}"`);
  if (body.pin_sha256 && !/^[0-9a-f]{64}$/.test(body.pin_sha256)) throw wrong("pin_sha256: 64 lowercase hex digits");
  const refresh = body.refresh_s ?? 300;
  if (refresh < 60 || refresh > 3600) throw wrong("refresh_s: 60 to 3600");
  const age = body.max_age_s ?? 86_400;
  if (age < 900 || age > 604_800 || age < 2 * refresh) throw wrong("max_age_s: 900 to 604800, and at least twice refresh_s");
  return unifi.controllerView(unifi.connect(edge, body));
}
