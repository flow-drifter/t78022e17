// Gateways, UniFi and its networks, clients and devices, and who gets which profile.
import type { Core } from "../core";
import type { Routes, Schemas } from "../routes";
import type { Device } from "../world";
import { saveBindings } from "./network/assignments";
import { saveController, unifiStatus } from "./network/controllers";
import { gatewayStatus } from "./network/gateway-status";
import { gatewayRoutes, Gateways } from "./network/gateways";
import { clients, devices, knownDevices, networks, profileUsage } from "./network/inventory";
import { dismissRedirect, policyRows, savePolicy } from "./network/policies";
import { profileRoutes, Trials } from "./network/profiles";
import { conditionsOf, type Condition } from "./network/trouble";
import { Unifi } from "./network/unifi";
import { Writes } from "./network/writes";

/** What a client or device gets on its gateway now, and why. */
export interface Access {
  profile: string | null;
  selected: string | null;
  refusal: string | null;
  assignment: string | null;
  /** The profiles it may name over DoH and DoT. */
  named: string[];
}

export interface NetworkArea {
  accessOf: (device: Device) => Access;
  /** What the connections to UniFi controllers use: a secret, and a trust store if one is set. */
  controllers: () => { edge: string; secret: string; trustStore: string | null }[];
  /** The value of a secret changed, which may be a controller's API key. */
  keyChanged: (secret: string) => void;
  /** What a gateway reports is wrong now. Each raises an alert `edge_<kind>`. */
  conditions: (edge: string) => Condition[];
  /** The gateway keys that wait for approval. */
  pending: () => Schemas["PendingEdge"][];
  /** The state behind this area's routes. */
  readonly trials: Trials;
  readonly unifi: Unifi;
  readonly gateways: Gateways;
  readonly writes: Writes;
}

export function createNetwork(core: Core): NetworkArea {
  const trials = new Trials(core);
  const gateways = new Gateways(core);
  const unifi = new Unifi(core);
  // A gateway applies a bundle's new version soon after Core has built it.
  core.listen((event) => {
    if (event.type === "bundle_version") for (const edge of core.config.edges.ids()) unifi.announce(edge);
  });
  return {
    trials,
    gateways,
    unifi,
    writes: new Writes(core, unifi),
    accessOf: (device) => unifi.accessOf(device),
    controllers: () => [...unifi.controllers.values()].map((c) => ({ edge: c.edge, secret: c.api_key_secret, trustStore: c.trust_store ?? null })),
    keyChanged: (secret) => {
      unifi.keyChanged(secret);
    },
    conditions: (edge) => conditionsOf(core, edge),
    pending: () => gateways.pending(),
  };
}

export const networkRoutes = {
  ...gatewayRoutes,
  ...profileRoutes,
  "GET /edges/{id}/status": (core, { path }) => gatewayStatus(core, path.id),
  "GET /unifi/status": (core) => unifiStatus(core),
  "GET /unifi/controllers": ({ areas }) => [...areas.network.unifi.controllers.values()].map((c) => areas.network.unifi.controllerView(c)),
  "PUT /unifi/controllers/{edge}": (core, { path, query, body }) => saveController(core, path.edge, body, query.revision),
  "GET /unifi/networks": (core, { query }) => networks(core, query.edge),
  "GET /unifi/clients": (core, { query }) => clients(core, query.edge),
  "GET /unifi/devices": (core, { query }) => devices(core, query.edge),
  "GET /unifi/known-devices": (core) => knownDevices(core),
  "GET /unifi/profile-usage": (core, { query }) => profileUsage(core, query.profile),
  "GET /unifi/bindings": ({ areas }, { query }) =>
    areas.network.unifi.bindings.filter((b) => query.edge === undefined || b.edge === query.edge).map((b) => areas.network.unifi.bindingView(b)),
  "POST /unifi/bindings": (core, { body }) => saveBindings(core, body),
  "GET /unifi/network-policies": (core, { query }) => policyRows(core, query.edge),
  "PUT /unifi/network-policies": (core, { body }) => savePolicy(core, body),
  "DELETE /unifi/network-policies/cleanup/{marker}": (core, { path }) => dismissRedirect(core, path.marker),
  "GET /unifi/writes": (core, { query }) => core.areas.network.writes.list(query.edge),
  "POST /unifi/writes": (core, { body }) => core.areas.network.writes.request(body),
} satisfies Partial<Routes>;
