// The whole simulated Core: its state and its routes.
import { alertsRoutes, createAlerts } from "./areas/alerts";
import { createDns, dnsRoutes } from "./areas/dns";
import { createLists, listsRoutes } from "./areas/lists";
import { createNetwork, networkRoutes } from "./areas/network";
import { createSystem, systemRoutes } from "./areas/system";
import { createTraffic, trafficRoutes } from "./areas/traffic";
import { Core, type Areas, type CoreOptions } from "./core";
import type { RouteName, Routes } from "./routes";

/** What the console never calls. `GET /events` is the socket, and a device's picture the console draws itself. */
export const UNANSWERED = [
  "DELETE /alerts",
  "POST /alerts/resolve",
  "GET /config-changes",
  "GET /devices/{id}",
  "GET /dnssec/queue",
  "GET /dnssec/results/{id}",
  "GET /edges/{id}",
  "GET /edges/{id}/config",
  "DELETE /edges/{id}/sensor-token",
  "POST /edges/{id}/sensor-token",
  "POST /edges/{id}/update",
  "GET /events",
  "POST /feed-providers-add-url",
  "GET /feed-providers-review",
  "GET /feed-providers/{id}/activity",
  "GET /feed-providers/{id}/backtest",
  "POST /feed-providers/{id}/files",
  "GET /feed-summaries",
  "GET /feeds/{id}/checks",
  "GET /feeds/{id}/policy-drops",
  "GET /feeds/{id}/schedule",
  "GET /jobs",
  "GET /openapi.json",
  "POST /preview",
  "GET /profiles/{id}/lookup-scopes",
  "GET /query-summary",
  "GET /queues/{id}",
  "GET /rollout",
  "GET /top",
  "GET /unifi/controllers/{edge}",
  "GET /unifi/icons/{hash}",
] as const satisfies readonly RouteName[];

/** Every other operation of Core has an answer: a missing one fails the type check. */
export const routes: Omit<Routes, (typeof UNANSWERED)[number]> = {
  ...networkRoutes,
  ...listsRoutes,
  ...dnsRoutes,
  ...trafficRoutes,
  ...alertsRoutes,
  ...systemRoutes,
};

export function createCore(options: CoreOptions): Core {
  const core = new Core(options);
  const areas: Partial<Areas> = {};
  Object.defineProperty(core, "areas", { value: areas });
  // Each reads only areas before it while it is made, and any of them later.
  areas.system = createSystem(core);
  areas.dns = createDns(core);
  areas.lists = createLists(core);
  areas.network = createNetwork(core);
  areas.alerts = createAlerts(core);
  areas.traffic = createTraffic(core);
  for (const edge of core.config.edges.ids()) core.rollout.begin(edge, core.startedAt - 50 * 60_000);
  return core;
}
