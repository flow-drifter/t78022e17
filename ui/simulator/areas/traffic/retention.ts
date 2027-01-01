// How far back Core has data of each kind.
import { parseCoreDuration } from "../../../src/lib/duration";
import type { Core } from "../../core";
import type { Schemas } from "../../routes";
import { iso, SECOND } from "../../time";

const installedAt = (core: Core) => core.startedAt - core.areas.system.installedMs();

/** The oldest moment that there are metrics of: Core keeps them as long as its query log. */
export const metricsFrom = (core: Core) => core.areas.traffic.log.keptFrom();

export function coverage(core: Core): Schemas["Coverage"] {
  const { traffic, alerts, system } = core.areas;
  const short = system.shortTermMs() / SECOND;
  const gateways = core.world.gateways.length > 0;
  const oldestAlert = alerts.all().map((a) => a.first_seen).sort((a, b) => a.localeCompare(b))[0];
  const oldestResult = alerts.dnssecResults().at(-1)?.at;
  return {
    query_logs: { retained_from: gateways ? iso(traffic.log.keptFrom()) : null, retention_s: short, sample_s: null },
    logs_began: iso(installedAt(core)),
    metrics: { retained_from: iso(metricsFrom(core)), retention_s: short, sample_s: 30 },
    alerts: { retained_from: oldestAlert ?? null, retention_s: parseCoreDuration(core.settings.retention?.long_term ?? "") ?? null, sample_s: null },
    dnssec_results: { retained_from: oldestResult ?? null, retention_s: short, sample_s: null },
  };
}
