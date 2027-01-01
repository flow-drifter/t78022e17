// The query log and everything counted from it. Queries are made from the clock: the same hour always holds the same
// queries, so a link to one opens in a new tab too, and new ones arrive while the page is open.
import type { LogRecord } from "../../src/api/types";
import type { Core } from "../core";
import { found, Refusal, type Routes } from "../routes";
import { HOUR } from "../time";
import { detailOf } from "./traffic/detail";
import { coreDiagnostics, exportCore, exportGateway, gatewayDiagnostics, sources } from "./traffic/diagnostics";
import { metrics } from "./traffic/metrics";
import { QueryLog, type Query } from "./traffic/queries";
import { queues } from "./traffic/queues";
import { isCached, parseId, recordOf } from "./traffic/record";
import { coverage } from "./traffic/retention";
import { devices, exportLogs, protection, reach, search, totals, trialResults } from "./traffic/search";

export interface TrafficArea {
  /** The queries kept in `[from, to)`, newest first. */
  records: (from: number, to: number) => LogRecord[];
  record: (id: string) => LogRecord | undefined;
  /** The query that a record is of, with what the log doesn't show. Cheaper than `records` for counting. */
  query: (id: string) => Query | undefined;
  log: QueryLog;
  /** How many queries a gateway sent to a server of these groups since a moment, and how many of them failed. */
  askedUpstream: (edge: string, upstream: string, groups: readonly string[], since: number) => { queries: number; errors: number };
}

export function createTraffic(core: Core): TrafficArea {
  const log = new QueryLog(core);
  const query = (id: string) => {
    const place = parseId(id);
    return place && log.logged(place.hour, place.hour + HOUR).find((q) => q.seq === place.seq && q.edge === place.edge);
  };
  return {
    log,
    query,
    askedUpstream(edge, upstream, groups, since) {
      const sent = log.between(since, core.now()).filter((q) => q.edge === edge && q.answerer?.upstream === upstream && groups.includes(q.answerer.group) && !isCached(q));
      return { queries: sent.length, errors: sent.filter((q) => q.failed === "timeout").length };
    },
    records: (from, to) => log.logged(from, to).reverse().map((q) => recordOf(core, q)),
    record(id) {
      const q = query(id);
      return q && recordOf(core, q);
    },
  };
}

export const trafficRoutes = {
  "GET /coverage": coverage,
  "GET /devices": devices,
  "GET /devices/{id}/protection": protection,
  "GET /diagnostics/core": coreDiagnostics,
  "GET /diagnostics/core/export": exportCore,
  "GET /diagnostics/edges/{id}": gatewayDiagnostics,
  "GET /diagnostics/edges/{id}/export": exportGateway,
  "GET /diagnostics/sources": sources,
  "GET /logs": search,
  "GET /logs/export": exportLogs,
  "GET /logs/totals": totals,
  "GET /logs/{id}": (core, { path }) => {
    if (!parseId(path.id)) throw new Refusal(400, "bad_request", "id: a record id from the log search");
    return detailOf(core, found(core.areas.traffic.query(path.id), "log record"));
  },
  "GET /metrics": metrics,
  "GET /profiles/{id}/reach": reach,
  "GET /queues": queues,
  "GET /trial-results": trialResults,
} satisfies Partial<Routes>;
