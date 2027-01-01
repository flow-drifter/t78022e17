// Core's background queues. They are nearly empty: the sample's builds and checks take seconds.
import type { Core } from "../../core";
import type { Call, Schemas } from "../../routes";
import { iso, MINUTE, rangeOf, SECOND } from "../../time";
import { metricsFrom } from "./retention";

type Row = Schemas["QueueRow"];

const LIGHT: readonly (readonly [id: string, name: string, ready: number])[] = [
  ["light", "Light lane", 2], ["crosscheck", "Cross-check", 0], ["dnssec", "DNSSEC validation", 6], ["lookup", "Async lookups", 0],
  ["feed_check", "Feed checks", 0], ["attribution", "Log analysis", 14], ["retro_match", "Retro-match", 0],
];
/** Core lists each heavy kind, also while none of it waits (apps/picket-core/src/queues/registry.rs). */
const HEAVY: readonly (readonly [id: string, name: string])[] = [
  ["bundle_build", "Bundle builds and compaction"], ["feed_store_maintenance", "Feed store maintenance"], ["feed_rebuild", "Feed store rebuilds"],
  ["retention", "Retention"], ["feed_ingest", "Feed ingest"], ["feed_reingest", "Feed re-ingest"], ["feed_replay", "Feed parser replays"],
  ["feed_confirm", "Feed confirmations"], ["feed_regate", "Feed gate checks"], ["feed_accept", "Accepted feed runs"], ["feed_expire", "Feed expiry"],
  ["feed_import", "Feed imports"], ["feed_purge", "Feed purges"], ["browser_list", "Browser list builds"], ["tier_dry_run", "Tier dry runs"],
  ["cold_share", "Cold share checks"], ["warnings_recheck", "Warning checks"], ["warnings_resolve", "Warning resolution"],
  ["verdict_base", "Verdict set bases"], ["verdict_delta", "Verdict set deltas"],
];
/** Core samples the depth of these instead of counting them for each request. */
const SAMPLED = new Set(["attribution", "retro_match"]);
/** The full sample shows a Core that has much to do. */
const WAITING_IN_FULL: Record<string, number> = { bundle_build: 80, feed_ingest: 40 };

const row = (id: string, name: string, lane: string, more: Partial<Row>): Omit<Row, "dropped"> => ({
  id, name, lane, ready: 0, delayed: 0, in_flight: 0, oldest_ready_s: null, sampled_at: null, status: { state: "idle", waiting_reason: null }, ...more,
});

/** What the queues hold now. */
export function queueRows(core: Core): Omit<Row, "dropped">[] {
  const now = core.now();
  const empty = core.sample === "new";
  const light = LIGHT.map(([id, name, usual]) => {
    const ready = empty ? 0 : usual;
    return row(id, name, "light", {
      ready, oldest_ready_s: ready ? 2 : null, sampled_at: SAMPLED.has(id) ? iso(now - (now % (30 * SECOND))) : null,
      status: { state: ready ? "ready" : "idle", waiting_reason: null },
    });
  });
  const heavy = HEAVY.map(([id, name]) => {
    const building = id === "bundle_build" ? core.rollout.building.size : 0;
    // One job runs at a time. In the full sample it is an ingest.
    const in_flight = core.sample === "full" ? Number(id === "feed_ingest") : Math.min(1, building);
    const ready = core.sample === "full" ? (WAITING_IN_FULL[id] ?? 0) + building : building - in_flight;
    const waiting = ready > 0 ? "ready" : "idle";
    return row(id, name, "heavy", { ready, in_flight, oldest_ready_s: ready > 0 ? 2 * ready : null, status: { state: in_flight ? "running" : waiting, waiting_reason: null } });
  });
  const sum = (of: (r: Omit<Row, "dropped">) => number) => heavy.reduce((n, r) => n + of(r), 0);
  const [ready, in_flight] = [sum((r) => r.ready), sum((r) => r.in_flight)];
  const busy = ready > 0 ? "ready" : "idle";
  const lane = row("heavy", "Heavy lane", "heavy", {
    ready, in_flight, oldest_ready_s: ready > 0 ? Math.max(...heavy.map((r) => r.oldest_ready_s ?? 0)) : null,
    status: { state: in_flight ? "running" : busy, waiting_reason: null },
  });
  return [...light.slice(0, 1), lane, ...light.slice(1), ...heavy];
}

export function queues(core: Core, { query, now }: Call<"GET /queues">): Row[] {
  const range = rangeOf(query, now, metricsFrom(core));
  const window_s = Math.round((range.to - range.from) / SECOND);
  // The analysis fell behind for a moment when Core came back and the gateways sent what they had kept.
  const late = core.outages.some((o) => o.to < range.to && o.to + 5 * MINUTE > range.from);
  const dropped = (id: string): Record<string, number> => (late && id === "attribution" ? { full: 12 } : {});
  return queueRows(core).map((r) => ({ ...r, dropped: { window_s, by_reason: dropped(r.id) } }));
}
