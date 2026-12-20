import type { components } from "@/api/schema";
import type { Chart, JobsView } from "@/api/types";
import { label, QUEUE_DROP, QUEUE_STATE, QUEUE_WAIT, term } from "@/lib/terms";
import type { AlertSummaryRef } from "./catalogue";
import type { StepInterval } from "./metrics";

export type QueueRow = components["schemas"]["QueueRow"];
export type WaitingReason = components["schemas"]["WaitingReason"];

export interface QueueDepthPoint {
  time: number;
  end: number;
  light: number | null;
  heavy: number | null;
  total: number | null;
}

export interface QueueDepthHistory {
  points: QueueDepthPoint[];
  peak: number | null;
  peakLight: number | null;
  peakHeavy: number | null;
  completeCount: number;
  totalCount: number;
  stale: boolean;
  incomplete: boolean;
}

export type QueueHealthTone = "ok" | "warning" | "critical";

export interface QueueHealthRow {
  id: string;
  name: string;
  lane: string;
  state: QueueRow["status"]["state"];
  waitingReason: WaitingReason | null;
  statusLabel: string;
  /** What to check for the waiting reason, when its term has one. */
  statusHelp: string | null;
  ready: number;
  delayed: number;
  inFlight: number;
  oldestReadyS: number | null;
  sampledAt: string | null;
  droppedTotal: number;
  droppedByReason: [reason: string, label: string, count: number][];
  droppedUnavailable: boolean;
  needsIntervention: boolean;
  interventionReasons: string[];
  tone: QueueHealthTone;
  alerts: AlertSummaryRef[];
}

export interface BackgroundQueuesSummary {
  activeNow: number;
  lightWaiting: number;
  lightInFlight: number;
  heavyWaiting: number;
  heavyRunning: boolean;
  rows: QueueHealthRow[];
  attentionRows: QueueHealthRow[];
  relatedAlerts: AlertSummaryRef[];
  droppedTotal: number;
  droppedByReason: [reason: string, label: string, count: number][];
  droppedUnavailable: boolean;
  tone: QueueHealthTone;
}

const IMMEDIATE_INTERVENTION_WAIT_REASONS = new Set<WaitingReason>([
  "clock_unsynchronised",
  "invalid_credentials",
]);
const GATE_WARNING_WAIT_REASONS = new Set<WaitingReason>(["circuit_open", "upstream_unreachable"]);

/** Alert kinds raised for sustained background queue or worker issues. */
export const QUEUE_RELATED_ALERT_KINDS: Record<string, readonly string[]> = {
  dnssec: ["dnssec_unavailable"],
  crosscheck: ["crosscheck_paused"],
  lookup: ["lookup_provider_down", "lookup_provider_auth_failed", "lookup_self_test_failed"],
  feed_check: ["feed_down", "feed_provider_down", "sqs_queue_down"],
  feed_ingest: ["feed_down", "feed_provider_down"],
  feed_reingest: ["feed_down", "feed_provider_down"],
  bundle_build: ["bundle_build_failed", "bundle_over_budget"],
  attribution: ["attribution_unavailable", "attribution_mismatch"],
};

const ALL_QUEUE_ALERT_KINDS = new Set(Object.values(QUEUE_RELATED_ALERT_KINDS).flat());

/**
 * Extracts historical light and heavy lane queue depths from `queue_depth` series.
 * Only `light` and `heavy` lanes are combined so individual sub-queues are never double counted.
 * Missing samples on either lane leave a `null` gap on the combined total.
 */
export function buildQueueDepthHistory(
  chart: Pick<Chart, "series">,
  intervals: readonly StepInterval[],
): QueueDepthHistory {
  const byLane = (queue: "light" | "heavy") =>
    new Map(
      chart.series
        .find((s) => s.name === "queue_depth" && s.labels.queue === queue)
        ?.points.map(([ts, v]) => [ts, v !== null && Number.isFinite(v) ? v : null] as const),
    );
  const lightMap = byLane("light");
  const heavyMap = byLane("heavy");

  let peak: number | null = null;
  let peakLight: number | null = null;
  let peakHeavy: number | null = null;
  let completeCount = 0;

  const points: QueueDepthPoint[] = intervals.map(({ time, end }) => {
    const ts = time / 1000;
    const light = lightMap.get(ts) ?? null;
    const heavy = heavyMap.get(ts) ?? null;
    const total = light === null || heavy === null ? null : light + heavy;
    if (light !== null) peakLight = peakLight === null ? light : Math.max(peakLight, light);
    if (heavy !== null) peakHeavy = peakHeavy === null ? heavy : Math.max(peakHeavy, heavy);
    if (total !== null) {
      completeCount += 1;
      peak = peak === null ? total : Math.max(peak, total);
    }
    return { time, end, light, heavy, total };
  });

  const last = points.at(-1);
  return {
    points,
    peak,
    peakLight,
    peakHeavy,
    completeCount,
    totalCount: points.length,
    stale: points.length > 0 && last?.total === null,
    incomplete: completeCount < points.length,
  };
}

/**
 * Summarises background queue health, intervention conditions, windowed drops, and linked
 * open alerts from `GET /api/ui/v1/queues` + `GET /api/ui/v1/jobs`.
 * Intentionally excludes individual retry counts, next-retry timestamps, and internal job timings.
 */
export function summarizeBackgroundQueues(
  queues: readonly QueueRow[] | undefined,
  jobs: Pick<JobsView, "light_depth" | "heavy_depth" | "heavy_running"> | null | undefined,
  alerts: readonly AlertSummaryRef[] | undefined,
): BackgroundQueuesSummary {
  const openQueueAlerts = (alerts ?? []).filter(
    (a) => a.state === "open" && ALL_QUEUE_ALERT_KINDS.has(a.kind),
  );

  const dropTotals = new Map<string, number>();
  let droppedUnavailable = false;
  let maxTone: QueueHealthTone = "ok";

  const promote = (next: QueueHealthTone) => {
    if (next === "critical" || (next === "warning" && maxTone === "ok")) maxTone = next;
  };

  const rows: QueueHealthRow[] = (queues ?? []).map((row) => {
    const waitingReason = row.status.waiting_reason ?? null;
    const statusLabel = waitingReason
      ? label(QUEUE_WAIT, waitingReason)
      : label(QUEUE_STATE, row.status.state);
    const statusHelp = waitingReason ? (term(QUEUE_WAIT, waitingReason).help ?? null) : null;

    const droppedByReason: [string, string, number][] = Object.entries(row.dropped.by_reason)
      .filter(([, count]) => count > 0)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([reason, count]) => [reason, label(QUEUE_DROP, reason), count]);
    const droppedTotal = droppedByReason.reduce((sum, [, , count]) => sum + count, 0);
    const rowDropUnavailable = row.dropped.unavailable === true;
    if (rowDropUnavailable) droppedUnavailable = true;

    // HeavyLane::submit records `full` drops on both `heavy` and the specific heavy kind;
    // skip the per-kind `full` mirror when aggregating across queues so it is counted once.
    for (const [reason, , count] of droppedByReason) {
      if (row.lane === "heavy" && row.id !== "heavy" && reason === "full") continue;
      dropTotals.set(reason, (dropTotals.get(reason) ?? 0) + count);
    }

    const kinds = QUEUE_RELATED_ALERT_KINDS[row.id];
    const rowAlerts = kinds ? openQueueAlerts.filter((a) => kinds.includes(a.kind)) : [];

    // Transient wait reasons (retry_backoff, rate_limited, provider_busy, lane_full, scheduled,
    // disabled, not_configured) stay informational, and gated states with Core-delayed alerts
    // (circuit_open, upstream_unreachable) surface as warning status until Core raises the
    // sustained alert. Immediate intervention is reserved for unavailable counts, unsynchronised
    // clock, invalid credentials, exhausted retries (`attempts`), and open alerts.
    const interventionReasons: string[] = [];
    if (row.status.state === "unavailable") {
      interventionReasons.push("Queue counts unavailable");
    }
    if (waitingReason && IMMEDIATE_INTERVENTION_WAIT_REASONS.has(waitingReason)) {
      interventionReasons.push(statusLabel);
    }
    const exhaustedRetries = row.dropped.by_reason.attempts ?? 0;
    if (exhaustedRetries > 0) {
      interventionReasons.push(`${exhaustedRetries} dropped after retries`);
    }

    let tone: QueueHealthTone = "ok";
    if (
      row.status.state === "unavailable" ||
      (waitingReason !== null && IMMEDIATE_INTERVENTION_WAIT_REASONS.has(waitingReason)) ||
      rowAlerts.some((a) => a.severity === "critical")
    ) {
      tone = "critical";
    } else if (
      (waitingReason !== null && GATE_WARNING_WAIT_REASONS.has(waitingReason)) ||
      exhaustedRetries > 0 ||
      droppedTotal > 0 ||
      rowDropUnavailable ||
      rowAlerts.length > 0
    ) {
      tone = "warning";
    }
    promote(tone);

    return {
      id: row.id,
      name: row.name,
      lane: row.lane,
      state: row.status.state,
      waitingReason,
      statusLabel,
      statusHelp,
      ready: row.ready,
      delayed: row.delayed,
      inFlight: row.in_flight,
      oldestReadyS: row.oldest_ready_s ?? null,
      sampledAt: row.sampled_at ?? null,
      droppedTotal,
      droppedByReason,
      droppedUnavailable: rowDropUnavailable,
      needsIntervention: interventionReasons.length > 0 || rowAlerts.length > 0,
      interventionReasons,
      tone,
      alerts: rowAlerts,
    };
  });

  if (openQueueAlerts.some((a) => a.severity === "critical")) promote("critical");
  else if (openQueueAlerts.length > 0) promote("warning");

  const lightRow = rows.find((r) => r.id === "light");
  const heavyRow = rows.find((r) => r.id === "heavy");
  // Both lanes define active depth consistently as waiting + running (`ready + delayed + in_flight`),
  // matching `queue_depth{queue=light|heavy}` and `/jobs` (`light_depth` + `heavy_depth` + running).
  const lightWaiting = lightRow ? lightRow.ready + lightRow.delayed : 0;
  const lightInFlight = lightRow ? lightRow.inFlight : (jobs?.light_depth ?? 0);
  const heavyWaiting = heavyRow ? heavyRow.ready + heavyRow.delayed : (jobs?.heavy_depth ?? 0);
  const heavyRunning = heavyRow ? heavyRow.inFlight > 0 : Boolean(jobs?.heavy_running);
  const lightActive = lightRow ? lightWaiting + lightInFlight : (jobs?.light_depth ?? 0);
  const heavyInFlight = heavyRow ? heavyRow.inFlight : Number(heavyRunning);
  const heavyActive = heavyWaiting + heavyInFlight;

  const droppedByReason = [...dropTotals.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([reason, count]): [string, string, number] => [reason, label(QUEUE_DROP, reason), count]);
  const droppedTotal = droppedByReason.reduce((sum, [, , count]) => sum + count, 0);

  return {
    activeNow: lightActive + heavyActive,
    lightWaiting,
    lightInFlight,
    heavyWaiting,
    heavyRunning,
    rows,
    attentionRows: rows.filter((r) => r.needsIntervention),
    relatedAlerts: openQueueAlerts,
    droppedTotal,
    droppedByReason,
    droppedUnavailable,
    tone: maxTone,
  };
}
