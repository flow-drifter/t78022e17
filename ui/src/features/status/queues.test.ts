import { describe, expect, it } from "vitest";
import { buildQueueDepthHistory, summarizeBackgroundQueues, type QueueRow } from "./queues";

function row(overrides: Partial<QueueRow> & Pick<QueueRow, "id" | "name" | "lane">): QueueRow {
  return {
    ready: 0,
    delayed: 0,
    in_flight: 0,
    oldest_ready_s: null,
    status: { state: "idle", waiting_reason: null },
    dropped: { window_s: 86_400, by_reason: {} },
    ...overrides,
  };
}

describe("buildQueueDepthHistory", () => {
  it("tracks historical light and heavy lane depths separately without double-counting sub-queues and marks missing samples as gaps", () => {
    const t0 = 1_700_000_000;
    const t1 = t0 + 300;
    const t2 = t0 + 600;
    const intervals = [
      { time: t0 * 1000, end: t1 * 1000 },
      { time: t1 * 1000, end: t2 * 1000 },
      { time: t2 * 1000, end: (t2 + 300) * 1000 },
    ];
    const history = buildQueueDepthHistory(
      {
        series: [
          { name: "queue_depth", labels: { queue: "light" }, edge: null, points: [[t0, 4], [t1, 6], [t2, 2]] },
          { name: "queue_depth", labels: { queue: "heavy" }, edge: null, points: [[t0, 1], [t1, null], [t2, 3]] },
          // Sub-queues must not be added to the lane total.
          { name: "queue_depth", labels: { queue: "dnssec" }, edge: null, points: [[t0, 99], [t1, 99], [t2, 99]] },
        ],
      },
      intervals,
    );

    expect(history.points).toEqual([
      { time: t0 * 1000, end: t1 * 1000, light: 4, heavy: 1, total: 5 },
      { time: t1 * 1000, end: t2 * 1000, light: 6, heavy: null, total: null },
      { time: t2 * 1000, end: (t2 + 300) * 1000, light: 2, heavy: 3, total: 5 },
    ]);
    expect(history.peak).toBe(5);
    expect(history.peakLight).toBe(6);
    expect(history.peakHeavy).toBe(3);
    expect(history.incomplete).toBe(true);
    expect(history.stale).toBe(false);
  });

  it("flags stale history when the latest interval is missing", () => {
    const t0 = 1_700_000_000;
    const t1 = t0 + 300;
    const history = buildQueueDepthHistory(
      {
        series: [
          { name: "queue_depth", labels: { queue: "light" }, edge: null, points: [[t0, 2], [t1, null]] },
          { name: "queue_depth", labels: { queue: "heavy" }, edge: null, points: [[t0, 1], [t1, null]] },
        ],
      },
      [
        { time: t0 * 1000, end: t1 * 1000 },
        { time: t1 * 1000, end: (t1 + 300) * 1000 },
      ],
    );
    expect(history.stale).toBe(true);
    expect(history.completeCount).toBe(1);
  });
});

describe("summarizeBackgroundQueues", () => {
  it("surfaces health indicators, retries requiring intervention, drops, and related open alerts without exposing individual retries or timings", () => {
    const queues: QueueRow[] = [
      row({ id: "light", name: "Light lane", lane: "light", ready: 2, in_flight: 3, status: { state: "running", waiting_reason: null } }),
      row({ id: "heavy", name: "Heavy lane", lane: "heavy", ready: 1, in_flight: 1, status: { state: "running", waiting_reason: null } }),
      row({
        id: "dnssec",
        name: "DNSSEC validation",
        lane: "light",
        delayed: 8,
        status: { state: "waiting", waiting_reason: "upstream_unreachable" },
      }),
      row({
        id: "lookup",
        name: "Async lookups",
        lane: "light",
        delayed: 3,
        status: { state: "waiting", waiting_reason: "retry_backoff" },
        dropped: { window_s: 86_400, by_reason: { attempts: 4, full: 2 } },
      }),
      row({
        id: "attribution",
        name: "Log analysis",
        lane: "light",
        status: { state: "sampling", waiting_reason: null },
      }),
    ];

    const summary = summarizeBackgroundQueues(
      queues,
      { light_depth: 5, heavy_depth: 1, heavy_running: "bundle_build:block-common" },
      [
        { id: 77, kind: "dnssec_unavailable", state: "open", severity: "warning", title: "DNSSEC validation stalled" },
        { id: 78, kind: "lookup_provider_down", state: "resolved", severity: "warning", title: "Resolved alert" },
      ],
    );

    // Active counts include waiting + running across both lanes (5 light + 2 heavy = 7).
    expect(summary.activeNow).toBe(7);
    expect(summary.lightWaiting).toBe(2);
    expect(summary.lightInFlight).toBe(3);
    expect(summary.heavyWaiting).toBe(1);
    expect(summary.heavyRunning).toBe(true);
    expect(summary.tone).toBe("warning");
    expect(summary.relatedAlerts.map((a) => a.id)).toEqual([77]);
    expect(summary.attentionRows.map((r) => r.id)).toEqual(["dnssec", "lookup"]);

    const lookupRow = summary.rows.find((r) => r.id === "lookup")!;
    expect(lookupRow.needsIntervention).toBe(true);
    expect(lookupRow.interventionReasons).toEqual(["4 dropped after retries"]);
    // Individual retry counts / next_retry and internal job timings are intentionally absent.
    expect("retries" in lookupRow).toBe(false);
    expect("next_retry" in lookupRow).toBe(false);
    expect("wait_ms" in lookupRow).toBe(false);
    expect("run_ms" in lookupRow).toBe(false);

    expect(summary.droppedTotal).toBe(6);
    expect(summary.droppedByReason).toEqual([
      ["attempts", "Out of retries", 4],
      ["full", "Queue full", 2],
    ]);
  });

  it("does not count running light jobs as waiting and keeps transient gates without open alerts out of intervention", () => {
    const queues: QueueRow[] = [
      row({
        id: "light",
        name: "Light lane",
        lane: "light",
        ready: 0,
        delayed: 0,
        in_flight: 2,
        status: { state: "running", waiting_reason: null },
      }),
      row({
        id: "dnssec",
        name: "DNSSEC validation",
        lane: "light",
        delayed: 1,
        status: { state: "waiting", waiting_reason: "upstream_unreachable" },
      }),
    ];
    const summary = summarizeBackgroundQueues(
      queues,
      { light_depth: 2, heavy_depth: 0, heavy_running: null },
      [],
    );
    expect(summary.activeNow).toBe(2);
    expect(summary.lightWaiting).toBe(0);
    expect(summary.lightInFlight).toBe(2);
    // Upstream gate without Core's delayed alert shows warning tone without premature intervention.
    const dnssec = summary.rows.find((r) => r.id === "dnssec")!;
    expect(dnssec.tone).toBe("warning");
    expect(dnssec.needsIntervention).toBe(false);
    expect(summary.attentionRows).toEqual([]);
  });

  it("does not double-count heavy-lane full drops mirrored onto heavy kinds and keeps transient waits informational", () => {
    const queues: QueueRow[] = [
      row({
        id: "heavy",
        name: "Heavy lane",
        lane: "heavy",
        ready: 4,
        status: { state: "waiting", waiting_reason: "lane_full" },
        dropped: { window_s: 86_400, by_reason: { full: 5 } },
      }),
      row({
        id: "bundle_build",
        name: "Bundle builds",
        lane: "heavy",
        ready: 2,
        status: { state: "waiting", waiting_reason: "lane_full" },
        dropped: { window_s: 86_400, by_reason: { full: 3, attempts: 1 } },
      }),
      row({
        id: "feed_ingest",
        name: "Feed ingestion",
        lane: "heavy",
        ready: 2,
        status: { state: "waiting", waiting_reason: "retry_backoff" },
        dropped: { window_s: 86_400, by_reason: { full: 2 } },
      }),
      row({
        id: "lookup",
        name: "Async lookups",
        lane: "light",
        delayed: 3,
        status: { state: "waiting", waiting_reason: "rate_limited" },
      }),
    ];

    const summary = summarizeBackgroundQueues(queues, null, []);
    // Heavy lane `full: 5` already totals `bundle_build` (3) + `feed_ingest` (2); only `attempts: 1` adds to it.
    expect(summary.droppedTotal).toBe(6);
    expect(summary.droppedByReason).toEqual([
      ["full", "Queue full", 5],
      ["attempts", "Out of retries", 1],
    ]);

    // Transient wait reasons (`retry_backoff`, `rate_limited`, `lane_full`) alone stay informational.
    const lookupRow = summary.rows.find((r) => r.id === "lookup")!;
    expect(lookupRow.statusLabel).toBe("Provider rate limited");
    expect(lookupRow.needsIntervention).toBe(false);
    expect(lookupRow.tone).toBe("ok");

    // Only `bundle_build` has exhausted retries requiring intervention.
    expect(summary.attentionRows.map((r) => r.id)).toEqual(["bundle_build"]);
    expect(summary.rows.find((r) => r.id === "feed_ingest")?.needsIntervention).toBe(false);
  });

  it("derives activeNow consistently across both lanes from /jobs when /queues rows are absent", () => {
    const busy = summarizeBackgroundQueues(
      undefined,
      { light_depth: 3, heavy_depth: 2, heavy_running: "feed_ingest:hagezi-tif" },
      [],
    );
    // 3 active light jobs + (2 queued + 1 running) heavy jobs = 6 active.
    expect(busy.activeNow).toBe(6);
    expect(busy.lightInFlight).toBe(3);
    expect(busy.heavyWaiting).toBe(2);
    expect(busy.heavyRunning).toBe(true);

    const idle = summarizeBackgroundQueues(
      undefined,
      { light_depth: 0, heavy_depth: 0, heavy_running: null },
      [],
    );
    expect(idle.activeNow).toBe(0);
    expect(idle.lightWaiting).toBe(0);
    expect(idle.heavyWaiting).toBe(0);
    expect(idle.heavyRunning).toBe(false);
  });
});
