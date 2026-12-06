// Comparable server-provided ordering for `JobsView` across HTTP (`GET /api/ui/v1/jobs`) and
// WebSocket `job` frames (#159). Every snapshot carries `(snapshot_epoch, snapshot_seq)` derived
// atomically by core's scheduler under one mutex:
// - Within one `snapshot_epoch`, `snapshot_seq` gives a strict total order across all 7 lane
//   fields (`light_depth`, `light_dropped`, `heavy_depth`, `heavy_dropped`, `heavy_completed`,
//   `heavy_failed`, `heavy_running`), so delayed frames never roll back newer reads or frames
//   (including equal-counter frames) and genuinely newer frames apply immediately with 0 extra
//   reads.
// - Across process restarts, instance replacements, or sequence rollover, core emits a new
//   `snapshot_epoch`. Authoritative `GET /jobs` reads transition the tracked epoch and retire the
//   replaced epoch so pre-restart/pre-rollover frames (even with higher counters/seqs) are skipped
//   immediately without overwriting post-restart zero state. An unseen foreign epoch on a WS frame
//   never overwrites the cache directly; it triggers one bounded `GET /jobs` reconciliation that
//   either adopts the new epoch or retires the stale foreign epoch.
import type { QueryClient } from "@tanstack/react-query";
import { nextOrder } from "./order";
import { qk } from "./queries/keys";
import type { JobsView } from "./types";

const MAX_RETIRED_EPOCHS = 32;
const MAX_PENDING_FOREIGN = 16;

interface JobsTrack {
  epoch: string | null;
  seq: number;
  /** `nextOrder()` of the latest HTTP `GET /jobs` that confirmed `epoch` (0 if none yet). */
  httpEpochOrder: number;
  /** Epochs replaced by a newer HTTP read or ruled stale by reconciliation (bounded FIFO). */
  retiredEpochs: Set<string>;
  /** Foreign epochs seen on WS frames awaiting an HTTP read sent after the frame arrived. */
  pendingForeign: Map<string, number>;
}

const trackByClient = new WeakMap<QueryClient, JobsTrack>();

function jobsTrack(qc: QueryClient): JobsTrack {
  let t = trackByClient.get(qc);
  if (!t) {
    t = {
      epoch: null,
      seq: 0,
      httpEpochOrder: 0,
      retiredEpochs: new Set(),
      pendingForeign: new Map(),
    };
    trackByClient.set(qc, t);
  }
  return t;
}

function retireEpoch(track: JobsTrack, epoch: string) {
  track.retiredEpochs.delete(epoch);
  track.retiredEpochs.add(epoch);
  if (track.retiredEpochs.size > MAX_RETIRED_EPOCHS) {
    const oldest = track.retiredEpochs.values().next().value;
    if (oldest !== undefined) track.retiredEpochs.delete(oldest);
  }
}

function notePendingForeign(track: JobsTrack, epoch: string) {
  // A read sent after this epoch first appeared can decide it across the whole burst.
  if (track.pendingForeign.has(epoch)) return;
  track.pendingForeign.set(epoch, nextOrder());
  if (track.pendingForeign.size > MAX_PENDING_FOREIGN) {
    const oldest = track.pendingForeign.keys().next().value;
    if (oldest !== undefined) track.pendingForeign.delete(oldest);
  }
}

export function isJobsView(v: unknown): v is JobsView {
  if (!v || typeof v !== "object") return false;
  const j = v as Partial<JobsView>;
  return (
    typeof j.light_depth === "number" &&
    typeof j.light_dropped === "number" &&
    typeof j.heavy_depth === "number" &&
    typeof j.heavy_dropped === "number" &&
    typeof j.heavy_completed === "number" &&
    typeof j.heavy_failed === "number" &&
    (j.heavy_running === null || j.heavy_running === undefined || typeof j.heavy_running === "string")
  );
}

export function hasJobsSnapshotOrder(v: unknown): v is JobsView & { snapshot_epoch: string; snapshot_seq: number } {
  if (!isJobsView(v)) return false;
  const j = v as Partial<JobsView>;
  return (
    typeof j.snapshot_epoch === "string" &&
    j.snapshot_epoch.length > 0 &&
    typeof j.snapshot_seq === "number" &&
    Number.isSafeInteger(j.snapshot_seq) &&
    j.snapshot_seq >= 0
  );
}

/**
 * Retires the currently tracked scheduler epoch on explicit instance replacement (`resync(qc, true)`)
 * so late frames from the replaced core process cannot repopulate a cleared or inactive cache.
 */
export function retireCurrentJobsEpoch(qc: QueryClient) {
  const track = jobsTrack(qc);
  if (track.epoch !== null) {
    retireEpoch(track, track.epoch);
    track.epoch = null;
    track.seq = 0;
  }
  track.pendingForeign.clear();
}

/**
 * Reconciles a `GET /api/ui/v1/jobs` HTTP response sent at `readAt = nextOrder()` against the
 * cache's tracked `(snapshot_epoch, snapshot_seq)`.
 *
 * - Rejects late HTTP responses from older epochs (`readAt < httpEpochOrder`).
 * - Within the same epoch, never lets a slower HTTP response roll back a newer WS `job` frame
 *   (`next.snapshot_seq < track.seq`).
 * - Across an authoritative epoch transition, retires the old epoch (and any pending foreign
 *   epochs contradicted by a read sent after they arrived).
 */
export function acceptJobsHttpRead(qc: QueryClient, readAt: number, next: JobsView): JobsView {
  const track = jobsTrack(qc);
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  const cur = isJobsView(q?.state.data) ? q.state.data : undefined;

  if (!hasJobsSnapshotOrder(next)) {
    return next;
  }

  // Resolve any foreign epochs that triggered reconciliation before this HTTP read was sent.
  for (const [foreign, requestedAt] of [...track.pendingForeign.entries()]) {
    if (readAt >= requestedAt) {
      track.pendingForeign.delete(foreign);
      if (foreign !== next.snapshot_epoch) {
        retireEpoch(track, foreign);
      }
    }
  }

  // Late response from an already-retired epoch sent before the newer epoch was established.
  if (track.retiredEpochs.has(next.snapshot_epoch) && readAt < track.httpEpochOrder) {
    return cur ?? next;
  }

  // Same epoch as tracked state.
  if (track.epoch === next.snapshot_epoch) {
    if (readAt > track.httpEpochOrder) track.httpEpochOrder = readAt;
    if (
      next.snapshot_seq < track.seq &&
      cur &&
      hasJobsSnapshotOrder(cur) &&
      cur.snapshot_epoch === track.epoch
    ) {
      return cur;
    }
    track.seq = Math.max(track.seq, next.snapshot_seq);
    return next;
  }

  // Different epoch: a slower HTTP read sent before an already-settled HTTP read from `track.epoch`
  // belongs to an older epoch and must not roll back the cache.
  if (track.epoch !== null && readAt < track.httpEpochOrder) {
    retireEpoch(track, next.snapshot_epoch);
    return cur ?? next;
  }

  // Authoritative epoch transition (first HTTP read, core restart, recovery, or seq rollover).
  if (track.epoch !== null) {
    retireEpoch(track, track.epoch);
  }
  track.retiredEpochs.delete(next.snapshot_epoch);
  track.epoch = next.snapshot_epoch;
  track.seq = next.snapshot_seq;
  track.httpEpochOrder = readAt;
  return next;
}

/**
 * Applies a `job` WebSocket frame's embedded `JobsView` snapshot to `qk.jobs` when its
 * `(snapshot_epoch, snapshot_seq)` proves it is strictly newer, skips it when older/retired, or
 * requests a bounded `GET /jobs` reconciliation when a foreign epoch or invalidated cache requires
 * server arbitration.
 */
export function applyJobsEvent(qc: QueryClient, next: JobsView): "applied" | "skipped" | "reconcile" {
  const track = jobsTrack(qc);
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  const cur = isJobsView(q?.state.data) ? q.state.data : undefined;

  // Pick up directly seeded ordered snapshots (e.g. unit tests using `qc.setQueryData`).
  if (cur && hasJobsSnapshotOrder(cur) && track.epoch === null) {
    track.epoch = cur.snapshot_epoch;
    track.seq = cur.snapshot_seq;
  }

  if (!hasJobsSnapshotOrder(next)) {
    // Defensive fallback for legacy/partial frames lacking snapshot order: never overwrite an
    // ordered snapshot or clear an invalidated cache.
    if ((q?.state.isInvalidated && cur) || (cur && hasJobsSnapshotOrder(cur))) {
      return "reconcile";
    }
    qc.setQueryData<JobsView>(qk.jobs, next);
    return "applied";
  }

  // 1. Frame from a retired epoch (replaced core process/instance): skip immediately (0 reads).
  if (track.retiredEpochs.has(next.snapshot_epoch)) {
    return "skipped";
  }

  // 2. Same epoch with `snapshot_seq <= track.seq`: strictly older or identical -> skip (0 reads),
  //    even if `qk.jobs` is currently invalidated.
  if (track.epoch === next.snapshot_epoch && next.snapshot_seq <= track.seq) {
    return "skipped";
  }

  // 3. Do not let a WS frame clear `isInvalidated` on a stale/inactive cache awaiting `GET /jobs`
  //    (e.g. after `resync`/`lagged` while inactive, or while a resync `GET /jobs` is pending).
  if (q?.state.isInvalidated && cur) {
    if (track.epoch !== null && next.snapshot_epoch !== track.epoch) {
      notePendingForeign(track, next.snapshot_epoch);
    }
    return "reconcile";
  }

  // 4. First ordered snapshot in this QueryClient (empty cache or `{}` test placeholder).
  if (track.epoch === null) {
    track.epoch = next.snapshot_epoch;
    track.seq = next.snapshot_seq;
    qc.setQueryData<JobsView>(qk.jobs, next);
    return "applied";
  }

  // 5. Same epoch with strictly newer `snapshot_seq > track.seq`: apply immediately (0 reads).
  if (next.snapshot_epoch === track.epoch) {
    track.seq = next.snapshot_seq;
    qc.setQueryData<JobsView>(qk.jobs, next);
    return "applied";
  }

  // 6. Unseen foreign epoch (`next.snapshot_epoch !== track.epoch`): never overwrite `cur` blindly
  //    (prevents pre-restart/pre-rollover high counters from overwriting post-restart zero);
  //    reconcile with one bounded `GET /jobs` to confirm or retire the foreign epoch.
  notePendingForeign(track, next.snapshot_epoch);
  return "reconcile";
}
