// Comparable server-provided ordering for `JobsView` across HTTP (`GET /api/ui/v1/jobs`) and
// WebSocket `job` frames (#159). Every snapshot carries `(snapshot_epoch, snapshot_seq)` derived
// atomically by core's scheduler under one mutex:
// - Within one `snapshot_epoch`, `snapshot_seq` gives a strict total order across all 7 lane
//   fields (`light_depth`, `light_dropped`, `heavy_depth`, `heavy_dropped`, `heavy_completed`,
//   `heavy_failed`, `heavy_running`), so delayed frames never roll back newer reads or frames
//   (including equal-counter frames) and genuinely newer frames apply immediately with 0 extra
//   reads.
// - Across process restarts, instance replacements, or sequence rollover, core emits a new
//   `snapshot_epoch`. Epoch retirement strictly follows Lamport happens-before: an HTTP read sent
//   at `readAt` can retire an epoch `E` ONLY if `readAt >= observedAt(E)` (the request was sent
//   after `E` was first observed by the client). Any concurrent/ambiguous cross-epoch HTTP read
//   (`readAt < epochObservedAt`) never retires either epoch and schedules one properly timed
//   authoritative `GET /jobs` sent after both epochs were observed, eliminating false retirement
//   whether buffered-old or brand-new frames arrive first.
// - Foreign-epoch WebSocket bursts share the first observation watermark and coalesce onto any
//   covering in-flight `GET /jobs` (`readAt >= observedAt`), bounding mounted bursts to one
//   authoritative read while automatically retrying after an HTTP error.
import type { QueryClient } from "@tanstack/react-query";
import { nextOrder } from "./order";
import { qk } from "./queries/keys";
import type { JobsView } from "./types";

const MAX_RETIRED_EPOCHS = 32;
const MAX_PENDING_FOREIGN = 16;

interface JobsTrack {
  epoch: string | null;
  seq: number;
  /**
   * `nextOrder()` when `epoch` was first observed by this client (WS frame, HTTP response, or
   * direct seed). An HTTP read sent before this order (`readAt < epochObservedAt`) is concurrent
   * with `epoch` and must never retire `epoch`.
   */
  epochObservedAt: number;
  /** `nextOrder()` of the latest HTTP `GET /jobs` that confirmed `epoch` (0 if WS-only so far). */
  httpConfirmedAt: number;
  /**
   * Epochs definitively superseded by a happens-after HTTP read (`readAt >= observedAt`) or
   * explicit instance replacement (`resync(qc, true)`), mapped to the order they were retired
   * (bounded FIFO).
   */
  retiredEpochs: Map<string, number>;
  /**
   * Epochs observed (via WS frame or concurrent HTTP response) that differ from `epoch`, mapped
   * to their first client observation order (`nextOrder()`). An HTTP read sent at
   * `readAt >= observedAt` settles the epoch.
   */
  pendingForeign: Map<string, number>;
  /** `readAt` orders of currently executing `GET /jobs` HTTP requests. */
  inFlightReads: Set<number>;
  /** In-flight query promises that already have a post-settlement authoritative re-read queued. */
  scheduledFollowUpFor: WeakSet<Promise<unknown>>;
}

const trackByClient = new WeakMap<QueryClient, JobsTrack>();

function jobsTrack(qc: QueryClient): JobsTrack {
  let t = trackByClient.get(qc);
  if (!t) {
    t = {
      epoch: null,
      seq: 0,
      epochObservedAt: 0,
      httpConfirmedAt: 0,
      retiredEpochs: new Map(),
      pendingForeign: new Map(),
      inFlightReads: new Set(),
      scheduledFollowUpFor: new WeakSet(),
    };
    trackByClient.set(qc, t);
  }
  return t;
}

function retireEpoch(track: JobsTrack, epoch: string, retiredAt: number) {
  track.retiredEpochs.delete(epoch);
  track.retiredEpochs.set(epoch, retiredAt);
  if (track.retiredEpochs.size > MAX_RETIRED_EPOCHS) {
    const oldest = track.retiredEpochs.keys().next().value;
    if (oldest !== undefined) track.retiredEpochs.delete(oldest);
  }
}

function notePendingForeign(track: JobsTrack, epoch: string): number {
  // Keep the first observation order so a single read sent after this epoch first appeared settles
  // the entire burst without being pushed forward by subsequent frames.
  const existing = track.pendingForeign.get(epoch);
  if (existing !== undefined) return existing;
  const observedAt = nextOrder();
  track.pendingForeign.set(epoch, observedAt);
  if (track.pendingForeign.size > MAX_PENDING_FOREIGN) {
    const oldest = track.pendingForeign.keys().next().value;
    if (oldest !== undefined) track.pendingForeign.delete(oldest);
  }
  return observedAt;
}

function hasCoveringInFlightRead(track: JobsTrack, sinceOrder: number, excludeReadAt?: number): boolean {
  for (const r of track.inFlightReads) {
    if (r !== excludeReadAt && r >= sinceOrder) return true;
  }
  return false;
}

function resolvePendingForeign(track: JobsTrack, readAt: number, acceptedEpoch: string) {
  let retiredAt: number | null = null;
  for (const [foreign, observedAt] of [...track.pendingForeign.entries()]) {
    if (readAt >= observedAt) {
      track.pendingForeign.delete(foreign);
      if (foreign !== acceptedEpoch) {
        retiredAt ??= nextOrder();
        retireEpoch(track, foreign, retiredAt);
      }
    }
  }
}

function scheduleAuthoritativeRead(qc: QueryClient, track: JobsTrack) {
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  if (!q) return;
  const read = q.promise;
  if (read) {
    if (track.scheduledFollowUpFor.has(read)) return;
    track.scheduledFollowUpFor.add(read);
    const after = () => {
      if (q.state.fetchStatus === "idle") {
        void qc.invalidateQueries({ predicate: (x) => x === q });
      }
    };
    void read.then(after, after);
    return;
  }
  if (q.getObserversCount() > 0) {
    queueMicrotask(() => {
      if (q.state.fetchStatus === "idle") {
        void qc.invalidateQueries({ predicate: (x) => x === q });
      }
    });
  }
}

/** Records the start of a `GET /api/ui/v1/jobs` HTTP request and returns its `readAt` order. */
export function beginJobsHttpRead(qc: QueryClient): number {
  const track = jobsTrack(qc);
  const readAt = nextOrder();
  track.inFlightReads.add(readAt);
  return readAt;
}

/** Clears the in-flight marker for a `GET /api/ui/v1/jobs` request (success, error, or abort). */
export function endJobsHttpRead(qc: QueryClient, readAt: number): void {
  trackByClient.get(qc)?.inFlightReads.delete(readAt);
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
 * so late frames or pre-replacement HTTP reads from the replaced core process cannot repopulate
 * a cleared or inactive cache.
 */
export function retireCurrentJobsEpoch(qc: QueryClient) {
  const track = jobsTrack(qc);
  if (track.epoch !== null) {
    retireEpoch(track, track.epoch, nextOrder());
    track.epoch = null;
    track.seq = 0;
    track.epochObservedAt = 0;
    track.httpConfirmedAt = 0;
  }
  track.pendingForeign.clear();
}

/**
 * Reconciles a `GET /api/ui/v1/jobs` HTTP response sent at `readAt = nextOrder()` against the
 * cache's tracked `(snapshot_epoch, snapshot_seq)`.
 *
 * - Rejects late HTTP responses from already-retired epochs (`readAt < retiredAt`).
 * - Within the same epoch, never lets a slower HTTP response roll back a newer WS `job` frame
 *   (`next.snapshot_seq < track.seq`), while resolving any pending foreign epochs observed before
 *   `readAt`.
 * - Across different epochs, only retires `track.epoch` when `readAt >= track.epochObservedAt`
 *   (strict happens-before). A concurrent cross-epoch read (`readAt < track.epochObservedAt`)
 *   retires neither epoch, preserves the current view, and schedules one authoritative `GET /jobs`
 *   sent after both epochs were observed.
 */
export function acceptJobsHttpRead(qc: QueryClient, readAt: number, next: JobsView): JobsView {
  const track = jobsTrack(qc);
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  const cur = isJobsView(q?.state.data) ? q.state.data : undefined;

  if (!hasJobsSnapshotOrder(next)) {
    return next;
  }

  // 1. Late HTTP response from an epoch already proven stale before this read was sent.
  const retiredAt = track.retiredEpochs.get(next.snapshot_epoch);
  if (retiredAt !== undefined && readAt < retiredAt) {
    return cur ?? next;
  }

  // 2. First epoch tracked (empty cache, or after `resync(qc, true)` cleared `track.epoch`).
  if (track.epoch === null) {
    const observedAt = nextOrder();
    track.retiredEpochs.delete(next.snapshot_epoch);
    track.pendingForeign.delete(next.snapshot_epoch);
    track.epoch = next.snapshot_epoch;
    track.seq = next.snapshot_seq;
    track.epochObservedAt = observedAt;
    track.httpConfirmedAt = Math.max(track.httpConfirmedAt, readAt);
    resolvePendingForeign(track, readAt, next.snapshot_epoch);
    return next;
  }

  // 3. Same epoch as tracked state.
  if (track.epoch === next.snapshot_epoch) {
    track.retiredEpochs.delete(next.snapshot_epoch);
    track.pendingForeign.delete(next.snapshot_epoch);
    track.httpConfirmedAt = Math.max(track.httpConfirmedAt, readAt);
    resolvePendingForeign(track, readAt, next.snapshot_epoch);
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

  // 4. Different epoch sent before `track.epoch` was observed (`readAt < track.epochObservedAt`):
  //    concurrent/ambiguous. Neither epoch can safely retire the other; preserve `cur` and ensure
  //    one properly timed authoritative read sent after both observations decides the live epoch.
  if (readAt < track.epochObservedAt) {
    const foreignObservedAt = notePendingForeign(track, next.snapshot_epoch);
    const neededOrder = Math.max(track.epochObservedAt, foreignObservedAt);
    if (!hasCoveringInFlightRead(track, neededOrder, readAt)) {
      scheduleAuthoritativeRead(qc, track);
    }
    return cur ?? next;
  }

  // 5. Happens-after epoch transition (`readAt >= track.epochObservedAt`): `readAt` was sent
  //    strictly after `track.epoch` existed on core, so `track.epoch` is definitively stale.
  const nowOrder = nextOrder();
  retireEpoch(track, track.epoch, nowOrder);
  track.retiredEpochs.delete(next.snapshot_epoch);
  track.pendingForeign.delete(next.snapshot_epoch);
  track.epoch = next.snapshot_epoch;
  track.seq = next.snapshot_seq;
  track.epochObservedAt = nowOrder;
  track.httpConfirmedAt = readAt;
  resolvePendingForeign(track, readAt, next.snapshot_epoch);
  return next;
}

/**
 * Applies a `job` WebSocket frame's embedded `JobsView` snapshot to `qk.jobs` when its
 * `(snapshot_epoch, snapshot_seq)` proves it is strictly newer, skips it when older, retired, or
 * already covered by an in-flight reconciliation read, or requests a bounded `GET /jobs`
 * reconciliation when a foreign epoch or invalidated cache requires server arbitration.
 */
export function applyJobsEvent(qc: QueryClient, next: JobsView): "applied" | "skipped" | "reconcile" {
  const track = jobsTrack(qc);
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  const cur = isJobsView(q?.state.data) ? q.state.data : undefined;

  // Pick up directly seeded ordered snapshots (e.g. unit tests using `qc.setQueryData`).
  if (cur && hasJobsSnapshotOrder(cur) && track.epoch === null) {
    track.epoch = cur.snapshot_epoch;
    track.seq = cur.snapshot_seq;
    track.epochObservedAt = nextOrder();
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

  // 1. Frame from a definitively retired epoch: skip immediately (0 reads).
  if (track.retiredEpochs.has(next.snapshot_epoch)) {
    return "skipped";
  }

  // 2. Same epoch with `snapshot_seq <= track.seq`: strictly older or identical -> skip (0 reads),
  //    even if `qk.jobs` is currently invalidated.
  if (track.epoch === next.snapshot_epoch && next.snapshot_seq <= track.seq) {
    return "skipped";
  }

  // 3. Unseen foreign epoch (`next.snapshot_epoch !== track.epoch`): never overwrite `cur` blindly
  //    (prevents pre-restart/pre-rollover high counters from overwriting post-restart zero) and
  //    never clear `isInvalidated` on an inactive cache. Coalesce onto any in-flight `GET /jobs`
  //    already sent after this foreign epoch first appeared; otherwise request reconciliation.
  if (track.epoch !== null && next.snapshot_epoch !== track.epoch) {
    const observedAt = notePendingForeign(track, next.snapshot_epoch);
    if (hasCoveringInFlightRead(track, observedAt)) {
      return "skipped";
    }
    return "reconcile";
  }

  // 4. Do not let a WS frame clear `isInvalidated` on an inactive cache awaiting `GET /jobs`
  //    (e.g. after `resync`/`lagged` while `useJobs` is unmounted).
  if (q?.state.isInvalidated && cur && q.getObserversCount() === 0) {
    return "reconcile";
  }

  // 5. First ordered snapshot in this QueryClient (empty cache or `{}` test placeholder).
  if (track.epoch === null) {
    track.epoch = next.snapshot_epoch;
    track.seq = next.snapshot_seq;
    track.epochObservedAt = nextOrder();
    track.httpConfirmedAt = 0;
    qc.setQueryData<JobsView>(qk.jobs, next);
    return "applied";
  }

  // 6. Same epoch with strictly newer `snapshot_seq > track.seq`: apply immediately. If a prior
  //    reconciliation failed (active invalidated idle query, or unconfirmed epoch with unresolved
  //    competing epochs and no covering read in flight), also ask for a retry read.
  const activeInvalidatedIdle =
    Boolean(q?.state.isInvalidated) && cur !== undefined && q?.state.fetchStatus !== "fetching";
  track.seq = next.snapshot_seq;
  qc.setQueryData<JobsView>(qk.jobs, next);

  if (activeInvalidatedIdle) {
    return "reconcile";
  }
  if (track.httpConfirmedAt === 0 && track.pendingForeign.size > 0) {
    let neededOrder = track.epochObservedAt;
    for (const observedAt of track.pendingForeign.values()) {
      if (observedAt > neededOrder) neededOrder = observedAt;
    }
    const followUpScheduled = Boolean(q?.promise && track.scheduledFollowUpFor.has(q.promise));
    if (!followUpScheduled && !hasCoveringInFlightRead(track, neededOrder)) {
      return "reconcile";
    }
  }
  return "applied";
}
