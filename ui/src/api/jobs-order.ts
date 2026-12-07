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
// - Foreign-epoch WebSocket bursts share the first observation watermark, retain the newest
//   (highest-`snapshot_seq`) pending snapshot per epoch within bounded memory, and coalesce onto
//   any covering in-flight `GET /jobs` (`readAt >= observedAt`), bounding mounted bursts to one
//   authoritative read while reconciling with GET by `snapshot_seq` when confirmed so events
//   arriving while GET is outstanding are never reverted.
// - On reconnect/lagged (`invalidateAll`) or dataset replacement (`resync(qc, true)`), a monotonic
//   `resyncFence` is recorded BEFORE cancelling pre-resync reads and issuing the replacement GET,
//   and replacement marks the prior epoch as unverified rather than prematurely retiring it so a
//   late `GET /identity` arriving after `GET /jobs` already adopted the replacement epoch cannot
//   retire the live replacement process.
import type { Query, QueryClient } from "@tanstack/react-query";
import { nextOrder } from "./order";
import { qk } from "./queries/keys";
import type { JobsView } from "./types";

const MAX_RETIRED_EPOCHS = 32;
const MAX_PENDING_FOREIGN = 16;

type OrderedJobsView = JobsView & { snapshot_epoch: string; snapshot_seq: number };

interface PendingForeignEpoch {
  /** First client observation order (`nextOrder()`) so one read sent after it settles the burst. */
  observedAt: number;
  /** Highest-`snapshot_seq` snapshot observed for this foreign epoch awaiting HTTP confirmation. */
  latest: OrderedJobsView;
}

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
   * Monotonic fence advanced BEFORE `invalidateAll` / `resync` cancels in-flight reads and starts
   * replacement reads. Any HTTP read sent before this fence (`readAt < resyncFence`) is ignored.
   */
  resyncFence: number;
  /**
   * When `resync(qc, true)` runs, `epoch` may be either the replaced instance's epoch (if
   * `GET /identity` landed first) OR already the live replacement instance's epoch (if `GET /jobs`
   * landed first). Holding it here without adding it to `retiredEpochs` prevents late frames from
   * overwriting the cache while the post-resync GET is in flight, lets that GET confirm it if
   * still live (reconciling any buffered newer snapshot), or definitively retires it if the GET
   * returns a different epoch.
   */
  unverifiedReplacedEpoch: string | null;
  /** Highest-`snapshot_seq` WS snapshot seen for `unverifiedReplacedEpoch` while awaiting confirmation. */
  pendingReplacedLatest: OrderedJobsView | null;
  /**
   * Epochs definitively superseded by a happens-after HTTP read (`readAt >= observedAt`), mapped
   * to the order they were retired (bounded FIFO).
   */
  retiredEpochs: Map<string, number>;
  /**
   * Epochs observed (via WS frame or concurrent HTTP response) that differ from `epoch`, mapped
   * to their first observation order and highest-`snapshot_seq` snapshot (bounded FIFO).
   */
  pendingForeign: Map<string, PendingForeignEpoch>;
  /** `readAt` orders of currently executing `GET /jobs` HTTP requests. */
  inFlightReads: Set<number>;
  /** In-flight query promises that already have a post-settlement reconciliation queued. */
  scheduledFollowUpFor: WeakMap<Promise<unknown>, { unordered: boolean }>;
  /**
   * Observation order (`nextOrder()`) of the latest unstamped job frame or concurrent unstamped
   * GET that could not apply against an ordered cache; cleared once a read started at or after
   * this order settles (or when an unstamped read confirms unordered mode).
   */
  pendingUnorderedObservedAt: number | null;
  /** Subscribers notified when pending confirmation transitions between pending and settled. */
  confirmationListeners: Set<() => void>;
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
      resyncFence: 0,
      unverifiedReplacedEpoch: null,
      pendingReplacedLatest: null,
      retiredEpochs: new Map(),
      pendingForeign: new Map(),
      inFlightReads: new Set(),
      scheduledFollowUpFor: new WeakMap(),
      pendingUnorderedObservedAt: null,
      confirmationListeners: new Set(),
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

function isPendingConfirmationState(track: JobsTrack): boolean {
  return (
    track.unverifiedReplacedEpoch !== null ||
    track.pendingForeign.size > 0 ||
    track.pendingUnorderedObservedAt !== null
  );
}

function notifyConfirmationIfChanged(track: JobsTrack, wasPending: boolean) {
  if (wasPending !== isPendingConfirmationState(track)) {
    for (const l of track.confirmationListeners) l();
  }
}

function notePendingForeign(track: JobsTrack, view: OrderedJobsView): number {
  // Keep the first observation order so a single read sent after this epoch first appeared settles
  // the entire burst, while retaining the highest-seq snapshot seen for this epoch.
  const epoch = view.snapshot_epoch;
  const existing = track.pendingForeign.get(epoch);
  if (existing !== undefined) {
    if (view.snapshot_seq > existing.latest.snapshot_seq) {
      existing.latest = view;
    }
    return existing.observedAt;
  }
  const wasPending = isPendingConfirmationState(track);
  const observedAt = nextOrder();
  track.pendingForeign.set(epoch, { observedAt, latest: view });
  if (track.pendingForeign.size > MAX_PENDING_FOREIGN) {
    const oldest = track.pendingForeign.keys().next().value;
    if (oldest !== undefined) track.pendingForeign.delete(oldest);
  }
  notifyConfirmationIfChanged(track, wasPending);
  return observedAt;
}

function setUnverifiedReplacedEpoch(track: JobsTrack, epoch: string | null) {
  const wasPending = isPendingConfirmationState(track);
  track.unverifiedReplacedEpoch = epoch;
  if (epoch === null) track.pendingReplacedLatest = null;
  notifyConfirmationIfChanged(track, wasPending);
}

function notePendingUnordered(track: JobsTrack): number {
  const wasPending = isPendingConfirmationState(track);
  const observedAt = nextOrder();
  track.pendingUnorderedObservedAt = observedAt;
  notifyConfirmationIfChanged(track, wasPending);
  return observedAt;
}

function clearPendingUnorderedIfCovered(track: JobsTrack, readAt: number) {
  if (track.pendingUnorderedObservedAt === null || readAt < track.pendingUnorderedObservedAt) return;
  const wasPending = isPendingConfirmationState(track);
  track.pendingUnorderedObservedAt = null;
  notifyConfirmationIfChanged(track, wasPending);
}

function resetToUnordered(track: JobsTrack, readAt: number) {
  const wasPending = isPendingConfirmationState(track);
  if (track.epoch !== null && readAt >= track.epochObservedAt) {
    retireEpoch(track, track.epoch, nextOrder());
  }
  resolvePendingForeign(track, readAt, "");
  track.epoch = null;
  track.seq = 0;
  track.epochObservedAt = 0;
  track.httpConfirmedAt = 0;
  track.unverifiedReplacedEpoch = null;
  track.pendingReplacedLatest = null;
  track.pendingForeign.clear();
  track.pendingUnorderedObservedAt = null;
  // Preserve `retiredEpochs` (including the retired prior epoch) so delayed stamped frames stay excluded.
  notifyConfirmationIfChanged(track, wasPending);
}

function hasCoveringInFlightRead(track: JobsTrack, sinceOrder: number, excludeReadAt?: number): boolean {
  const minOrder = Math.max(sinceOrder, track.resyncFence);
  for (const r of track.inFlightReads) {
    if (r !== excludeReadAt && r >= minOrder) return true;
  }
  return false;
}

function resolvePendingForeign(track: JobsTrack, readAt: number, acceptedEpoch: string) {
  const wasPending = isPendingConfirmationState(track);
  let retiredAt: number | null = null;
  for (const [foreign, entry] of track.pendingForeign) {
    if (readAt >= entry.observedAt) {
      track.pendingForeign.delete(foreign);
      if (foreign !== acceptedEpoch) {
        retiredAt ??= nextOrder();
        retireEpoch(track, foreign, retiredAt);
      }
    }
  }
  notifyConfirmationIfChanged(track, wasPending);
}

function takeNewestForConfirmedEpoch(track: JobsTrack, next: OrderedJobsView): OrderedJobsView {
  const wasPending = isPendingConfirmationState(track);
  let chosen = next;
  const pending = track.pendingForeign.get(next.snapshot_epoch);
  track.pendingForeign.delete(next.snapshot_epoch);
  if (pending && pending.latest.snapshot_seq > chosen.snapshot_seq) {
    chosen = pending.latest;
  }
  if (
    track.unverifiedReplacedEpoch === next.snapshot_epoch &&
    track.pendingReplacedLatest &&
    track.pendingReplacedLatest.snapshot_seq > chosen.snapshot_seq
  ) {
    chosen = track.pendingReplacedLatest;
  }
  notifyConfirmationIfChanged(track, wasPending);
  return chosen;
}

function hasUnsettledReconciliation(
  q: { state: { isInvalidated: boolean; status: string } },
  track: JobsTrack,
  unordered: boolean,
): boolean {
  if (unordered) return track.pendingUnorderedObservedAt !== null || q.state.isInvalidated || q.state.status === "error";
  return isPendingConfirmationState(track) || q.state.isInvalidated || q.state.status === "error";
}

function attachFollowUpRead(
  qc: QueryClient,
  track: JobsTrack,
  q: Query<JobsView>,
  read: Promise<unknown>,
  unordered: boolean,
) {
  const existing = track.scheduledFollowUpFor.get(read);
  if (existing) {
    if (unordered) existing.unordered = true;
    return;
  }
  const entry = { unordered };
  track.scheduledFollowUpFor.set(read, entry);
  const after = () => {
    if (q.state.fetchStatus === "idle" && hasUnsettledReconciliation(q, track, entry.unordered)) {
      void qc.invalidateQueries({ predicate: (x) => x === q });
    }
  };
  void read.then(after, after);
}

function scheduleAuthoritativeRead(qc: QueryClient, track: JobsTrack) {
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  if (!q) return;
  const read = q.promise;
  if (read) {
    attachFollowUpRead(qc, track, q, read, false);
    return;
  }
  if (q.getObserversCount() > 0) {
    queueMicrotask(() => {
      if (q.state.fetchStatus === "idle" && hasUnsettledReconciliation(q, track, false)) {
        void qc.invalidateQueries({ predicate: (x) => x === q });
      }
    });
  }
}

/**
 * Schedules a `GET /jobs` reconciliation when `applyJobsEvent` returns `"reconcile"`. If a fetch
 * or retryer is already in flight (`q.promise`), defers the follow-up until it settles and skips
 * the extra GET when that settled read (e.g. a TanStack Query retry) already reconciled the epoch.
 */
export function reconcileJobsQuery(qc: QueryClient, unordered = false): void {
  const track = jobsTrack(qc);
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  if (!q) return;
  const read = q.promise;
  if (read) {
    attachFollowUpRead(qc, track, q, read, unordered);
    return;
  }
  void qc.invalidateQueries({ predicate: (x) => x === q });
}

/**
 * True while waiting for a `GET /jobs` confirmation — either after a dataset replacement
 * (`unverifiedReplacedEpoch`) or while an unfamiliar foreign epoch is buffered (`pendingForeign`).
 */
export function isJobsConfirmationPending(qc: QueryClient): boolean {
  const track = trackByClient.get(qc);
  return track !== undefined && isPendingConfirmationState(track);
}

/** Subscribes to changes in [`isJobsConfirmationPending`] for this `QueryClient`. */
export function subscribeJobsConfirmation(qc: QueryClient, listener: () => void): () => void {
  const track = jobsTrack(qc);
  track.confirmationListeners.add(listener);
  return () => {
    track.confirmationListeners.delete(listener);
  };
}

/**
 * Replaces a stalled post-replacement confirmation `GET /jobs`: advances the resync fence so any
 * non-aborting prior transport is ignored and excluded from coverage, cancels the in-flight query,
 * and starts a fresh `GET /jobs`.
 */
export function retryJobsConfirmation(qc: QueryClient): Promise<void> {
  advanceJobsResyncFence(qc);
  void qc.cancelQueries({ queryKey: qk.jobs, exact: true }, { silent: true });
  return qc.refetchQueries({ queryKey: qk.jobs, exact: true }, { cancelRefetch: true });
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

export function hasJobsSnapshotOrder(v: unknown): v is OrderedJobsView {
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
 * Advances the resync fence BEFORE `invalidateAll` cancels pre-resync reads and starts new ones,
 * ensuring any late pre-resync HTTP response (including one whose `fetch` ignored `AbortSignal`)
 * cannot mutate `JobsTrack` or roll back the cache after a reconnect, `lagged`, or recovery.
 */
export function advanceJobsResyncFence(qc: QueryClient) {
  const track = jobsTrack(qc);
  track.resyncFence = nextOrder();
}

/**
 * Prepares `JobsTrack` BEFORE `resync(qc, true)` issues replacement reads. Instead of blindly
 * retiring `track.epoch` (which may ALREADY be the live replacement instance's epoch if
 * `GET /jobs` beat `GET /identity`), records it as `unverifiedReplacedEpoch` and advances the
 * resync fence so:
 * - pre-replacement HTTP reads (`readAt < resyncFence`) are ignored;
 * - late frames from `unverifiedReplacedEpoch` cannot overwrite the cache or repopulate a removed
 *   inactive cache while the replacement `GET /jobs` is outstanding;
 * - once the post-resync `GET /jobs` lands (`readAt >= resyncFence`), it either confirms
 *   `unverifiedReplacedEpoch` as live (reconciling any newer buffered frame) or definitively
 *   retires it when a new epoch is returned.
 */
export function prepareJobsReplacement(qc: QueryClient) {
  const track = jobsTrack(qc);
  track.resyncFence = nextOrder();
  if (track.epoch !== null) {
    track.pendingReplacedLatest = null;
    setUnverifiedReplacedEpoch(track, track.epoch);
  }
}

function acceptUnorderedHttpRead(
  qc: QueryClient,
  track: JobsTrack,
  readAt: number,
  cur: JobsView | undefined,
  next: JobsView,
): JobsView {
  // Post-fence legacy/unstamped response (e.g. rollback to an unstamped Core): if this read
  // started BEFORE the current ordered epoch was observed, do not replace the newer ordered view;
  // schedule a confirming GET instead. Once a post-observation GET returns unstamped, retire the
  // prior epoch and settle into unordered mode without requiring a page reload.
  if (track.epoch !== null && readAt < track.epochObservedAt) {
    notePendingUnordered(track);
    if (!hasCoveringInFlightRead(track, track.epochObservedAt, readAt)) {
      scheduleAuthoritativeRead(qc, track);
    }
    return cur ?? next;
  }
  resetToUnordered(track, readAt);
  return next;
}

function adoptConfirmedEpoch(
  track: JobsTrack,
  readAt: number,
  next: OrderedJobsView,
  retirePriorEpoch: string | null,
): OrderedJobsView {
  const chosen = takeNewestForConfirmedEpoch(track, next);
  const nowOrder = nextOrder();
  if (retirePriorEpoch !== null) {
    retireEpoch(track, retirePriorEpoch, nowOrder);
  }
  track.retiredEpochs.delete(chosen.snapshot_epoch);
  setUnverifiedReplacedEpoch(track, null);
  clearPendingUnorderedIfCovered(track, readAt);
  track.epoch = chosen.snapshot_epoch;
  track.seq = chosen.snapshot_seq;
  track.epochObservedAt = nowOrder;
  track.httpConfirmedAt =
    retirePriorEpoch === null ? Math.max(track.httpConfirmedAt, readAt) : readAt;
  resolvePendingForeign(track, readAt, chosen.snapshot_epoch);
  return chosen;
}

function acceptSameEpochHttpRead(
  track: JobsTrack,
  readAt: number,
  cur: JobsView | undefined,
  next: OrderedJobsView,
): JobsView {
  const chosen = takeNewestForConfirmedEpoch(track, next);
  track.retiredEpochs.delete(chosen.snapshot_epoch);
  setUnverifiedReplacedEpoch(track, null);
  clearPendingUnorderedIfCovered(track, readAt);
  track.httpConfirmedAt = Math.max(track.httpConfirmedAt, readAt);
  resolvePendingForeign(track, readAt, chosen.snapshot_epoch);
  if (
    chosen.snapshot_seq < track.seq &&
    cur &&
    hasJobsSnapshotOrder(cur) &&
    cur.snapshot_epoch === track.epoch
  ) {
    return cur;
  }
  track.seq = Math.max(track.seq, chosen.snapshot_seq);
  return chosen;
}

function deferConcurrentCrossEpochHttpRead(
  qc: QueryClient,
  track: JobsTrack,
  readAt: number,
  cur: JobsView | undefined,
  next: OrderedJobsView,
): JobsView {
  const foreignObservedAt = notePendingForeign(track, next);
  const neededOrder = Math.max(track.epochObservedAt, foreignObservedAt);
  if (!hasCoveringInFlightRead(track, neededOrder, readAt)) {
    scheduleAuthoritativeRead(qc, track);
  }
  return cur ?? next;
}

/**
 * Reconciles a `GET /api/ui/v1/jobs` HTTP response sent at `readAt = nextOrder()` against the
 * cache's tracked `(snapshot_epoch, snapshot_seq)`.
 *
 * - Rejects pre-resync HTTP responses (`readAt < resyncFence`) and late HTTP responses from
 *   already-retired epochs (`readAt < retiredAt`).
 * - Within the same epoch, never lets a slower HTTP response roll back a newer WS `job` frame
 *   (`chosen.snapshot_seq < track.seq`), settles `unverifiedReplacedEpoch`, and resolves any
 *   pending foreign epochs observed before `readAt`.
 * - Across different epochs, only retires `track.epoch` when `readAt >= track.epochObservedAt`
 *   (strict happens-before), reconciling with any newest buffered snapshot for the confirmed
 *   epoch so frames arriving while GET was in flight are never lost or reverted. A concurrent
 *   cross-epoch read (`readAt < track.epochObservedAt`) retires neither epoch, preserves `cur`,
 *   retains `next` as pending, and schedules one authoritative `GET /jobs`.
 */
export function acceptJobsHttpRead(qc: QueryClient, readAt: number, next: JobsView): JobsView {
  const track = jobsTrack(qc);
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  const cur = isJobsView(q?.state.data) ? q.state.data : undefined;

  // 0. Pre-resync HTTP response sent before a reconnect/`lagged`/replacement fence: ignore so a
  //    late or non-aborting pre-resync read (stamped or unstamped) never mutates tracking state
  //    or rolls back cache.
  if (readAt < track.resyncFence) {
    return cur ?? next;
  }

  if (!hasJobsSnapshotOrder(next)) {
    return acceptUnorderedHttpRead(qc, track, readAt, cur, next);
  }

  // 1. Late HTTP response from an epoch already proven stale before this read was sent.
  const retiredAt = track.retiredEpochs.get(next.snapshot_epoch);
  if (retiredAt !== undefined && readAt < retiredAt) {
    return cur ?? next;
  }

  // 2. First epoch tracked (empty cache).
  if (track.epoch === null) {
    return adoptConfirmedEpoch(track, readAt, next, null);
  }

  // 3. Same epoch as tracked state (including confirming `unverifiedReplacedEpoch` as still live).
  if (track.epoch === next.snapshot_epoch) {
    return acceptSameEpochHttpRead(track, readAt, cur, next);
  }

  // 4. Different epoch sent before `track.epoch` was observed (`readAt < track.epochObservedAt`):
  //    concurrent/ambiguous. Neither epoch can safely retire the other; preserve `cur`, retain
  //    `next` as pending, and ensure one properly timed authoritative read settles the live epoch.
  if (readAt < track.epochObservedAt) {
    return deferConcurrentCrossEpochHttpRead(qc, track, readAt, cur, next);
  }

  // 5. Happens-after epoch transition (`readAt >= track.epochObservedAt`): `readAt` was sent
  //    strictly after `track.epoch` existed on core, so `track.epoch` is definitively stale.
  //    Reconcile `next` against any buffered frames for `next.snapshot_epoch` before retiring the
  //    superseded epoch and adopting the newest snapshot of the confirmed epoch.
  return adoptConfirmedEpoch(track, readAt, next, track.epoch);
}

function seedTrackFromCache(track: JobsTrack, cur: JobsView | undefined) {
  // Pick up directly seeded ordered snapshots (e.g. unit tests using `qc.setQueryData`).
  if (track.epoch === null && cur && hasJobsSnapshotOrder(cur)) {
    track.epoch = cur.snapshot_epoch;
    track.seq = cur.snapshot_seq;
    track.epochObservedAt = nextOrder();
  }
}

function applyUnorderedJobsEvent(
  qc: QueryClient,
  track: JobsTrack,
  next: JobsView,
  cur: JobsView | undefined,
  isInvalidated: boolean,
): "applied" | "reconcile" {
  // Defensive fallback for legacy/partial frames lacking snapshot order: never overwrite an
  // ordered snapshot, clear an invalidated cache, or settle pending confirmation before HTTP.
  // Surface confirmation pending so the Status page shows the warning/Retry control and bounds
  // GET /jobs while live unstamped updates are held back.
  if (isPendingConfirmationState(track) || (cur && (isInvalidated || hasJobsSnapshotOrder(cur)))) {
    notePendingUnordered(track);
    return "reconcile";
  }
  qc.setQueryData<JobsView>(qk.jobs, next);
  return "applied";
}

function isStaleOrRetiredFrame(track: JobsTrack, next: OrderedJobsView): boolean {
  // Definitively retired epoch, or same epoch with `snapshot_seq <= track.seq` (older/identical),
  // even if `qk.jobs` is currently invalidated or awaiting replacement confirmation.
  if (track.retiredEpochs.has(next.snapshot_epoch)) {
    return true;
  }
  return track.epoch === next.snapshot_epoch && next.snapshot_seq <= track.seq;
}

function recordUnverifiedReplacedFrame(
  track: JobsTrack,
  next: OrderedJobsView,
): "skipped" | "reconcile" {
  // Epoch under pending replacement verification (`resync(qc, true)`): do not overwrite `cur` or
  // repopulate a removed inactive cache until a post-resync GET confirms whether this epoch is
  // still live or replaced; retain its highest-seq snapshot in case it is confirmed live, and
  // coalesce onto any post-fence in-flight `GET /jobs`.
  if (
    !track.pendingReplacedLatest ||
    next.snapshot_seq > track.pendingReplacedLatest.snapshot_seq
  ) {
    track.pendingReplacedLatest = next;
  }
  return hasCoveringInFlightRead(track, track.resyncFence) ? "skipped" : "reconcile";
}

function recordForeignJobsFrame(
  track: JobsTrack,
  next: OrderedJobsView,
): "skipped" | "reconcile" {
  // Unseen foreign epoch: never overwrite `cur` blindly (prevents pre-restart/pre-rollover high
  // counters from overwriting post-restart zero) and never clear `isInvalidated` on an inactive
  // cache. Retain the newest snapshot within bounded memory and coalesce onto any covering
  // in-flight `GET /jobs`.
  const observedAt = notePendingForeign(track, next);
  return hasCoveringInFlightRead(track, observedAt) ? "skipped" : "reconcile";
}

function isInactiveInvalidated(
  isInvalidated: boolean,
  cur: JobsView | undefined,
  observers: number,
): boolean {
  return isInvalidated && cur !== undefined && observers === 0;
}

function isActiveInvalidatedIdle(
  isInvalidated: boolean,
  cur: JobsView | undefined,
  fetchStatus: string | undefined,
): boolean {
  return isInvalidated && cur !== undefined && fetchStatus !== "fetching";
}

function applyFirstOrderedEvent(
  qc: QueryClient,
  track: JobsTrack,
  next: OrderedJobsView,
): "applied" {
  track.epoch = next.snapshot_epoch;
  track.seq = next.snapshot_seq;
  track.epochObservedAt = nextOrder();
  track.httpConfirmedAt = 0;
  qc.setQueryData<JobsView>(qk.jobs, next);
  return "applied";
}

function needsPendingForeignRetry(
  track: JobsTrack,
  activePromise: Promise<unknown> | undefined,
): boolean {
  if (track.httpConfirmedAt !== 0 || track.pendingForeign.size === 0) {
    return false;
  }
  if (activePromise && track.scheduledFollowUpFor.has(activePromise)) {
    return false;
  }
  let neededOrder = track.epochObservedAt;
  for (const entry of track.pendingForeign.values()) {
    if (entry.observedAt > neededOrder) neededOrder = entry.observedAt;
  }
  return !hasCoveringInFlightRead(track, neededOrder);
}

function applyNewerSameEpochEvent(
  qc: QueryClient,
  track: JobsTrack,
  next: OrderedJobsView,
  activeInvalidatedIdle: boolean,
  activePromise: Promise<unknown> | undefined,
): "applied" | "reconcile" {
  track.seq = next.snapshot_seq;
  qc.setQueryData<JobsView>(qk.jobs, next);
  if (activeInvalidatedIdle || needsPendingForeignRetry(track, activePromise)) {
    return "reconcile";
  }
  return "applied";
}

/**
 * Applies a `job` WebSocket frame's embedded `JobsView` snapshot to `qk.jobs` when its
 * `(snapshot_epoch, snapshot_seq)` proves it is strictly newer, skips it when older, retired, or
 * already covered by an in-flight reconciliation read (retaining the newest pending snapshot per
 * epoch so the confirming GET reconciles to it), or requests a bounded `GET /jobs` reconciliation
 * when a foreign epoch, unverified replacement, or invalidated cache requires server arbitration.
 */
export function applyJobsEvent(qc: QueryClient, next: JobsView): "applied" | "skipped" | "reconcile" {
  const track = jobsTrack(qc);
  const q = qc.getQueryCache().find<JobsView>({ queryKey: qk.jobs, exact: true });
  const cur = isJobsView(q?.state.data) ? q.state.data : undefined;
  const isInvalidated = Boolean(q?.state.isInvalidated);

  seedTrackFromCache(track, cur);

  if (!hasJobsSnapshotOrder(next)) {
    return applyUnorderedJobsEvent(qc, track, next, cur, isInvalidated);
  }
  if (isStaleOrRetiredFrame(track, next)) {
    return "skipped";
  }
  if (track.unverifiedReplacedEpoch === next.snapshot_epoch) {
    return recordUnverifiedReplacedFrame(track, next);
  }
  if (track.epoch !== null && next.snapshot_epoch !== track.epoch) {
    return recordForeignJobsFrame(track, next);
  }
  // Do not let a WS frame clear `isInvalidated` on an inactive cache awaiting `GET /jobs`
  // (e.g. after `resync`/`lagged` while `useJobs` is unmounted).
  if (isInactiveInvalidated(isInvalidated, cur, q?.getObserversCount() ?? 0)) {
    return "reconcile";
  }
  // First ordered snapshot in this QueryClient (empty cache or `{}` test placeholder).
  if (track.epoch === null) {
    return applyFirstOrderedEvent(qc, track, next);
  }
  // Same epoch with strictly newer `snapshot_seq > track.seq`: apply immediately, and ask for a
  // retry read if a prior reconciliation failed (active invalidated idle query, or unconfirmed
  // epoch with unresolved competing epochs and no covering read in flight).
  return applyNewerSameEpochEvent(
    qc,
    track,
    next,
    isActiveInvalidatedIdle(isInvalidated, cur, q?.state.fetchStatus),
    q?.promise,
  );
}
