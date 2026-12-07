import * as React from "react";

// Following a change to the edges after a save (DESIGN §6.4). One mechanism for every kind of
// change: the page that saves calls `startFollow` under a key; whichever page shows the object
// next (the same one, or the one the save navigates to) reads it with `useFollow` and shows the
// rollout until the reader dismisses it. Polling is bounded: it stops when the rollout settles or
// after `FOLLOW_MAX_MS`, whichever comes first. Events and ordinary refreshes take over after that.

/** A bundle's build status captured before a saved change, so a previous outcome is not taken for the new build's. */
export interface BundleBuildBaseline {
  status: string;
  head: string | null;
  builtAt: string | null;
  error: string | null;
  failedAt?: string | null;
  building: boolean;
  attempt?: number | null;
  builtDefinitionHash?: string | null;
  attemptDefinitionHash?: string | null;
  attemptSavedDefinitionHash?: string | null;
  feedRuns: Record<string, number>;
  readAt: number;
}

export interface FollowEffects {
  builds: string[];
  build_definitions?: Record<string, string>;
  build_revisions?: Record<string, string>;
  config_committed_at?: string | null;
  config_epoch?: string | null;
  config_generation?: number | null;
  edge_configs?: Record<string, string>;
  edges: string[];
  none: boolean;
}

/** Extracts `Outcome.effects` from an API write response when present. */
export function extractEffects(outcome: unknown): FollowEffects | undefined {
  if (!outcome || typeof outcome !== "object" || !("effects" in outcome)) return undefined;
  const effects = (outcome as { effects?: FollowEffects | null }).effects;
  return effects ?? undefined;
}

export interface Follow {
  /** Monotonic identity for this follow, preserved when `followEffects` attaches effects. */
  id?: number;
  /** What was saved, for the chain's first stage: "Client entry saved". */
  what: string;
  /** When the follow started (ms). */
  since: number;
  /** When core accepted the followed write (ms), set when a prestarted follow confirms or a post-commit follow starts. */
  acceptedAt?: number;
  /**
   * The configuration core named for each edge just before the save, for the edges whose status
   * was read by then. An edge missing here is judged by `since` instead.
   */
  baseline?: Map<string, string | null>;
  /** What core said the save sets in motion (`Outcome.effects`), once its answer is in. */
  effects?: FollowEffects;
  /** For a bundle change: the bundle's build status read just before the save. */
  bundle?: BundleBuildBaseline;
  /** True while a prestarted follow's write is still in flight (cleared by `followEffects`). */
  pendingWrite?: boolean;
}

/** How long a rollout is polled before the page stops asking and says what is still open. */
export const FOLLOW_MAX_MS = 120_000;
/** How long core is given to publish before an edge with nothing new is called unaffected or unpublished. */
export const SETTLE_MS = 45_000;
export const FOLLOW_POLL_MS = 3_000;

interface KeyState {
  /** Cached displayed follow for `useSyncExternalStore` referential stability. */
  current: Follow | null;
  /** True while the displayed follow or any earlier write on this key is still in flight. */
  hasPending: boolean;
  /** Monotonic ids of in-flight writes reserved via `reserveFollow` (no Follow object yet). */
  reserved: Set<number>;
  /** In-flight pre-started follows (`pendingWrite: true`), keyed by id. */
  pending: Map<number, Follow>;
  /** Committed (or non-pendingWrite pre-started) follows, keyed by id. */
  committed: Map<number, Follow>;
  /** Committed ids whose write has confirmed success (`startFollow(..., expectedId)` or `followEffects`). */
  confirmed: Set<number>;
}

const states = new Map<string, KeyState>();
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((fn) => fn());

let nextFollowId = 0;

function stateOf(key: string): KeyState {
  let st = states.get(key);
  if (!st) {
    st = { current: null, hasPending: false, reserved: new Set(), pending: new Map(), committed: new Map(), confirmed: new Set() };
    states.set(key, st);
  }
  return st;
}

function maxIdOf<T>(map: Map<number, T>): number {
  let max = 0;
  for (const id of map.keys()) if (id > max) max = id;
  return max;
}

function maxIdIn(set: Set<number>): number {
  let max = 0;
  for (const id of set) if (id > max) max = id;
  return max;
}

function pruneCommittedBelow(st: KeyState, id: number) {
  for (const k of st.committed.keys()) {
    if (k < id) {
      st.committed.delete(k);
      st.confirmed.delete(k);
    }
  }
}

function selectDisplayedFollow(st: KeyState, maxPending: number, maxCommitted: number, maxInFlight: number): Follow | null {
  if (maxPending > 0 && maxPending >= maxCommitted) {
    return st.pending.get(maxPending) ?? null;
  }
  if (maxCommitted > maxInFlight) {
    const latest = st.committed.get(maxCommitted) ?? null;
    if (latest && st.confirmed.has(maxCommitted) && !latest.effects?.none) {
      pruneCommittedBelow(st, maxCommitted);
    }
    return latest;
  }
  const curId = st.current?.id;
  if (curId !== undefined) {
    const keep = st.committed.get(curId) ?? st.pending.get(curId);
    if (keep) return keep;
  }
  if (maxPending > 0) return st.pending.get(maxPending) ?? null;
  return maxCommitted > 0 ? (st.committed.get(maxCommitted) ?? null) : null;
}

function hasEarlierInFlight(st: KeyState, displayed: Follow | null): boolean {
  const displayedId = displayed?.id;
  if (displayedId === undefined) return false;
  for (const k of st.pending.keys()) if (k < displayedId) return true;
  for (const k of st.reserved) if (k < displayedId) return true;
  return false;
}

function recompute(key: string, st: KeyState) {
  const maxPending = maxIdOf(st.pending);
  const maxInFlight = Math.max(maxPending, maxIdIn(st.reserved));
  const maxCommitted = maxIdOf(st.committed);
  const next = selectDisplayedFollow(st, maxPending, maxCommitted, maxInFlight);
  const nextPending = Boolean(next?.pendingWrite) || hasEarlierInFlight(st, next);
  const changed = next !== st.current || nextPending !== st.hasPending;
  st.current = next;
  st.hasPending = nextPending;
  if (st.current === null && st.reserved.size === 0 && st.pending.size === 0 && st.committed.size === 0) {
    states.delete(key);
  }
  if (changed) emit();
}

/**
 * Reserves ownership for a write starting on `key` without prematurely showing a rollout banner.
 * Pass the returned id to `startFollow` on success and `endFollow` on failure so competing writes
 * preserve the latest successful save even when a newer write fails (in either completion order).
 */
export function reserveFollow(key: string): number {
  const id = ++nextFollowId;
  const st = stateOf(key);
  st.reserved.add(id);
  recompute(key, st);
  return id;
}

export function startFollow(key: string, follow: Omit<Follow, "since" | "id"> & { since?: number }, expectedId?: number): number {
  const st = stateOf(key);
  const since = follow.since ?? Date.now();
  const acceptedAt = follow.acceptedAt ?? (follow.pendingWrite ? undefined : since);
  if (expectedId !== undefined) {
    if (!st.reserved.has(expectedId)) return expectedId;
    st.reserved.delete(expectedId);
    const entry: Follow = { ...follow, id: expectedId, since, ...(acceptedAt === undefined ? {} : { acceptedAt }) };
    if (entry.pendingWrite) {
      st.pending.set(expectedId, entry);
    } else {
      st.committed.set(expectedId, entry);
      st.confirmed.add(expectedId);
    }
    recompute(key, st);
    return expectedId;
  }
  const id = ++nextFollowId;
  const entry: Follow = { ...follow, id, since, ...(acceptedAt === undefined ? {} : { acceptedAt }) };
  if (entry.pendingWrite) {
    st.pending.set(id, entry);
  } else {
    st.committed.set(id, entry);
  }
  recompute(key, st);
  return id;
}

/** Adds what core said the followed save sets in motion: the edges it changes, the bundles it builds. */
export function followEffects(key: string, effects: Follow["effects"] | null | undefined, id?: number) {
  const st = states.get(key);
  if (!st) return;
  const targetId = id ?? st.current?.id;
  if (targetId === undefined) return;
  const acceptedAt = Date.now();
  const pendingEntry = st.pending.get(targetId);
  if (pendingEntry) {
    st.pending.delete(targetId);
    const updated: Follow = { ...pendingEntry, ...(effects ? { effects } : {}), acceptedAt, pendingWrite: false };
    st.committed.set(targetId, updated);
    st.confirmed.add(targetId);
    recompute(key, st);
    return;
  }
  const committedEntry = st.committed.get(targetId);
  if (!committedEntry) return;
  if (!effects && !committedEntry.pendingWrite) {
    st.confirmed.add(targetId);
    recompute(key, st);
    return;
  }
  const updated: Follow = {
    ...committedEntry,
    ...(effects ? { effects } : {}),
    acceptedAt: committedEntry.pendingWrite ? acceptedAt : (committedEntry.acceptedAt ?? acceptedAt),
    pendingWrite: false,
  };
  st.committed.set(targetId, updated);
  st.confirmed.add(targetId);
  recompute(key, st);
}

export function endFollow(key: string, id?: number) {
  const st = states.get(key);
  if (!st) return;
  if (id === undefined) {
    const had = st.current !== null || st.hasPending;
    st.pending.clear();
    st.committed.clear();
    st.confirmed.clear();
    st.current = null;
    st.hasPending = false;
    if (st.reserved.size === 0) states.delete(key);
    if (had) emit();
    return;
  }
  const removed = st.reserved.delete(id) || st.pending.delete(id) || st.committed.delete(id);
  st.confirmed.delete(id);
  if (removed) recompute(key, st);
}

/**
 * Dismisses the displayed follow (and any older historical follows `<= id`) without cancelling
 * newer in-flight writes reserved or started after it.
 */
export function dismissFollow(key: string, id?: number) {
  const st = states.get(key);
  if (!st) return;
  const cutoff = id ?? st.current?.id;
  if (cutoff === undefined) {
    endFollow(key);
    return;
  }
  let removed = false;
  for (const k of st.reserved) {
    if (k <= cutoff) {
      st.reserved.delete(k);
      removed = true;
    }
  }
  for (const k of st.pending.keys()) {
    if (k <= cutoff) {
      st.pending.delete(k);
      removed = true;
    }
  }
  for (const k of st.committed.keys()) {
    if (k <= cutoff) {
      st.committed.delete(k);
      st.confirmed.delete(k);
      removed = true;
    }
  }
  if (removed) recompute(key, st);
}

/** For tests: nothing is followed. */
export function clearFollows() {
  states.clear();
  emit();
}

function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

/** The change being followed under `key`, if any. */
export function useFollow(key: string): Follow | null {
  return React.useSyncExternalStore(
    subscribe,
    () => states.get(key)?.current ?? null,
    () => null,
  );
}

/** True while the displayed follow or any earlier write on `key` is still in flight. */
export function useFollowPending(key: string): boolean {
  return React.useSyncExternalStore(
    subscribe,
    () => states.get(key)?.hasPending ?? false,
    () => false,
  );
}

/**
 * How a followed change is polled: every `FOLLOW_POLL_MS` until it settles or `FOLLOW_MAX_MS`
 * passed. `late` turns true after `SETTLE_MS`: what has not started by then is said to be
 * unaffected or unpublished rather than "in progress".
 */
export function useFollowClock(follow: Follow | null, settled: boolean): { interval: number | undefined; late: boolean; stopped: boolean } {
  const [now, setNow] = React.useState(() => Date.now());
  const active = follow !== null && !settled && now - follow.since < FOLLOW_MAX_MS;
  React.useEffect(() => {
    if (!active) return;
    const t = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(t);
  }, [active]);
  const age = follow ? now - follow.since : 0;
  return { interval: active ? FOLLOW_POLL_MS : undefined, late: follow !== null && age >= SETTLE_MS, stopped: follow !== null && !settled && age >= FOLLOW_MAX_MS };
}
