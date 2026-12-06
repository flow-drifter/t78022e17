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

export interface Follow {
  /** Monotonic identity for this follow, preserved when `followEffects` attaches effects. */
  id?: number;
  /** What was saved, for the chain's first stage: "Client entry saved". */
  what: string;
  /** When it was saved (ms). A version named after this is the change's. */
  since: number;
  /**
   * The configuration core named for each edge just before the save, for the edges whose status
   * was read by then. An edge missing here is judged by `since` instead.
   */
  baseline?: Map<string, string | null>;
  /** What core said the save sets in motion (`Outcome.effects`), once its answer is in. */
  effects?: {
    builds: string[];
    build_definitions?: Record<string, string>;
    build_revisions?: Record<string, string>;
    edges: string[];
    none: boolean;
  };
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

const follows = new Map<string, Follow>();
/** Latest writer id that reserved or started a follow under `key` (prevents older in-flight writes from replacing newer follows). */
const owners = new Map<string, number>();
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((fn) => fn());

let nextFollowId = 0;

/**
 * Reserves ownership for a write starting on `key` without prematurely showing a rollout banner.
 * Pass the returned id to `startFollow` on success and `endFollow` on failure so an older write
 * finishing late cannot overwrite or clear a newer writer's follow.
 */
export function reserveFollow(key: string): number {
  const id = ++nextFollowId;
  owners.set(key, id);
  return id;
}

export function startFollow(key: string, follow: Omit<Follow, "since" | "id"> & { since?: number }, expectedId?: number): number {
  if (expectedId !== undefined) {
    if (owners.get(key) !== expectedId) return expectedId;
    follows.set(key, { ...follow, id: expectedId, since: follow.since ?? Date.now() });
    emit();
    return expectedId;
  }
  const id = ++nextFollowId;
  owners.set(key, id);
  follows.set(key, { ...follow, id, since: follow.since ?? Date.now() });
  emit();
  return id;
}

/** Adds what core said the followed save sets in motion: the edges it changes, the bundles it builds. */
export function followEffects(key: string, effects: Follow["effects"] | null | undefined, id?: number) {
  const f = follows.get(key);
  if (!f) return;
  if (id !== undefined && (f.id !== id || owners.get(key) !== id)) return;
  if (!effects && !f.pendingWrite) return;
  follows.set(key, { ...f, ...(effects ? { effects } : {}), pendingWrite: false });
  emit();
}

export function endFollow(key: string, id?: number) {
  if (id === undefined) {
    owners.delete(key);
    if (follows.delete(key)) emit();
    return;
  }
  const cur = follows.get(key);
  if (cur?.id === id) {
    if (owners.get(key) === id) owners.delete(key);
    follows.delete(key);
    emit();
  } else if (owners.get(key) === id) {
    if (cur?.id !== undefined) owners.set(key, cur.id);
    else owners.delete(key);
  }
}

/** For tests: nothing is followed. */
export function clearFollows() {
  follows.clear();
  owners.clear();
  emit();
}

/** The change being followed under `key`, if any. */
export function useFollow(key: string): Follow | null {
  return React.useSyncExternalStore(
    (fn) => {
      listeners.add(fn);
      return () => void listeners.delete(fn);
    },
    () => follows.get(key) ?? null,
    () => null,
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
