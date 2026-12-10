import * as React from "react";
import type { components } from "@/api/schema";

// Following a change to the edges after a save (DESIGN §6.4). One mechanism for every kind of
// change: the page that saves calls `startFollow` under a key; whichever page shows the object
// next (the same one, or the one the save navigates to) reads it with `useFollow` and shows the
// rollout until the reader dismisses it. Polling is bounded: it stops when the rollout settles or
// after `FOLLOW_MAX_MS`, whichever comes first. Events and ordinary refreshes take over after that.

export interface Follow {
  /** What was saved, for the chain's first stage: "Client entry saved". */
  what: string;
  /** When it was saved (ms). A version named after this is the change's. */
  since: number;
  /**
   * The configuration core named for each edge just before the save, for the edges whose status
   * was read by then. An edge missing here is judged by `since` instead.
   */
  baseline?: Map<string, string | null>;
  /**
   * For a bundle's change: the bundle's `attempt` read before the save. A failed build is this
   * change's outcome only when it is a later attempt; an earlier failure says nothing about it.
   */
  attempt?: number;
  /** What core said the save sets in motion (`Outcome.effects`), once its answer is in. */
  effects?: components["schemas"]["Effects"];
}

/** How long a rollout is polled before the page stops asking and says what is still open. */
export const FOLLOW_MAX_MS = 120_000;
/** How long core is given to publish before an edge with nothing new is called unaffected or unpublished. */
export const SETTLE_MS = 45_000;
export const FOLLOW_POLL_MS = 3_000;

const follows = new Map<string, Follow>();
/** How many changes were followed under each key: a save started is counted, its effects or its dismissal are not. */
const starts = new Map<string, number>();
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((fn) => fn());

/** Follows a change under `key`, in place of any other; answers the follow, for `followEffects` and `endFollow`. */
export function startFollow(key: string, follow: Omit<Follow, "since"> & { since?: number }): Follow {
  const started = { ...follow, since: follow.since ?? Date.now() };
  follows.set(key, started);
  starts.set(key, (starts.get(key) ?? 0) + 1);
  emit();
  return started;
}

/**
 * Adds what core said the followed save `of` sets in motion: the edges it changes, the bundles it
 * builds. A save another one replaced under `key` meanwhile is no longer followed: its answer
 * leaves the other save's follow as it is.
 */
export function followEffects(key: string, effects: Follow["effects"] | null | undefined, of: Follow) {
  if (!effects || follows.get(key) !== of) return;
  follows.set(key, { ...of, effects });
  emit();
}

/** How many changes were followed under `key` so far: one more once another save starts following there. */
export function followStarts(key: string): number {
  return starts.get(key) ?? 0;
}

/** Stops following under `key`; with `of`, only while `of` is the change followed there. */
export function endFollow(key: string, of?: Follow) {
  if (of !== undefined && follows.get(key) !== of) return;
  if (follows.delete(key)) emit();
}

/** For tests: nothing is followed. */
export function clearFollows() {
  follows.clear();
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
