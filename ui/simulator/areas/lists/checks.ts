// When a feed provider asks its source for changes, and what came of it. The checks follow from the clock, so that there
// are new ones while the page is open.
import type { FeedProviderDef } from "../../../src/api/types";
import { nextRuns } from "../../../src/lib/cron";
import { random, seedOf } from "../../ids";
import type { Schemas } from "../../routes";
import { DAY, HOUR, iso, MINUTE, SECOND } from "../../time";
import type { ListsState, ProviderState } from "./state";

export interface Check {
  at: number;
  cause: string;
  ok: boolean;
  error: string | null;
  refusal?: Schemas["ArchiveRefusal"];
}

const KEPT = 4 * DAY;

/** How far apart the checks of a provider are that learns when its feeds change, or that waits for messages. */
const period = (p: FeedProviderDef) => (p.trigger?.kind === "sqs" ? 47 : 35 + (seedOf(p.id ?? "") % 7) * 5) * MINUTE;
const anchor = (p: FeedProviderDef) => (seedOf(`checks:${p.id}`) % 2000) * SECOND;

/** The next checks after a moment, oldest first. */
function following(p: FeedProviderDef, at: number, count: number): number[] {
  if (p.trigger?.kind === "cron") return (nextRuns(p.trigger.cron, count, new Date(at)) ?? []).map((d) => d.getTime());
  const first = Math.floor((at - anchor(p)) / period(p) + 1) * period(p) + anchor(p);
  return Array.from({ length: count }, (_, i) => first + i * period(p));
}

/** The checks that the schedule had in a time, newest first. */
function scheduled(p: FeedProviderDef, from: number, to: number): number[] {
  const out: number[] = [];
  for (let next = following(p, from, 50); next.length > 0; next = following(p, next.at(-1) ?? to, 50)) {
    out.push(...next.filter((at) => at <= to));
    if ((next.at(-1) ?? to) >= to) break;
  }
  return out.reverse();
}

/** A source that is down is asked again after 2, 4, 8, … minutes, and then every hour. */
function retries(since: number, now: number): number[] {
  const out: number[] = [];
  for (let at = since, wait = 2 * MINUTE; at <= now; at += wait, wait = Math.min(wait * 2, HOUR)) out.push(at);
  return out.reverse();
}

const isOff = (p: FeedProviderDef) => p.enabled === false;

/** What the schedule asked up to a moment. */
function regular(p: FeedProviderDef, { outages }: ProviderState, from: number, to: number): Check[] {
  const sqs = p.trigger?.kind === "sqs";
  // Now and then no message comes for an hour.
  const causeOf = (n: number) => (n % 9 === 8 ? "backstop" : "sqs");
  return scheduled(p, from, to).map((at, n) => {
    const down = outages.find((o) => at >= o.from && at < o.to);
    return { at, cause: sqs ? causeOf(n) : "trigger", ok: !down, error: down?.error ?? null };
  });
}

/** Newest first. */
export function checksOf(s: ListsState, id: string): Check[] {
  const p = s.core.config["feed-providers"].get(id);
  const state = s.providers.get(id);
  if (!p || !state) return [];
  const now = s.core.now();
  const from = Math.max(now - KEPT, state.since);
  const waits = isOff(p) || s.waitsFor(p.module) !== null;
  const failing = waits ? undefined : state.failing;
  const last = waits ? (state.stoppedAt ?? 0) : (failing?.since ?? now);
  const failed = failing ? retries(failing.since, now) : [];
  const cause = p.trigger?.kind === "sqs" ? "sqs" : "trigger";
  return [
    ...state.extra.filter((c) => c.at >= from),
    ...failed.map((at): Check => ({ at, cause, ok: false, error: failing?.error ?? null, refusal: failing?.refusal })),
    ...regular(p, state, from, Math.min(last, now)),
  ].filter((c) => !s.core.wasDown(c.at)).sort((a, b) => b.at - a.at);
}

/** When the next check is due. */
export function nextCheck(s: ListsState, id: string): string | null {
  const p = s.core.config["feed-providers"].get(id);
  const state = s.providers.get(id);
  if (!p || !state || isOff(p) || s.waitsFor(p.module) !== null) return null;
  const now = s.core.now();
  if (state.pausedUntil && state.pausedUntil > now) return iso(state.pausedUntil);
  if (!state.failing) {
    const [next] = following(p, now, 1);
    return next === undefined ? null : iso(next);
  }
  const [last = now, before = now - HOUR] = retries(state.failing.since, now);
  return iso(last + Math.min(2 * (last - before), HOUR));
}

export function checkView(c: Check): Schemas["ProviderCheckView"] {
  const slow = c.error?.includes("timed out") === true;
  return {
    // Ids only grow.
    id: Math.floor(c.at / SECOND), t: iso(c.at), cause: c.cause, ok: c.ok, error: c.error,
    duration_ms: slow ? 30_000 : 380 + (Number.parseInt(random(`took:${c.at}`, 4), 16) % 240),
    archive_refusal: c.refusal ?? null,
  };
}

