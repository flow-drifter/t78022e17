import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueries } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { readOrder } from "@/api/order";
import { qk, useEdges } from "@/api/queries";
import type { components } from "@/api/schema";
import type { BundleDetail, EdgeStatusView, EdgeView } from "@/api/types";
import { SafeText } from "@/components/patterns/text";
import { RolloutChain, EdgeRolloutList, appliedStage, type EdgeRollout, type Stage } from "@/components/patterns/rollout";
import { Button } from "@/components/ui/button";
import { formatRelative } from "@/lib/format";
import { ROLLOUT_REASON, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { FOLLOW_MAX_MS, dismissFollow, startFollow, useFollow, useFollowClock, useFollowPending, type BundleBuildBaseline, type Follow } from "./follow";

// Where a change is on its way to the edges (DESIGN §6.4), as core states it (API-NEEDS A-3): each
// edge's status carries its rollout items (published, applied, state and why not), the same items
// as a bundle's `edges` and `GET /rollout`. A save's `effects` name the edges whose configuration
// it changes, so an edge it does not concern is said to be unaffected.

type FleetEdge = components["schemas"]["EdgeRollout"];
export type RolloutItem = components["schemas"]["RolloutItem"];

export interface EdgeStatuses {
  edges: EdgeView[] | undefined;
  /** By edge id; an edge whose status could not be read is absent. */
  statuses: Map<string, EdgeStatusView>;
  loading: boolean;
  /** Edges whose status read failed: their state is "not confirmed", never "applied". */
  unread: string[];
  error: unknown;
}

/** Every edge with its status. `refetchInterval` follows a rollout while it is in progress. */
export function useEdgeStatuses(refetchInterval?: number): EdgeStatuses {
  const edges = useEdges(refetchInterval);
  const ids = React.useMemo(() => (edges.data ?? []).map((e) => e.id ?? "").filter(Boolean), [edges.data]);
  const results = useQueries({
    queries: ids.map((id) => ({
      queryKey: qk.edgeStatus(id),
      queryFn: ({ signal }: { signal: AbortSignal }) => unwrap(client.GET("/api/ui/v1/edges/{id}/status", { params: { path: { id } }, signal })),
      refetchInterval,
    })),
  });
  const statuses = new Map<string, EdgeStatusView>();
  const unread: string[] = [];
  results.forEach((r, i) => {
    const id = ids[i];
    if (id === undefined) return;
    if (r.data) statuses.set(id, r.data);
    else if (r.error) unread.push(id);
  });
  return { edges: edges.data, statuses, loading: edges.isPending || results.some((r) => r.isPending), unread, error: edges.error };
}

/** An edge's status as a rollout row (the edge's own page reads its status, which carries the same items). */
export function rolloutOfStatus(st: EdgeStatusView): FleetEdge {
  return { ...st.rollout, edge: st.edge, name: st.name, online: st.online, last_seen: st.last_seen ?? null, activation: st.activation ?? null };
}

/** One rollout item in words: applied since when, or why not yet. */
export function itemRollout(item: RolloutItem, edge: Pick<FleetEdge, "online" | "last_seen">): Pick<EdgeRollout, "state" | "reason" | "offline"> {
  if (item.state === "applied") return { state: "applied", reason: item.applied_at ? `since ${formatRelative(item.applied_at)}` : undefined };
  const offline = !edge.online || item.reason === "offline";
  if (offline) return { state: item.state === "failed" ? "failed" : "pending", offline: true, reason: edge.last_seen ? `Offline, last seen ${formatRelative(edge.last_seen)}. It applies this when it reconnects.` : "Offline: it has not connected yet. It applies this when it connects." };
  const why = item.reason ? term(ROLLOUT_REASON, item.reason) : null;
  const detail = item.detail ? ` ${escapeControl(item.detail)}` : "";
  const mixed = item.mixed ? " It runs parts of more than one version of it meanwhile." : "";
  if (item.state === "failed") return { state: "failed", reason: `${why?.help ?? "The edge could not apply it."}${detail}${mixed}` };
  if (item.state === "unconfirmed") return { state: "unconfirmed", reason: `${why?.help ?? "The edge has not said whether it runs it."}${detail}${mixed}` };
  const since = item.published_at ? `Published ${formatRelative(item.published_at)}. ` : "";
  return { state: "pending", reason: `${since}${why?.help ?? "The edge has not confirmed it yet."}${detail}${mixed}` };
}

function edgeLink(e: EdgeView) {
  return (
    <Link to="/edges/$edgeId" params={{ edgeId: e.id ?? "" }} className="underline underline-offset-2">
      <SafeText>{e.name || e.id}</SafeText>
    </Link>
  );
}

/** The configuration core names for each edge whose rollout is read: taken just before a save. */
export function configBaseline(s: EdgeStatuses): Map<string, string | null> {
  const m = new Map<string, string | null>();
  for (const [id, st] of s.statuses) m.set(id, st.rollout.config?.published ?? null);
  return m;
}

/** The bundle's build status read just before a save, so a previous failure or build is not taken for the new one's outcome. */
export function bundleBaseline(d: BundleDetail | undefined): BundleBuildBaseline | undefined {
  if (!d) return undefined;
  return {
    status: d.status,
    head: d.head ?? null,
    builtAt: d.built_at ?? null,
    error: d.error ?? null,
    failedAt: d.failed_at ?? null,
    building: d.building,
    attempt: d.attempt ?? null,
    builtDefinitionHash: d.built_definition_hash ?? null,
    attemptDefinitionHash: d.attempt_definition_hash ?? null,
    attemptSavedDefinitionHash: d.attempt_saved_definition_hash ?? null,
    feedRuns: { ...d.feed_runs },
    readAt: readOrder(d),
  };
}

/** Starts following a configuration change saved now, from what the edges were served before it. */
export function followConfigChange(key: string, what: string, before: EdgeStatuses, extra?: Pick<Follow, "bundle" | "pendingWrite">): number {
  return startFollow(key, { what, baseline: configBaseline(before), pendingWrite: true, ...extra });
}

/** Whether `follow` and `status` belong to the same Core process epoch (or epoch is omitted). */
function sameConfigEpoch(follow: Follow, status: EdgeStatusView): boolean {
  const followEpoch = follow.effects?.config_epoch;
  const statusEpoch = status.config_epoch;
  return !followEpoch || !statusEpoch || followEpoch === statusEpoch;
}

function isPublishedAtOrAfterWrite(follow: Follow, item: RolloutItem): boolean {
  const committedAt = follow.effects?.config_committed_at ? Date.parse(follow.effects.config_committed_at) : Number.NaN;
  const acceptedAt = Number.isFinite(committedAt) ? committedAt : (follow.acceptedAt ?? follow.since);
  const at = Date.parse(item.published_at);
  return Number.isFinite(at) && at >= acceptedAt;
}

function targetConfigRelation(follow: Follow, targetConfig: string, item: RolloutItem, status: EdgeStatusView): "exact" | "superseded" | "waiting" {
  const sameEpoch = sameConfigEpoch(follow, status);
  const targetGen = follow.effects?.config_generation;
  const publishedGen = status.config_generation;
  if (sameEpoch) {
    if (typeof targetGen === "number" && typeof publishedGen === "number" && publishedGen < targetGen) {
      return "waiting";
    }
    if (item.published === targetConfig) return "exact";
    const newerGen = typeof targetGen === "number" && typeof publishedGen === "number" && publishedGen >= targetGen;
    return newerGen ? "superseded" : "waiting";
  }
  if (!isPublishedAtOrAfterWrite(follow, item)) return "waiting";
  return item.published === targetConfig ? "exact" : "superseded";
}

/** How the configuration core names for an edge relates to the followed save. */
function configRelation(follow: Follow | null | undefined, edge: string, item: RolloutItem, status: EdgeStatusView): "exact" | "superseded" | "waiting" {
  if (!follow) return "exact";
  // When core reported the exact configuration id produced by this save, confirm that exact id
  // OR a causally newer published configuration (within the same process epoch via monotonic
  // generation, or across a Core restart via post-save publication timestamp) so a later save
  // that supersedes this target settles when the newer configuration applies without claiming
  // the superseded settings remained untouched. Do not reject an already-published successor
  // (`publishedGen >= targetGen`) when a still-later configuration is held.
  const targetConfig = follow.effects?.edge_configs?.[edge];
  if (targetConfig) return targetConfigRelation(follow, targetConfig, item, status);
  // Known before the save: any other configuration is the new one. Not read by then (the save
  // came before the rollout did): a configuration published after the save is.
  if (follow.baseline?.has(edge)) {
    return follow.baseline.get(edge) !== item.published ? "exact" : "waiting";
  }
  const at = Date.parse(item.published_at);
  return Number.isFinite(at) && at >= follow.since - 2_000 ? "exact" : "waiting";
}

/** Core's hold reason for `edge` when positively tied to `follow`'s epoch and generation. */
function heldForFollow(follow: Follow | null | undefined, status: EdgeStatusView) {
  if (!follow || !status.config_held) return null;
  const followEpoch = follow.effects?.config_epoch ?? null;
  const statusEpoch = status.config_epoch ?? null;
  if (followEpoch !== statusEpoch) return null;
  const targetGen = follow.effects?.config_generation;
  const heldGen = status.config_held_generation;
  if (typeof targetGen !== "number" || typeof heldGen !== "number") return null;
  return heldGen >= targetGen ? status.config_held : null;
}

function waitingConfigReason(follow: Follow, late: boolean): string {
  if (late && !follow.effects) {
    return "Core published no new configuration to this edge after the save. Either the change does not concern this edge, or core has not published it; the edge's page shows what it runs.";
  }
  if (follow.effects && follow.effects.builds.length > 0) {
    return "Waiting for the bundles this change builds again; core publishes the new configuration once they are built.";
  }
  return "Waiting for core to publish the new configuration to this edge…";
}

function heldOrUnconfirmed(
  base: Pick<EdgeRollout, "edge" | "name" | "link">,
  online: boolean,
  held: { message: string } | null,
  fallbackReason: string,
): EdgeRollout {
  if (held) return { ...base, state: "failed", held: true, published: false, offline: !online, reason: held.message };
  return { ...base, state: "unconfirmed", published: false, offline: !online, reason: fallbackReason };
}

function edgeConfigRollout(e: EdgeView, s: EdgeStatuses, follow: Follow | null | undefined, late: boolean): EdgeRollout {
  const id = e.id ?? "";
  const base = { edge: id, name: e.name || id, link: edgeLink(e) };
  const status = s.statuses.get(id);
  if (!status) {
    const reason = s.unread.includes(id) ? "Its status could not be read." : "Reading its status…";
    return { ...base, state: "unconfirmed", published: false, reason };
  }
  const st = rolloutOfStatus(status);
  if (follow?.effects && !follow.effects.edges.includes(id)) {
    return { ...base, state: "applied", published: true, reason: "Not affected: this change leaves its configuration as it is." };
  }
  const held = heldForFollow(follow, status);
  const c = st.config;
  if (!c?.published) {
    return heldOrUnconfirmed(base, st.online, held, "Core has not published a configuration to this edge.");
  }
  const relation = configRelation(follow, id, c, status);
  if (follow && relation === "waiting") {
    return heldOrUnconfirmed(base, st.online, held, waitingConfigReason(follow, late));
  }
  const out = itemRollout(c, st);
  if (relation === "superseded" && out.state === "applied") {
    return { ...base, ...out, published: true, reason: "Superseded by a newer configuration." };
  }
  return { ...base, ...out, published: true };
}

/**
 * Each edge's state for the configuration (profiles, clients, listeners, settings). With a
 * `follow` an edge counts only once core names a configuration newer than the save: the old one
 * says nothing about this change. When the save's `effects` are known, an edge they leave out is
 * unaffected, as core worked it out; without them, `late` (core had time to publish) says an
 * edge with nothing new is unaffected or unpublished, not "in progress".
 */
export function configRollout(s: EdgeStatuses, follow?: Follow | null, late = false): EdgeRollout[] {
  return (s.edges ?? []).map((e) => edgeConfigRollout(e, s, follow, late));
}

/** Nothing more will happen soon: every edge applied, terminal edge failure, or offline. Recoverable Core holds stay unsettled so polling can confirm recovery. */
export function rolloutSettled(list: EdgeRollout[]): boolean {
  return list.length > 0 && list.every((e) => e.state === "applied" || (e.state === "failed" && !e.held) || (e.state === "pending" && e.offline === true));
}

/**
 * Each edge's state for one bundle (`BundleDetail.edges`, core's rollout items): an edge absent
 * from it does not use the bundle.
 */
export function bundleRollout(s: Pick<EdgeStatuses, "edges">, head: string | null | undefined, items: Record<string, RolloutItem>): EdgeRollout[] {
  const out: EdgeRollout[] = [];
  for (const e of s.edges ?? []) {
    const id = e.id ?? "";
    if (!Object.hasOwn(items, id)) continue;
    const item = items[id];
    if (!item) continue;
    const base = { edge: id, name: e.name || id, link: edgeLink(e) };
    if (!head || !item.published) out.push({ ...base, state: "pending", reason: "There is no built version to deliver yet." });
    else if (item.published !== head) out.push({ ...base, state: "pending", reason: "Its configuration still names an older version; core publishes the new one next." });
    else out.push({ ...base, ...itemRollout(item, { online: item.reason !== "offline", last_seen: null }) });
  }
  return out;
}

/** One version core names for an edge: its configuration, a bundle, or a lookup provider's verdict set. */
export interface EdgeVersion extends EdgeRollout {
  kind: string;
  /** The bundle or the lookup provider; empty for the configuration. */
  target: string;
  /** The version's id. */
  version: string;
  namedAt: string;
}

const VERSION_KIND: Record<string, string> = { config: "Configuration", bundle: "Bundle", verdict_set: "Lookup verdicts", secrets: "Secrets" };

/**
 * What core published to one edge and whether the edge reports running it: one row per version
 * its status names (the configuration, each bundle, each lookup provider's verdict set, its
 * secrets), for the edge's own page. "Failed" is said only when the edge reported that it could
 * not apply exactly that version; a version it has not confirmed is "not applied yet", never
 * failed.
 */
export function edgeVersions(st: EdgeStatusView): EdgeVersion[] {
  const r = rolloutOfStatus(st);
  const items = [...(r.config ? [r.config] : []), ...r.bundles, ...r.verdict_sets, ...(r.secrets ? [r.secrets] : [])];
  return items
    .map((n): EdgeVersion => {
      const what = VERSION_KIND[n.kind] ?? n.kind.replace(/_/g, " ");
      const base = {
        edge: `${n.kind}:${n.target}`,
        kind: n.kind,
        target: n.target,
        version: n.published,
        namedAt: n.published_at,
        name: n.target ? `${what} ${n.target}` : what,
        link:
          n.kind === "bundle" ? (
            <>
              {what}{" "}
              <Link to="/bundles/$bundleId" params={{ bundleId: n.target }} className="underline underline-offset-2">
                <SafeText mono>{n.target}</SafeText>
              </Link>
            </>
          ) : n.target ? (
            <>
              {what} <SafeText mono>{n.target}</SafeText>
            </>
          ) : undefined,
      };
      return { ...base, ...itemRollout(n, r) };
    })
    .sort((a, b) => Number(b.kind === "config") - Number(a.kind === "config") || a.kind.localeCompare(b.kind) || a.target.localeCompare(b.target));
}

/** Published, from the edges' states: done when core names the version for every edge that uses it. */
export function publishedStage(list: EdgeRollout[], publishedCount: number): Stage {
  if (list.length === 0) return { id: "published", state: "waiting", detail: "No edge uses it" };
  const detail = `To ${publishedCount} of ${list.length} ${list.length === 1 ? "edge" : "edges"}`;
  let state: Stage["state"] = "waiting";
  if (publishedCount === list.length) state = "done";
  else if (list.some((e) => e.held)) state = "failed";
  else if (publishedCount > 0) state = "active";
  return { id: "published", state, detail };
}

/**
 * A saved configuration change on its way to the edges, followed under `followKey`
 * (features/rollout/follow.ts) until the reader dismisses it. Nothing is rendered when no change
 * is followed under that key.
 */
export function ConfigRollout({ followKey, title = "Delivery to edges" }: { followKey: string; title?: string }) {
  const follow = useFollow(followKey);
  const followPending = useFollowPending(followKey);
  const pendingWrite = Boolean(follow?.pendingWrite) || followPending;
  const followId = follow ? (follow.id ?? follow.since) : null;
  const noDelivery = follow !== null && !pendingWrite && follow.effects?.none === true;
  // Read once without the follow's clock to know whether the rollout settled, then poll while it has not.
  const [track, setTrack] = React.useState<{ followId: number | null; settled: boolean }>({ followId: null, settled: false });
  const reset = track.followId !== followId;
  const settled = noDelivery || (reset ? false : track.settled);
  const clock = useFollowClock(follow, settled);
  const s = useEdgeStatuses(clock.interval);
  if (!follow) return null;
  const list = configRollout(s, follow, clock.late);
  const now = noDelivery || (!pendingWrite && rolloutSettled(list));
  if (reset || now !== track.settled) setTrack({ followId, settled: now });
  const applied = appliedStage(list);
  const published = list.filter((e) => e.published === true).length;
  const stages: Stage[] = [{ id: "saved", state: "done", detail: follow.what }, publishedStage(list, published), applied];
  return (
    <section className="space-y-3 rounded-lg border bg-card p-4" data-slot="config-rollout" aria-label={title}>
      <div className="flex items-start justify-between gap-2">
        <h2 className="text-section font-semibold">{title}</h2>
        <Button type="button" variant="ghost" size="sm" onClick={() => dismissFollow(followKey, follow.id)}>
          Dismiss
        </Button>
      </div>
      <RolloutChain stages={stages} />
      <EdgeRolloutList edges={list} />
      {clock.stopped && (
        <p role="status" className="text-small text-muted-foreground">
          This page stopped checking after {Math.round(FOLLOW_MAX_MS / 60_000)} minutes. The edges above show their last known state; each edge&apos;s page shows what it runs now.
        </p>
      )}
    </section>
  );
}
