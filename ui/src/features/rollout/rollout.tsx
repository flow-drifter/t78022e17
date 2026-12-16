import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueries } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { qk, useEdges } from "@/api/queries";
import type { components } from "@/api/schema";
import type { EdgeStatusView, EdgeView } from "@/api/types";
import { SafeText } from "@/components/patterns/text";
import { RolloutChain, EdgeRolloutList, appliedStage, type EdgeRollout, type Stage } from "@/components/patterns/rollout";
import { Button } from "@/components/ui/button";
import { formatRelative } from "@/lib/format";
import { ROLLOUT_REASON, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { FOLLOW_MAX_MS, endFollow, startFollow, useFollow, useFollowClock, type Follow } from "./follow";
import { EdgeLink } from "@/features/edges/edge-link";

// Where a change is on its way to the edges (DESIGN §6.4), as core states it (API-NEEDS A-3): each
// edge's status carries its rollout items (published, applied, state and why not), the same items
// as a bundle's `edges` and `GET /rollout`. A save's `effects` name the edges whose configuration
// it changes, and those core can't render it for (blocked), so an edge it does not concern is said
// to be unaffected.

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
    <EdgeLink edge={e.id ?? ""} className="underline underline-offset-2">
      <SafeText>{e.name || e.id}</SafeText>
    </EdgeLink>
  );
}

/** The configuration core names for each edge whose rollout is read: taken just before a save. */
export function configBaseline(s: EdgeStatuses): Map<string, string | null> {
  const m = new Map<string, string | null>();
  for (const [id, st] of s.statuses) m.set(id, st.rollout.config?.published ?? null);
  return m;
}

/**
 * Starts following a configuration change saved now, from what the edges were served before it;
 * answers the follow, for the save's `followEffects` and `endFollow`.
 */
export function followConfigChange(key: string, what: string, before: EdgeStatuses, from?: Partial<Pick<Follow, "attempt" | "since">>): Follow {
  return startFollow(key, { what, baseline: configBaseline(before), ...from });
}

/** Whether the configuration core names for an edge now holds the followed save. */
function isNewConfig(follow: Follow, edge: string, item: RolloutItem, status: EdgeStatusView): boolean {
  // Until core's answer says at which revision the save was made, no configuration is known to
  // hold it: one published since the baseline may come from an earlier change this page had not
  // read yet (#251).
  const effects = follow.effects;
  const revision = effects?.revision;
  if (!effects || revision == null) return false;
  // Core said which configuration the save gives this edge: that configuration, or one core
  // rendered at the save's revision or later (a newer change on top of it). Another one, even one
  // published after the save was sent, is not the save's.
  const target = effects.edge_configs[edge];
  if (target !== undefined) return item.published === target || (status.config_revision ?? -1) >= revision;
  // Core could not render the save for this edge: one it rendered at the save's revision or later
  // holds the save, whatever its id (a later change may have restored the old configuration).
  if (Object.hasOwn(effects.blocked, edge)) return (status.config_revision ?? -1) >= revision;
  // No new id yet (it comes once the save's builds are in): a configuration rendered before the
  // save's revision is not the save's, whatever else was published since the baseline.
  if ((status.config_revision ?? -1) < revision) return false;
  // Known before the save: any other configuration is the new one. Not read by then (the save
  // came before the rollout did): a configuration published after the save is.
  if (follow.baseline?.has(edge)) return follow.baseline.get(edge) !== item.published;
  const at = Date.parse(item.published_at);
  return Number.isFinite(at) && at >= follow.since - 2_000;
}

/** Why an edge's configuration says nothing about the followed save yet. */
function waitingReason(follow: Follow, status: EdgeStatusView, late: boolean): string {
  if (status.config_held) return `${escapeControl(status.config_held.message)}.`;
  if (late && !follow.effects) return "Core did not say which configuration holds this change, so whether this edge runs it is not confirmed; the edge's page shows what it runs.";
  if (follow.effects && follow.effects.builds.length > 0) return "Waiting for the bundles this change builds again; core publishes the new configuration once they are built.";
  return "Waiting for core to publish the new configuration to this edge…";
}

/**
 * Why core can't render the followed save for an edge, from the save's `effects`: until the
 * edge's status names a configuration core rendered at the save's revision or later.
 */
function renderFailure(follow: Follow | null | undefined, edge: string, status: EdgeStatusView | undefined): string | undefined {
  const effects = follow?.effects;
  if (!effects || !Object.hasOwn(effects.blocked, edge)) return undefined;
  if (effects.revision != null && (status?.config_revision ?? -1) >= effects.revision) return undefined;
  return effects.blocked[edge];
}

/**
 * Each edge's state for the configuration (profiles, clients, settings). With a
 * `follow` an edge counts only once core names a configuration newer than the save: the old one
 * says nothing about this change. When the save's `effects` are known, an edge they name blocked
 * stays unconfirmed with the render failure until its status names a configuration rendered at
 * the save's revision or later, and an edge they leave out is unaffected, as core
 * worked it out; without them no edge is confirmed, and `late` (core had time to answer) says
 * so rather than "in progress".
 */
export function configRollout(s: EdgeStatuses, follow?: Follow | null, late = false): EdgeRollout[] {
  return (s.edges ?? []).map((e): EdgeRollout => {
    const id = e.id ?? "";
    const base = { edge: id, name: e.name || id, link: edgeLink(e) };
    const status = s.statuses.get(id);
    const failure = renderFailure(follow, id, status);
    if (failure !== undefined) return { ...base, state: "unconfirmed", offline: status ? !status.online : undefined, reason: `Core can't render this change for it: ${escapeControl(failure)}.` };
    if (!status) return { ...base, state: "unconfirmed", reason: s.unread.includes(id) ? "Its status could not be read." : "Reading its status…" };
    const st = rolloutOfStatus(status);
    if (follow?.effects && !follow.effects.edges.includes(id) && !Object.hasOwn(follow.effects.blocked, id)) return { ...base, state: "applied", reason: "Not affected: this change leaves its configuration as it is." };
    const c = st.config;
    if (!c?.published) return { ...base, state: "unconfirmed", offline: !st.online, reason: status.config_held ? `${escapeControl(status.config_held.message)}.` : "Core has not published a configuration to this edge." };
    if (follow && !isNewConfig(follow, id, c, status)) {
      return {
        ...base,
        state: "unconfirmed",
        offline: !st.online,
        reason: waitingReason(follow, status, late),
      };
    }
    return { ...base, ...itemRollout(c, st) };
  });
}

/** Nothing more will happen soon: every edge applied, or the only ones left are offline. */
export function rolloutSettled(list: EdgeRollout[]): boolean {
  return list.length > 0 && list.every((e) => e.state === "applied" || e.state === "failed" || (e.state === "pending" && e.offline === true));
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
  return { id: "published", state: publishedCount === list.length ? "done" : publishedCount > 0 ? "active" : "waiting", detail };
}

/**
 * A saved configuration change on its way to the edges, followed under `followKey`
 * (features/rollout/follow.ts) until the reader dismisses it. Nothing is rendered when no change
 * is followed under that key.
 */
export function ConfigRollout({ followKey, title = "Delivery to edges" }: { followKey: string; title?: string }) {
  const follow = useFollow(followKey);
  // Read once without the follow's clock to know whether the rollout settled, then poll while it has not.
  const [settled, setSettled] = React.useState(false);
  const clock = useFollowClock(follow, settled);
  const s = useEdgeStatuses(clock.interval);
  if (!follow) return null;
  const list = configRollout(s, follow, clock.late);
  const now = rolloutSettled(list);
  if (now !== settled) setSettled(now);
  const applied = appliedStage(list);
  const published = list.filter((e) => e.state === "applied" || e.state === "pending").length;
  const stages: Stage[] = [{ id: "saved", state: "done", detail: follow.what }, publishedStage(list, published), applied];
  return (
    <section className="space-y-3 rounded-lg border bg-card p-4" data-slot="config-rollout" aria-label={title}>
      <div className="flex items-start justify-between gap-2">
        <h2 className="text-section font-semibold">{title}</h2>
        <Button type="button" variant="ghost" size="sm" onClick={() => endFollow(followKey)}>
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
