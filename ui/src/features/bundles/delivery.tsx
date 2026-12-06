import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { SafeText } from "@/components/patterns/text";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { EdgeRolloutList, RolloutChain, appliedStage, type Stage } from "@/components/patterns/rollout";
import { ModeBadge } from "@/components/patterns/status";
import { JOB_KIND, reportOver, useJobReports, type JobReport } from "@/api/events";
import { readOrder } from "@/api/order";
import { qk, useEntities } from "@/api/queries";
import type { BundleDef, BundleDetail, ProfileDef } from "@/api/types";
import { formatRelative } from "@/lib/format";
import { BUNDLE_PURPOSE, label } from "@/lib/terms";
import { FOLLOW_MAX_MS, endFollow, useFollow, useFollowClock, type BundleBuildBaseline, type Follow } from "@/features/rollout/follow";
import { bundleBaseline, bundleRollout, configRollout, publishedStage, rolloutSettled, useEdgeStatuses } from "@/features/rollout/rollout";
import { parseBuildRequestId, type BuildAsk, type BuildProgress } from "./data";

/** How a profile uses a bundle: it blocks with it, allows with it, or has it on trial. */
export type BundleUse = "block" | "allow" | "trial";

export function profilesUsing(bundle: string, profiles: ProfileDef[]): { profile: ProfileDef; use: BundleUse }[] {
  const out: { profile: ProfileDef; use: BundleUse }[] = [];
  for (const p of profiles) {
    if ((p.block ?? []).includes(bundle)) out.push({ profile: p, use: "block" });
    if ((p.allow ?? []).includes(bundle)) out.push({ profile: p, use: "allow" });
    if ((p.trial_bundles ?? []).includes(bundle)) out.push({ profile: p, use: "trial" });
  }
  return out;
}

const USE_LABEL: Record<BundleUse, string> = { block: "Blocks for", allow: "Allows for", trial: "On trial in" };

/** Which profiles a bundle acts for: a bundle no profile uses changes no reply. */
export function UsedBy({ bundle }: { bundle: BundleDef }) {
  const profiles = useEntities("profiles");
  const purpose = bundle.purpose ?? "block";
  if (purpose === "reference") return <Explain>A reference bundle is compared against block lists in list safety checks. Profiles do not use it, and it never changes a reply.</Explain>;
  if (purpose === "lookup_scope") return <Explain>A lookup-scope bundle decides which queries a lookup provider is asked about. It never blocks or allows by itself.</Explain>;
  if (profiles.data === undefined) return <Explain>{profiles.error ? "Which profiles use this bundle could not be read." : "Reading which profiles use this bundle…"}</Explain>;
  const uses = profilesUsing(bundle.id ?? "", profiles.data);
  if (uses.length === 0)
    return (
      <AttentionCallout
        item={{
          tone: "info",
          title: "No profile uses this bundle",
          effect: `It is built and delivered, but it ${purpose === "allow" ? "allows" : "blocks"} nothing until a profile lists it.`,
          action: { label: "Open profiles", link: (c, cls) => <Link to="/profiles" className={cls}>{c}</Link> },
        }}
      />
    );
  return (
    <PairBadges label="Used by">
      {uses.map(({ profile, use }) => (
        <PairBadge key={`${use}-${profile.id}`} k={USE_LABEL[use]} to="/profiles/$profileId" params={{ profileId: profile.id ?? "" }} mono>
          {profile.id}
        </PairBadge>
      ))}
      {uses.some((u) => u.use === "trial") && <ModeBadge mode="observing" />}
    </PairBadges>
  );
}

/** Whether the bundle's saved feed list differs from the feed runs recorded in the last built version. */
export function feedsUnbuilt(bundle: BundleDef, d: BundleDetail): boolean {
  const feeds = bundle.feeds ?? [];
  const missing = feeds.some((f) => !Object.hasOwn(d.feed_runs, f.feed ?? ""));
  const dropped = Object.keys(d.feed_runs).some((f) => !feeds.some((x) => x.feed === f));
  return missing || dropped;
}

function sameFeedRuns(a: Record<string, number>, b: Record<string, number>): boolean {
  const keys = Object.keys(a);
  if (keys.length !== Object.keys(b).length) return false;
  return keys.every((k) => Object.hasOwn(b, k) && a[k] === b[k]);
}

/** How a followed save or Build now request relates to the status currently shown. */
export interface BuildFollowState {
  /** A newly requested build has not reached its own outcome yet. */
  waiting: boolean;
  /** The new build is currently running (from status or a job start report). */
  running?: boolean;
  /** The newly requested build itself failed (distinct from an earlier failed build). */
  failed?: boolean;
}

/**
 * Distinguishes the build outcome of a followed change or Build now request from an earlier
 * build's status (especially a prior failed build whose status stays "failed" until the
 * replacement build starts and finishes).
 */
export function followBuildState(opts: {
  id: string;
  bundle: BundleDef;
  d: BundleDetail;
  follow: Follow | null;
  baseline: BundleBuildBaseline | null;
  fromPreSave: boolean;
  sawBuilding: boolean;
  buildingSeenAt: number;
  report: JobReport | undefined;
  build?: { ask: BuildAsk | null; progress: BuildProgress | null };
}): BuildFollowState | undefined {
  const { id, bundle, d, follow, baseline, fromPreSave, sawBuilding, buildingSeenAt, report, build } = opts;
  const unbuilt = feedsUnbuilt(bundle, d);
  const targetDefHash = follow?.effects?.build_definitions?.[id] ?? null;
  const targetRev = parseBuildRequestId(follow?.effects?.build_revisions?.[id]);
  const failedSaveHash = d.attempt_saved_definition_hash ?? d.attempt_definition_hash;
  const revSameInc = targetRev === null || !d.incarnation || d.incarnation === targetRev.inc;
  const revAttempted = targetRev !== null && revSameInc && (d.attempt_config_seq ?? 0) >= targetRev.seq;
  const revBuilt = targetRev !== null && revSameInc && (d.built_config_seq ?? 0) >= targetRev.seq;

  // A Build now request newer than (or without) a followed save governs the built stage while it
  // is in flight or failed for this target; once it succeeds (or fails/recovers for a different
  // definition hash than an active follow), fall through to `follow` so neither a held-tier build
  // nor an unrelated failure can settle the wrong saved rollout.
  if (build?.ask && build.progress && (!follow || build.ask.at > follow.since)) {
    switch (build.progress.state) {
      case "running":
        return { waiting: true, running: true };
      case "queued":
        return { waiting: true };
      case "failed": {
        // Keep the historical failed `Build now` ask latched in `BuildNote`, but let the `Built`
        // stage reflect current refreshed status (`d`) whenever an active follow targets another
        // saved definition hash, the live incarnation changed, the request aged out of retention,
        // a newer build is running, or current status already succeeded (`ok`).
        if (targetDefHash !== null && failedSaveHash !== targetDefHash) {
          break;
        }
        if (targetRev !== null && !revAttempted) {
          break;
        }
        if (build.ask.requestId) {
          const want = parseBuildRequestId(build.ask.requestId);
          const replaced = want !== null && !!d.incarnation && d.incarnation !== want.inc;
          const evicted =
            want !== null &&
            (d.request_outcomes ?? []).some((o) => o.incarnation === want.inc && o.from_seq > want.seq) &&
            !(d.request_outcomes ?? []).some(
              (o) => o.incarnation === want.inc && o.from_seq <= want.seq && want.seq <= o.to_seq,
            );
          if (replaced || evicted || d.building || d.status === "ok") {
            break;
          }
        }
        return { waiting: false, failed: true };
      }
      case "done":
      case "superseded":
      case "replaced":
      case "evicted":
      case "removed":
        break;
    }
  }

  if (!follow) return undefined;
  if (follow.pendingWrite) return { waiting: true };
  const expectsBuild = follow.effects ? follow.effects.builds.includes(id) : true;
  if (!expectsBuild) return undefined;
  if (d.building) return { waiting: true, running: true };

  const read = readOrder(d);
  // Without a save-bound causal revision (`build_revisions`), a status read sent before (or at)
  // the pre-save baseline cannot report the new build's outcome. With `build_revisions`, any
  // pre-save read already fails the `attempt_config_seq` / `built_config_seq` floor.
  if (targetRev === null && baseline && baseline.readAt > 0 && read > 0 && read <= baseline.readAt) {
    if (report?.phase === "start" && !reportOver(report, read, d.building)) return { waiting: true, running: true };
    return { waiting: true };
  }

  // Bind to THIS write's definition hash from `Outcome.effects.build_definitions`, never a later
  // superseding edit's hash: a newer change with the same feed IDs must not settle this follow.
  // For failures during a tiering dry-run hold, `attempt_saved_definition_hash` associates the
  // failed effective-tier attempt with its originating saved definition so first-build failures
  // stay visible; successful proposal delivery still checks `built_definition_hash` so held builds
  // remain distinct from the actual proposed split.
  const builtHash = d.built_definition_hash ?? null;
  const attemptHash = d.attempt_definition_hash ?? null;
  const attemptSavedHash = d.attempt_saved_definition_hash ?? null;
  const wrongAttemptDef = targetDefHash !== null && attemptHash !== null && attemptHash !== targetDefHash;
  const wrongBuiltDef = targetDefHash !== null && builtHash !== targetDefHash;
  // When `attempt_saved_definition_hash` is present, a build originating from a different saved
  // definition (e.g. saved B built on held effective tier A) must never settle a follow for A.
  const wrongSavedDef = targetDefHash !== null && attemptSavedHash !== null && attemptSavedHash !== targetDefHash;

  if (report?.phase === "start") {
    if (!reportOver(report, read, d.building)) return { waiting: true, running: true };
  } else if (report?.phase === "end") {
    if (report.outcome === "superseded") return { waiting: true };
    // Use WebSocket `end` notifications to trigger and await a post-event status read; judge the
    // actual outcome from refreshed status so a late unrelated `end`/`failed` never overrides a
    // fresh success for our saved hash (or misattributes another build's failure).
    if (read > 0 && read <= report.seen) return { waiting: true };
    if (report.outcome === "failed" && targetDefHash === null && targetRev === null) {
      // Legacy mocks without `effects.build_definitions`: keep WS `end`/`failed` support unless
      // refreshed status already shows a fresh successful build.
      const freshLegacyOk =
        d.status === "ok" &&
        !unbuilt &&
        d.built_at != null &&
        !(
          fromPreSave &&
          baseline !== null &&
          baseline.status === "ok" &&
          (d.head ?? null) === baseline.head &&
          (d.built_at ?? null) === baseline.builtAt &&
          sameFeedRuns(d.feed_runs, baseline.feedRuns)
        );
      if (!freshLegacyOk) return { waiting: false, failed: true };
    }
  }

  const attemptAdvanced = d.attempt !== undefined && baseline?.attempt != null && d.attempt > baseline.attempt;
  const sameAttempt = d.attempt !== undefined && baseline?.attempt != null && d.attempt === baseline.attempt;
  const failedAtChanged =
    d.failed_at != null &&
    baseline !== null &&
    (baseline.failedAt != null ? d.failed_at !== baseline.failedAt : baseline.status !== "failed");
  const endedFromRunning =
    (sawBuilding && (read === 0 || read > buildingSeenAt)) ||
    (report?.phase === "start" && reportOver(report, read, d.building));

  if (d.status === "failed") {
    if (targetRev !== null) {
      // Durable causal proof from core's per-incarnation `config_seq`: only a failed attempt that
      // observed at least this save's revision (and matches its saved definition hash when known)
      // settles this follow, even when pre-save baselines were absent, delayed, or stale.
      if (!revAttempted) return { waiting: true };
      if (targetDefHash !== null && failedSaveHash !== targetDefHash) return { waiting: true };
      return { waiting: false, failed: true };
    }
    if (targetDefHash !== null) {
      // With a write-bound definition hash, attribute to `attempt_saved_definition_hash` when
      // present (falling back to `attempt_definition_hash` for older servers/mocks) and require
      // fresh-attempt evidence so an unchanged pre-save failure never settles a new follow.
      if (failedSaveHash !== targetDefHash) return { waiting: true };
      const baselineFailedHashChanged =
        baseline !== null &&
        (baseline.attemptSavedDefinitionHash !== undefined
          ? baseline.attemptSavedDefinitionHash !== targetDefHash
          : baseline.attemptDefinitionHash !== (attemptHash ?? targetDefHash));
      const isNewFailure =
        attemptAdvanced ||
        failedAtChanged ||
        baseline === null ||
        baselineFailedHashChanged ||
        (!sameAttempt && endedFromRunning) ||
        (!sameAttempt && (baseline.status !== "failed" || (d.error ?? null) !== baseline.error));
      return isNewFailure ? { waiting: false, failed: true } : { waiting: true };
    }
    const isNewFailure =
      attemptAdvanced ||
      failedAtChanged ||
      (baseline === null && !d.built_at && !d.head) ||
      (!sameAttempt && endedFromRunning) ||
      (!sameAttempt && baseline !== null && (baseline.status !== "failed" || (d.error ?? null) !== baseline.error));
    return isNewFailure ? { waiting: false, failed: true } : { waiting: true };
  }
  if (d.status === "never" || !d.built_at) return { waiting: true };
  if (unbuilt || wrongBuiltDef || wrongAttemptDef || wrongSavedDef) return { waiting: true };
  if (targetRev !== null) {
    // Durable causal proof from core's `built_config_seq`: an older success of a reusable
    // definition hash (or a held-tier build whose effective split didn't match the saved
    // definition) has `built_config_seq < targetRev.seq` and never settles this follow.
    return revBuilt ? { waiting: false } : { waiting: true };
  }

  const samePreviousOk =
    !attemptAdvanced &&
    (!endedFromRunning || sameAttempt) &&
    fromPreSave &&
    baseline !== null &&
    baseline.status === "ok" &&
    (d.head ?? null) === baseline.head &&
    (d.built_at ?? null) === baseline.builtAt &&
    sameFeedRuns(d.feed_runs, baseline.feedRuns);
  return samePreviousOk ? { waiting: true } : { waiting: false };
}

/** The built stage of a bundle, from its status, whether the saved feeds are in the built version, and any newly requested build being followed. */
export function builtStage(bundle: BundleDef, d: BundleDetail, following?: BuildFollowState): Stage {
  if (d.building || following?.running) return { id: "built", state: "active", detail: "Building now" };
  const unbuilt = feedsUnbuilt(bundle, d);
  if (following?.failed) return { id: "built", state: "failed", detail: "The last build failed" };
  if (following?.waiting) {
    if (unbuilt) return { id: "built", state: "waiting", detail: "The saved feeds are not in a built version yet" };
    if (d.status === "never" || !d.built_at) return { id: "built", state: "waiting", detail: "Not built yet" };
    return { id: "built", state: "waiting", detail: "Waiting for the new build" };
  }
  if (d.status === "failed") return { id: "built", state: "failed", detail: "The last build failed" };
  if (d.status === "never" || !d.built_at) return { id: "built", state: "waiting", detail: "Not built yet" };
  if (unbuilt) return { id: "built", state: "waiting", detail: "The saved feeds are not in a built version yet" };
  return { id: "built", state: "done", detail: formatRelative(d.built_at) };
}

/** The key a bundle's change is followed under (features/rollout/follow.ts). */
export const bundleFollowKey = (id: string) => `bundle:${id}`;

/**
 * Where the bundle is on its way to the edges (DESIGN §6.4): saved, built, published, applied,
 * with each edge's state. While a change made to the bundle is followed, the bundle's status and
 * the edges are read again until the change is applied or only offline edges are left.
 */
export function BundleDelivery({
  bundle,
  d,
  build,
}: {
  bundle: BundleDef;
  d: BundleDetail;
  build?: { ask: BuildAsk | null; progress: BuildProgress | null };
}) {
  const qc = useQueryClient();
  const id = bundle.id ?? "";
  const follow = useFollow(bundleFollowKey(id));
  const followId = follow ? (follow.id ?? follow.since) : null;
  const report = useJobReports(followId, (j) => j.kind === JOB_KIND.build && j.target === id).at(-1);
  const [track, setTrack] = React.useState<{
    followId: number | null;
    settled: boolean;
    sawBuilding: boolean;
    buildingSeenAt: number;
    fallbackBaseline: BundleBuildBaseline | null;
  }>({ followId: null, settled: false, sawBuilding: false, buildingSeenAt: 0, fallbackBaseline: null });
  const reset = track.followId !== followId;
  const noDelivery =
    follow !== null &&
    !follow.pendingWrite &&
    follow.effects !== undefined &&
    (follow.effects.none || (!follow.effects.builds.includes(id) && follow.effects.edges.length === 0));
  const settled = noDelivery || (reset ? false : track.settled);
  const noDeliveryFollowId = noDelivery ? follow.id : undefined;
  React.useEffect(() => {
    if (noDeliveryFollowId === undefined) return;
    endFollow(bundleFollowKey(id), noDeliveryFollowId);
  }, [id, noDeliveryFollowId]);
  // Never adopt a first-build failure recorded before navigation (or an outcome causally proven
  // to satisfy this write's own revision / definition hash) as a pre-save baseline.
  const targetDefHash = follow?.effects?.build_definitions?.[id] ?? null;
  const targetRev = parseBuildRequestId(follow?.effects?.build_revisions?.[id]);
  const isOwnOutcomeWithoutBaseline =
    targetRev !== null
      ? (!d.incarnation || d.incarnation === targetRev.inc) &&
        (d.status === "failed"
          ? (d.attempt_config_seq ?? 0) >= targetRev.seq &&
            (targetDefHash === null || (d.attempt_saved_definition_hash ?? d.attempt_definition_hash) === targetDefHash)
          : d.status === "ok" &&
            (d.built_config_seq ?? 0) >= targetRev.seq &&
            (targetDefHash === null ||
              (d.built_definition_hash === targetDefHash &&
                (d.attempt_definition_hash == null || d.attempt_definition_hash === targetDefHash) &&
                (d.attempt_saved_definition_hash == null || d.attempt_saved_definition_hash === targetDefHash))))
      : targetDefHash !== null
        ? d.status === "failed"
          ? (d.attempt_saved_definition_hash ?? d.attempt_definition_hash) === targetDefHash
          : d.attempt_definition_hash === targetDefHash &&
            (d.attempt_saved_definition_hash == null || d.attempt_saved_definition_hash === targetDefHash)
        : d.status === "failed" && !d.built_at && !d.head;
  const fallbackBaseline = reset
    ? follow && !follow.bundle && !isOwnOutcomeWithoutBaseline
      ? (bundleBaseline(d) ?? null)
      : null
    : track.fallbackBaseline;
  const baseline = follow?.bundle ?? fallbackBaseline;
  const read = readOrder(d);
  const isPostBaselineRead = baseline === null || baseline.readAt === 0 || read === 0 || read > baseline.readAt;
  const sawBuilding = (reset ? false : track.sawBuilding) || (follow !== null && d.building && isPostBaselineRead);
  const buildingSeenAt =
    follow !== null && d.building && isPostBaselineRead
      ? Math.max(reset ? 0 : track.buildingSeenAt, read)
      : reset
        ? 0
        : track.buildingSeenAt;
  const clock = useFollowClock(follow, settled);
  const statuses = useEdgeStatuses(clock.interval);
  React.useEffect(() => {
    if (!clock.interval) return;
    const t = window.setInterval(() => void qc.invalidateQueries({ queryKey: qk.bundle(id, "status") }), clock.interval);
    return () => window.clearInterval(t);
  }, [clock.interval, id, qc]);
  const purpose = bundle.purpose ?? "block";
  const delivered = purpose === "block" || purpose === "allow";
  const following = followBuildState({
    id,
    bundle,
    d,
    follow,
    baseline,
    fromPreSave: follow?.bundle !== undefined,
    sawBuilding,
    buildingSeenAt,
    report,
    build,
  });
  const built = builtStage(bundle, d, following);
  const edges = bundleRollout(statuses, d.head, d.edges);
  const total = Object.keys(d.edges).length;
  const publishedTo = Object.values(d.edges).filter((h) => d.head && h.published === d.head).length;
  const settledBuild = built.state === "done";
  const expectsBuild = follow?.effects ? follow.effects.builds.includes(id) : true;
  const effectEdges = follow?.effects?.edges ?? [];
  const edgeOnlyFollow =
    follow !== null &&
    !follow.pendingWrite &&
    follow.effects !== undefined &&
    !follow.effects.none &&
    !expectsBuild &&
    effectEdges.length > 0;
  const configRolloutByEdge = new Map(
    effectEdges.length > 0
      ? configRollout(statuses, follow, clock.late)
          .filter((e) => effectEdges.includes(e.edge))
          .map((e) => [e.edge, e] as const)
      : [],
  );
  const configEdges = effectEdges.map(
    (edgeId) => configRolloutByEdge.get(edgeId) ?? { edge: edgeId, name: edgeId, state: "unconfirmed" as const, reason: "Reading its status…" },
  );
  const configByEdge = new Map(configEdges.map((e) => [e.edge, e] as const));
  const configPublished = configEdges.filter((e) => e.state === "applied" || e.state === "pending" || e.state === "failed").length;
  const edgeConfigSettled = effectEdges.length === 0 || rolloutSettled(configEdges);
  const bundleEdgesSettled =
    !delivered || (total === 0 ? edgeConfigSettled : publishedTo === total && rolloutSettled(edges));
  // The followed change is through when core says it has nothing to deliver, once edge-only
  // effects without a rebuild of this bundle have applied, or once its build is in (or failed)
  // and the edges that can apply it have.
  const through =
    noDelivery ||
    (!follow?.pendingWrite &&
      (!expectsBuild
        ? edgeConfigSettled
        : built.state === "failed" || (settledBuild && bundleEdgesSettled)));
  const nextSettled = follow ? through : false;
  if (reset || nextSettled !== track.settled || sawBuilding !== track.sawBuilding || buildingSeenAt !== track.buildingSeenAt) {
    setTrack({ followId, settled: nextSettled, sawBuilding, buildingSeenAt, fallbackBaseline });
  }
  const showEdgeStages = delivered || edgeOnlyFollow;
  const visibleEdges = edgeOnlyFollow
    ? [...edges.map((e) => configByEdge.get(e.edge) ?? e), ...configEdges.filter((e) => !edges.some((b) => b.edge === e.edge))]
    : edges;
  const stages: Stage[] = [
    { id: "saved", state: "done", detail: `${(bundle.feeds ?? []).length} ${(bundle.feeds ?? []).length === 1 ? "feed" : "feeds"}` },
    built,
    ...(showEdgeStages
      ? edgeOnlyFollow
        ? [
            publishedStage(configEdges, configPublished),
            configPublished === configEdges.length
              ? appliedStage(configEdges)
              : ({ id: "applied", state: "waiting", detail: "After it is published" } as Stage),
          ]
        : [
            settledBuild ? publishedStage(edges, publishedTo) : ({ id: "published", state: "waiting", detail: total ? "Waiting for the build" : "No edge uses it" } as Stage),
            settledBuild && publishedTo === total ? appliedStage(edges) : ({ id: "applied", state: "waiting", detail: total ? "After it is published" : "No edge uses it" } as Stage),
          ]
      : []),
  ];
  return (
    <Panel
      title="Delivery to edges"
      description={
        delivered
          ? "A change reaches devices when the bundle is built with it, core publishes that version, and each edge applies it."
          : `A ${label(BUNDLE_PURPOSE, purpose).toLowerCase()} bundle is used by core and is not delivered to edges as a filter.`
      }
    >
      <div className="space-y-3">
        <RolloutChain stages={stages} />
        {clock.stopped && (
          <p role="status" className="text-small text-muted-foreground">
            This page stopped checking after {Math.round(FOLLOW_MAX_MS / 60_000)} minutes. The build and edges above show their last known state.
          </p>
        )}
        {d.error && (
          <AttentionCallout
            item={{
              tone: "critical",
              title: "The last build failed",
              effect: d.head
                ? "This build did not update the published version."
                : d.built_at
                  ? "This build did not update the previous version."
                  : "There is no built version to deliver.",
              next: "The build is tried again when its feeds change, or with Build now.",
            }}
            actions={<SafeText multiline className="block w-full font-mono text-small">{d.error}</SafeText>}
          />
        )}
        {showEdgeStages && (
          <>
            <EdgeRolloutList edges={visibleEdges} />
            {statuses.edges && statuses.edges.length > visibleEdges.length && (
              <Explain>
                {statuses.edges.length - visibleEdges.length} of {statuses.edges.length} edges serve no profile that uses this bundle, so they do not receive it.
              </Explain>
            )}
          </>
        )}
        <UsedBy bundle={bundle} />
      </div>
    </Panel>
  );
}
