import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { SafeText } from "@/components/patterns/text";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { EdgeRolloutList, RolloutChain, appliedStage, type EdgeRollout, type Stage } from "@/components/patterns/rollout";
import { ModeBadge } from "@/components/patterns/status";
import { JOB_KIND, reportOver, useJobReports, type JobReport } from "@/api/events";
import { readOrder } from "@/api/order";
import { qk, useEntities } from "@/api/queries";
import type { BundleDef, BundleDetail, ProfileDef } from "@/api/types";
import { formatRelative } from "@/lib/format";
import { BUNDLE_PURPOSE, label } from "@/lib/terms";
import { FOLLOW_MAX_MS, dismissFollow, useFollow, useFollowClock, useFollowPending, type BundleBuildBaseline, type Follow } from "@/features/rollout/follow";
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
  /** The followed revision already has a retained successful build (even if a later attempt failed). */
  done?: boolean;
}

type ParsedBuildRev = { inc: string; seq: number };

interface FollowTargetCheck {
  targetDefHash: string | null;
  targetRev: ParsedBuildRev | null;
  failedSaveHash: string | null;
  revAttempted: boolean;
  revBuilt: boolean;
}

function buildTargetCheck(id: string, d: BundleDetail, follow: Follow | null): FollowTargetCheck {
  const targetDefHash = follow?.effects?.build_definitions?.[id] ?? null;
  const targetRev = parseBuildRequestId(follow?.effects?.build_revisions?.[id]);
  const failedSaveHash = d.attempt_saved_definition_hash ?? d.attempt_definition_hash ?? null;
  const revSameInc = targetRev === null || !d.incarnation || d.incarnation === targetRev.inc;
  return {
    targetDefHash,
    targetRev,
    failedSaveHash,
    revAttempted: targetRev !== null && revSameInc && (d.attempt_config_seq ?? 0) >= targetRev.seq,
    revBuilt: targetRev !== null && revSameInc && (d.built_config_seq ?? 0) >= targetRev.seq,
  };
}

function isRequestFailedDismissed(ask: BuildAsk, d: BundleDetail, target: FollowTargetCheck): boolean {
  if (target.targetDefHash !== null && target.failedSaveHash !== target.targetDefHash) return true;
  if (target.targetRev !== null && !target.revAttempted) return true;
  if (!ask.requestId) return false;
  const want = parseBuildRequestId(ask.requestId);
  const outcomes = d.request_outcomes ?? [];
  const replaced = want !== null && !!d.incarnation && d.incarnation !== want.inc;
  const evicted =
    want !== null &&
    outcomes.some((o) => o.incarnation === want.inc && o.from_seq > want.seq) &&
    !outcomes.some((o) => o.incarnation === want.inc && o.from_seq <= want.seq && want.seq <= o.to_seq);
  return replaced || evicted || d.building || d.status === "ok";
}

function followStateFromBuildAsk(
  build: { ask: BuildAsk | null; progress: BuildProgress | null } | undefined,
  follow: Follow | null,
  d: BundleDetail,
  unbuilt: boolean,
  target: FollowTargetCheck,
): BuildFollowState | undefined {
  if (!build?.ask || !build.progress) return undefined;
  if (follow && build.ask.at <= follow.since) return undefined;
  if (build.progress.state === "running") return { waiting: true, running: true };
  if (build.progress.state === "queued") return { waiting: true };
  if (build.progress.state === "failed") {
    if (follow && hasSatisfiedBuiltRevision(d, unbuilt, target)) return undefined;
    return isRequestFailedDismissed(build.ask, d, target) ? undefined : { waiting: false, failed: true };
  }
  return undefined;
}

function isSamePreSaveOk(d: BundleDetail, baseline: BundleBuildBaseline | null, fromPreSave: boolean): boolean {
  if (!fromPreSave || baseline?.status !== "ok") return false;
  return (
    (d.head ?? null) === baseline.head &&
    (d.built_at ?? null) === baseline.builtAt &&
    sameFeedRuns(d.feed_runs, baseline.feedRuns)
  );
}

function isFreshMatchingOk(
  d: BundleDetail,
  unbuilt: boolean,
  target: FollowTargetCheck,
  baseline: BundleBuildBaseline | null,
  fromPreSave: boolean,
): boolean {
  if (d.status !== "ok" || d.built_at == null) return false;
  if (target.targetDefHash === null && unbuilt) return false;
  if (target.targetRev !== null && !target.revBuilt) return false;
  return !hasWrongDefinitionHash(d, target.targetDefHash) && !isSamePreSaveOk(d, baseline, fromPreSave);
}

function pendingEndFollowState(freshMatchingOk: boolean): BuildFollowState | undefined {
  return freshMatchingOk ? undefined : { waiting: true };
}

function followStateFromReport(
  report: JobReport | undefined,
  read: number,
  d: BundleDetail,
  unbuilt: boolean,
  target: FollowTargetCheck,
  baseline: BundleBuildBaseline | null,
  fromPreSave: boolean,
): BuildFollowState | undefined {
  if (report?.phase === "start") {
    return reportOver(report, read, d.building) ? undefined : { waiting: true, running: true };
  }
  if (report?.phase !== "end") return undefined;
  // Use WebSocket `end` notifications to trigger and await a post-event status read; judge the
  // actual outcome from refreshed status so a late unrelated `end`/`failed` or `end`/`superseded`
  // never overrides a fresh matching status (or misattributes another build's failure).
  const freshMatchingOk = isFreshMatchingOk(d, unbuilt, target, baseline, fromPreSave);
  if (read > 0 && read <= report.seen) return pendingEndFollowState(freshMatchingOk);
  if (target.targetDefHash !== null || target.targetRev !== null) return undefined;
  if (report.outcome === "superseded") return { waiting: true };
  // Legacy mocks without `effects.build_definitions`: keep WS `end`/`failed` support unless
  // refreshed status already shows a fresh successful build.
  return report.outcome === "failed" && !freshMatchingOk ? { waiting: false, failed: true } : undefined;
}

function hasFailureBaselineHashChanged(
  baseline: BundleBuildBaseline | null,
  targetDefHash: string,
  attemptHash: string | null,
): boolean {
  if (baseline === null) return false;
  if (baseline.attemptSavedDefinitionHash !== undefined) {
    return baseline.attemptSavedDefinitionHash !== targetDefHash;
  }
  return baseline.attemptDefinitionHash !== (attemptHash ?? targetDefHash);
}

function failedBuildFollowState(
  d: BundleDetail,
  target: FollowTargetCheck,
  baseline: BundleBuildBaseline | null,
  attemptAdvanced: boolean,
  sameAttempt: boolean,
  failedAtChanged: boolean,
  endedFromRunning: boolean,
): BuildFollowState {
  if (target.targetRev !== null) {
    // Durable causal proof from core's per-incarnation `config_seq`: only a failed attempt that
    // observed at least this save's revision (and matches its saved definition hash when known)
    // settles this follow, even when pre-save baselines were absent, delayed, or stale.
    if (!target.revAttempted) return { waiting: true };
    if (target.targetDefHash !== null && target.failedSaveHash !== target.targetDefHash) return { waiting: true };
    return { waiting: false, failed: true };
  }
  const errorOrStatusChanged = baseline !== null && (baseline.status !== "failed" || (d.error ?? null) !== baseline.error);
  const freshUnmatchedAttempt = !sameAttempt && (endedFromRunning || errorOrStatusChanged);
  if (target.targetDefHash !== null) {
    // With a write-bound definition hash, attribute to `attempt_saved_definition_hash` when
    // present (falling back to `attempt_definition_hash` for older servers/mocks) and require
    // fresh-attempt evidence so an unchanged pre-save failure never settles a new follow.
    if (target.failedSaveHash !== target.targetDefHash) return { waiting: true };
    const hashChanged = hasFailureBaselineHashChanged(baseline, target.targetDefHash, d.attempt_definition_hash ?? null);
    const isNew = attemptAdvanced || failedAtChanged || baseline === null || hashChanged || freshUnmatchedAttempt;
    return isNew ? { waiting: false, failed: true } : { waiting: true };
  }
  const firstNeverBuiltFailure = baseline === null && !d.built_at && !d.head;
  const isNew = attemptAdvanced || failedAtChanged || firstNeverBuiltFailure || freshUnmatchedAttempt;
  return isNew ? { waiting: false, failed: true } : { waiting: true };
}

function hasWrongDefinitionHash(d: BundleDetail, targetDefHash: string | null): boolean {
  if (targetDefHash === null) return false;
  const builtHash = d.built_definition_hash ?? null;
  const attemptHash = d.attempt_definition_hash ?? null;
  const attemptSavedHash = d.attempt_saved_definition_hash ?? null;
  // When `attempt_saved_definition_hash` is present, a build originating from a different saved
  // definition (e.g. saved B built on held effective tier A) must never settle a follow for A.
  return (
    builtHash !== targetDefHash ||
    (attemptHash !== null && attemptHash !== targetDefHash) ||
    (attemptSavedHash !== null && attemptSavedHash !== targetDefHash)
  );
}

interface AttemptDeltas {
  attemptAdvanced: boolean;
  sameAttempt: boolean;
  failedAtChanged: boolean;
  endedFromRunning: boolean;
}

function computeAttemptDeltas(
  d: BundleDetail,
  baseline: BundleBuildBaseline | null,
  sawBuilding: boolean,
  buildingSeenAt: number,
  read: number,
  report: JobReport | undefined,
): AttemptDeltas {
  const curAttempt = d.attempt;
  const baseAttempt = baseline?.attempt;
  const hasAttempt = curAttempt !== undefined && baseAttempt != null;
  const attemptAdvanced = hasAttempt && curAttempt > baseAttempt;
  const sameAttempt = hasAttempt && curAttempt === baseAttempt;
  let failedAtChanged = false;
  if (d.failed_at != null && baseline !== null) {
    failedAtChanged = baseline.failedAt != null ? d.failed_at !== baseline.failedAt : baseline.status !== "failed";
  }
  const finishedAfterBuilding = sawBuilding && (read === 0 || read > buildingSeenAt);
  const finishedStartReport = report?.phase === "start" && reportOver(report, read, d.building);
  return {
    attemptAdvanced,
    sameAttempt,
    failedAtChanged,
    endedFromRunning: finishedAfterBuilding || finishedStartReport,
  };
}

function isPreSaveStatusRead(target: FollowTargetCheck, baseline: BundleBuildBaseline | null, read: number): boolean {
  return target.targetRev === null && baseline !== null && baseline.readAt > 0 && read > 0 && read <= baseline.readAt;
}

function parseIncarnation(v: string | null | undefined): bigint | null {
  return v && /^\d+$/.test(v) ? BigInt(v) : null;
}

function isReplacedIncarnation(
  d: BundleDetail,
  target: FollowTargetCheck,
  read: number,
  baseline: BundleBuildBaseline | null,
): boolean {
  if (target.targetRev === null || !d.incarnation || d.incarnation === target.targetRev.inc) return false;
  const cur = parseIncarnation(d.incarnation);
  const want = parseIncarnation(target.targetRev.inc);
  if (cur !== null && want !== null) return cur > want;
  return baseline === null || baseline.readAt === 0 || read === 0 || read > baseline.readAt;
}

function hasSatisfiedBuiltRevision(
  d: BundleDetail,
  unbuilt: boolean,
  target: FollowTargetCheck,
): boolean {
  const liveFeedMissing = target.targetDefHash === null && unbuilt;
  if (target.targetRev === null || !target.revBuilt || !d.built_at || liveFeedMissing) return false;
  if (d.status === "ok" && hasWrongDefinitionHash(d, target.targetDefHash)) return false;
  return target.targetDefHash === null || (d.built_definition_hash ?? null) === target.targetDefHash;
}

function postReportFollowState(
  d: BundleDetail,
  unbuilt: boolean,
  target: FollowTargetCheck,
  baseline: BundleBuildBaseline | null,
  fromPreSave: boolean,
  deltas: AttemptDeltas,
): BuildFollowState {
  if (hasSatisfiedBuiltRevision(d, unbuilt, target)) {
    return d.status === "failed" || unbuilt ? { waiting: false, done: true } : { waiting: false };
  }
  if (d.status === "failed") {
    return failedBuildFollowState(
      d,
      target,
      baseline,
      deltas.attemptAdvanced,
      deltas.sameAttempt,
      deltas.failedAtChanged,
      deltas.endedFromRunning,
    );
  }
  const followUnbuilt = target.targetDefHash === null && unbuilt;
  if (d.status === "never" || !d.built_at || followUnbuilt || hasWrongDefinitionHash(d, target.targetDefHash)) {
    return { waiting: true };
  }
  if (target.targetRev !== null) {
    // Durable causal proof from core's `built_config_seq`: an older success of a reusable
    // definition hash (or a held-tier build whose effective split didn't match the saved
    // definition) has `built_config_seq < targetRev.seq` and never settles this follow.
    return target.revBuilt ? { waiting: false } : { waiting: true };
  }
  const unchangedAttempt = !deltas.attemptAdvanced && (!deltas.endedFromRunning || deltas.sameAttempt);
  const samePreviousOk = unchangedAttempt && isSamePreSaveOk(d, baseline, fromPreSave);
  if (samePreviousOk) return { waiting: true };
  return unbuilt ? { waiting: false, done: true } : { waiting: false };
}

function satisfiedFollowState(
  d: BundleDetail,
  unbuilt: boolean,
  build: { ask: BuildAsk | null; progress: BuildProgress | null } | undefined,
): BuildFollowState {
  const keepDone =
    unbuilt || d.status === "failed" || d.building || build?.progress?.state === "running" || build?.progress?.state === "queued";
  return keepDone ? { waiting: false, done: true } : { waiting: false };
}

function preSaveWaitingState(report: JobReport | undefined, read: number, building: boolean): BuildFollowState {
  const running = report?.phase === "start" && !reportOver(report, read, building);
  return running ? { waiting: true, running: true } : { waiting: true };
}

function resolveActiveFollowTarget(
  id: string,
  d: BundleDetail,
  follow: Follow | null,
  waitingWrite: boolean | undefined,
  read: number,
  baseline: BundleBuildBaseline | null,
) {
  const rawTarget = buildTargetCheck(id, d, follow);
  const replaced = !waitingWrite && isReplacedIncarnation(d, rawTarget, read, baseline);
  const activeFollow = replaced ? null : follow;
  const target = replaced ? buildTargetCheck(id, d, null) : rawTarget;
  const tracksThisBuild = activeFollow !== null && (!activeFollow.effects || activeFollow.effects.builds.includes(id));
  return { activeFollow, target, tracksThisBuild };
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
  hasPendingWrite?: boolean;
  baseline: BundleBuildBaseline | null;
  fromPreSave: boolean;
  sawBuilding: boolean;
  buildingSeenAt: number;
  report: JobReport | undefined;
  build?: { ask: BuildAsk | null; progress: BuildProgress | null };
}): BuildFollowState | undefined {
  const { id, bundle, d, follow, hasPendingWrite, baseline, fromPreSave, sawBuilding, buildingSeenAt, report, build } = opts;
  const unbuilt = feedsUnbuilt(bundle, d);
  const waitingWrite = hasPendingWrite ?? follow?.pendingWrite;
  const read = readOrder(d);
  const { activeFollow, target, tracksThisBuild } = resolveActiveFollowTarget(id, d, follow, waitingWrite, read, baseline);
  if (tracksThisBuild && !waitingWrite && hasSatisfiedBuiltRevision(d, unbuilt, target)) {
    return satisfiedFollowState(d, unbuilt, build);
  }
  const fromAsk = followStateFromBuildAsk(build, activeFollow, d, unbuilt, target);
  if (fromAsk) return fromAsk;
  if (!activeFollow) return undefined;
  if (waitingWrite) return { waiting: true };
  if (!tracksThisBuild) return undefined;
  if (d.building) return { waiting: true, running: true };

  // Without a save-bound causal revision (`build_revisions`), a status read sent before (or at)
  // the pre-save baseline cannot report the new build's outcome. With `build_revisions`, any
  // pre-save read already fails the `attempt_config_seq` / `built_config_seq` floor.
  if (isPreSaveStatusRead(target, baseline, read)) {
    return preSaveWaitingState(report, read, d.building);
  }

  const fromReport = followStateFromReport(report, read, d, unbuilt, target, baseline, fromPreSave);
  if (fromReport) return fromReport;

  const deltas = computeAttemptDeltas(d, baseline, sawBuilding, buildingSeenAt, read, report);
  return postReportFollowState(d, unbuilt, target, baseline, fromPreSave, deltas);
}

/** The built stage of a bundle, from its status, whether the saved feeds are in the built version, and any newly requested build being followed. */
export function builtStage(bundle: BundleDef, d: BundleDetail, following?: BuildFollowState): Stage {
  if (following?.done && d.built_at) return { id: "built", state: "done", detail: formatRelative(d.built_at) };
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

function isOwnOutcomeWithoutBaseline(d: BundleDetail, target: FollowTargetCheck): boolean {
  if (target.targetRev !== null) {
    if (d.incarnation && d.incarnation !== target.targetRev.inc) return false;
    if (d.status === "failed") {
      return target.revAttempted && (target.targetDefHash === null || target.failedSaveHash === target.targetDefHash);
    }
    return d.status === "ok" && target.revBuilt && !hasWrongDefinitionHash(d, target.targetDefHash);
  }
  if (target.targetDefHash !== null) {
    if (d.status === "failed") return target.failedSaveHash === target.targetDefHash;
    const savedMatches = d.attempt_saved_definition_hash == null || d.attempt_saved_definition_hash === target.targetDefHash;
    return d.attempt_definition_hash === target.targetDefHash && savedMatches;
  }
  return d.status === "failed" && !d.built_at && !d.head;
}

function isNoDeliveryFollow(id: string, follow: Follow | null, hasPendingWrite: boolean): boolean {
  if (!follow || hasPendingWrite || follow.effects === undefined) return false;
  return follow.effects.none || (!follow.effects.builds.includes(id) && follow.effects.edges.length === 0);
}

function computeFallbackBaseline(
  reset: boolean,
  prev: BundleBuildBaseline | null,
  follow: Follow | null,
  d: BundleDetail,
  target: FollowTargetCheck,
): BundleBuildBaseline | null {
  if (!reset) return prev;
  if (!follow || follow.bundle || isOwnOutcomeWithoutBaseline(d, target)) return null;
  return bundleBaseline(d) ?? null;
}

function computeBuildingSeenAt(
  follow: Follow | null,
  d: BundleDetail,
  isPostBaselineRead: boolean,
  reset: boolean,
  prev: number,
  read: number,
): number {
  const base = reset ? 0 : prev;
  return follow !== null && d.building && isPostBaselineRead ? Math.max(base, read) : base;
}

function buildDeliveryStages(opts: {
  feedCount: number;
  built: Stage;
  showEdgeStages: boolean;
  edgeOnlyFollow: boolean;
  settledBuild: boolean;
  total: number;
  publishedTo: number;
  edges: ReturnType<typeof bundleRollout>;
  configEdges: ReturnType<typeof configRollout>;
  configPublished: number;
}): Stage[] {
  const { feedCount, built, showEdgeStages, edgeOnlyFollow, settledBuild, total, publishedTo, edges, configEdges, configPublished } = opts;
  const saved: Stage = { id: "saved", state: "done", detail: `${feedCount} ${feedCount === 1 ? "feed" : "feeds"}` };
  if (!showEdgeStages) return [saved, built];
  if (edgeOnlyFollow) {
    const applied: Stage =
      configPublished === configEdges.length ? appliedStage(configEdges) : { id: "applied", state: "waiting", detail: "After it is published" };
    return [saved, built, publishedStage(configEdges, configPublished), applied];
  }
  const published: Stage = settledBuild
    ? publishedStage(edges, publishedTo)
    : { id: "published", state: "waiting", detail: total ? "Waiting for the build" : "No edge uses it" };
  const applied: Stage =
    settledBuild && publishedTo === total
      ? appliedStage(edges)
      : { id: "applied", state: "waiting", detail: total ? "After it is published" : "No edge uses it" };
  return [saved, built, published, applied];
}

function failedBuildEffect(d: BundleDetail): string {
  if (d.head) return "This build did not update the published version.";
  if (d.built_at) return "This build did not update the previous version.";
  return "There is no built version to deliver.";
}

interface DeliveryViewModel {
  delivered: boolean;
  showEdgeStages: boolean;
  visibleEdges: ReturnType<typeof bundleRollout>;
  stages: Stage[];
  nextSettled: boolean;
}

function buildConfigEdges(
  effectEdges: string[],
  statuses: ReturnType<typeof useEdgeStatuses>,
  follow: Follow | null,
  late: boolean,
): ReturnType<typeof configRollout> {
  if (effectEdges.length === 0) return [];
  const byEdge = new Map(
    configRollout(statuses, follow, late)
      .filter((e) => effectEdges.includes(e.edge))
      .map((e) => [e.edge, e] as const),
  );
  return effectEdges.map(
    (edgeId) => byEdge.get(edgeId) ?? { edge: edgeId, name: edgeId, state: "unconfirmed" as const, published: false, reason: "Reading its status…" },
  );
}

function mergeMixedEdge(bundleRow: EdgeRollout, configRow: EdgeRollout): EdgeRollout {
  if (configRow.held || configRow.state === "failed") return configRow;
  if (bundleRow.state === "failed") return bundleRow;
  if (configRow.published !== true) return configRow;
  if (bundleRow.state !== "applied") return bundleRow;
  return configRow;
}

function mergeVisibleEdges(
  edgeOnlyFollow: boolean,
  edges: ReturnType<typeof bundleRollout>,
  configEdges: ReturnType<typeof configRollout>,
): ReturnType<typeof bundleRollout> {
  if (configEdges.length === 0) return edges;
  const configByEdge = new Map(configEdges.map((e) => [e.edge, e] as const));
  const extra = configEdges.filter((e) => !edges.some((b) => b.edge === e.edge));
  if (edgeOnlyFollow) {
    return [...edges.map((e) => configByEdge.get(e.edge) ?? e), ...extra];
  }
  return [
    ...edges.map((e) => {
      const cfg = configByEdge.get(e.edge);
      return cfg ? mergeMixedEdge(e, cfg) : e;
    }),
    ...extra,
  ];
}

function countMixedPublished(
  d: BundleDetail,
  visibleEdges: ReturnType<typeof bundleRollout>,
  configEdges: ReturnType<typeof configRollout>,
): number {
  const configByEdge = new Map(configEdges.map((e) => [e.edge, e] as const));
  return visibleEdges.filter((e) => {
    const bundleOk = !Object.hasOwn(d.edges, e.edge) || (Boolean(d.head) && d.edges[e.edge]?.published === d.head);
    const configRow = configByEdge.get(e.edge);
    const configOk = configRow === undefined || configRow.published === true;
    return bundleOk && configOk;
  }).length;
}

function isBundleDeliveryDone(
  delivered: boolean,
  expectsBuild: boolean,
  builtState: Stage["state"],
  total: number,
  publishedTo: number,
  edges: ReturnType<typeof bundleRollout>,
  edgeConfigSettled: boolean,
): boolean {
  if (!expectsBuild) return edgeConfigSettled;
  if (builtState === "failed") return edgeConfigSettled;
  if (builtState !== "done") return false;
  if (!delivered) return edgeConfigSettled;
  if (total === 0) return edgeConfigSettled;
  return publishedTo === total && rolloutSettled(edges) && edgeConfigSettled;
}

function bundleDeliveryEdges(
  statuses: ReturnType<typeof useEdgeStatuses>,
  head: string | null | undefined,
  items: BundleDetail["edges"],
): ReturnType<typeof bundleRollout> {
  const rows = bundleRollout(statuses, head, items);
  const present = new Set(rows.map((e) => e.edge));
  for (const [edgeId, item] of Object.entries(items)) {
    if (present.has(edgeId)) continue;
    rows.push({
      edge: edgeId,
      name: edgeId,
      state: "unconfirmed",
      published: Boolean(head) && item.published === head,
      reason: "Reading its status…",
    });
  }
  return rows;
}

function computeDeliveryView(opts: {
  id: string;
  bundle: BundleDef;
  d: BundleDetail;
  follow: Follow | null;
  hasPendingWrite: boolean;
  noDelivery: boolean;
  baseline: BundleBuildBaseline | null;
  sawBuilding: boolean;
  buildingSeenAt: number;
  report: JobReport | undefined;
  build?: { ask: BuildAsk | null; progress: BuildProgress | null };
  statuses: ReturnType<typeof useEdgeStatuses>;
  late: boolean;
}): DeliveryViewModel {
  const { id, bundle, d, follow, hasPendingWrite, noDelivery, baseline, sawBuilding, buildingSeenAt, report, build, statuses, late } = opts;
  const purpose = bundle.purpose ?? "block";
  const delivered = purpose === "block" || purpose === "allow";
  const following = followBuildState({
    id,
    bundle,
    d,
    follow,
    hasPendingWrite,
    baseline,
    fromPreSave: follow?.bundle !== undefined,
    sawBuilding,
    buildingSeenAt,
    report,
    build,
  });
  const built = builtStage(bundle, d, following);
  const edges = bundleDeliveryEdges(statuses, d.head, d.edges);
  const total = Object.keys(d.edges).length;
  const publishedTo = Object.values(d.edges).filter((h) => Boolean(d.head) && h.published === d.head).length;
  const expectsBuild = follow?.effects ? follow.effects.builds.includes(id) : true;
  const effectEdges = follow?.effects?.edges ?? [];
  // Bundle-only saves list consuming edges in `effects.edges` for bundle-head delivery without
  // changing `config_id` (`effects.edge_configs` omits them); only require edge-config settlement
  // on build saves for edges whose rendered configuration object actually changed.
  const configEffectEdges = expectsBuild ? Object.keys(follow?.effects?.edge_configs ?? {}) : effectEdges;
  const edgeOnlyFollow = !noDelivery && follow !== null && !hasPendingWrite && !expectsBuild && effectEdges.length > 0;
  const configEdges = buildConfigEdges(configEffectEdges, statuses, follow, late);
  const configPublished = configEdges.filter((e) => e.published === true).length;
  const edgeConfigSettled = configEffectEdges.length === 0 || rolloutSettled(configEdges);
  const done = isBundleDeliveryDone(delivered, expectsBuild, built.state, total, publishedTo, edges, edgeConfigSettled);
  const through = noDelivery || (!hasPendingWrite && done);
  const showEdgeStages = delivered || edgeOnlyFollow || configEdges.length > 0;
  const visibleEdges = mergeVisibleEdges(edgeOnlyFollow, edges, configEdges);
  const hasMixedConfig = !edgeOnlyFollow && configEdges.length > 0;
  const stageEdges = hasMixedConfig ? visibleEdges : edges;
  const stageTotal = hasMixedConfig ? visibleEdges.length : total;
  const stagePublished = hasMixedConfig ? countMixedPublished(d, visibleEdges, configEdges) : publishedTo;
  const stages = buildDeliveryStages({
    feedCount: (bundle.feeds ?? []).length,
    built,
    showEdgeStages,
    edgeOnlyFollow,
    settledBuild: built.state === "done",
    total: stageTotal,
    publishedTo: stagePublished,
    edges: stageEdges,
    configEdges,
    configPublished,
  });
  return { delivered, showEdgeStages, visibleEdges, stages, nextSettled: follow !== null && through };
}

function useStatusPollEffect(interval: number | undefined, id: string, qc: ReturnType<typeof useQueryClient>) {
  React.useEffect(() => {
    if (!interval) return;
    const t = window.setInterval(() => void qc.invalidateQueries({ queryKey: qk.bundle(id, "status") }), interval);
    return () => window.clearInterval(t);
  }, [interval, id, qc]);
}

function isPostBaselineStatusRead(baseline: BundleBuildBaseline | null, read: number): boolean {
  return baseline === null || baseline.readAt === 0 || read === 0 || read > baseline.readAt;
}

function resolveBundleFollowLifecycle(opts: {
  id: string;
  d: BundleDetail;
  follow: Follow | null;
  hasPendingWrite: boolean;
  reset: boolean;
  track: { settled: boolean; sawBuilding: boolean; buildingSeenAt: number; fallbackBaseline: BundleBuildBaseline | null };
}) {
  const { id, d, follow, hasPendingWrite, reset, track } = opts;
  const noDelivery = isNoDeliveryFollow(id, follow, hasPendingWrite);
  const target = buildTargetCheck(id, d, follow);
  const fallbackBaseline = computeFallbackBaseline(reset, track.fallbackBaseline, follow, d, target);
  const baseline = follow?.bundle ?? fallbackBaseline;
  const read = readOrder(d);
  const followReplaced = follow !== null && !hasPendingWrite && isReplacedIncarnation(d, target, read, baseline);
  const obsoleteFollow = noDelivery || followReplaced;
  const activeFollow = followReplaced ? null : follow;
  const postBaseline = isPostBaselineStatusRead(baseline, read);
  const sawBuilding = (!reset && track.sawBuilding) || (activeFollow !== null && d.building && postBaseline);
  const buildingSeenAt = computeBuildingSeenAt(activeFollow, d, postBaseline, reset, track.buildingSeenAt, read);
  return {
    noDelivery,
    activeFollow,
    baseline,
    fallbackBaseline,
    sawBuilding,
    buildingSeenAt,
    settled: obsoleteFollow || (!reset && track.settled),
    obsoleteFollowId: obsoleteFollow ? follow?.id : undefined,
  };
}

/**
 * Where the bundle is on its way to the edges (DESIGN §6.4): saved, built, published, applied,
 * with each edge's state. While a change made to the bundle is followed, the bundle's status and
 * the edges are read again until the change is applied or only offline edges are left.
 */
export function BundleDelivery({
  bundle,
  d,
  build,
}: Readonly<{
  bundle: BundleDef;
  d: BundleDetail;
  build?: { ask: BuildAsk | null; progress: BuildProgress | null };
}>) {
  const qc = useQueryClient();
  const id = bundle.id ?? "";
  const followKey = bundleFollowKey(id);
  const follow = useFollow(followKey);
  const followPending = useFollowPending(followKey);
  const hasPendingWrite = Boolean(follow?.pendingWrite) || followPending;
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
  const life = resolveBundleFollowLifecycle({ id, d, follow, hasPendingWrite, reset, track });
  React.useEffect(() => {
    if (life.obsoleteFollowId !== undefined) dismissFollow(followKey, life.obsoleteFollowId);
  }, [followKey, life.obsoleteFollowId]);

  const clock = useFollowClock(life.activeFollow, life.settled);
  const statuses = useEdgeStatuses(clock.interval);
  useStatusPollEffect(clock.interval, id, qc);

  const view = computeDeliveryView({
    id,
    bundle,
    d,
    follow: life.activeFollow,
    hasPendingWrite,
    noDelivery: life.noDelivery,
    baseline: life.baseline,
    sawBuilding: life.sawBuilding,
    buildingSeenAt: life.buildingSeenAt,
    report,
    build,
    statuses,
    late: clock.late,
  });
  const trackChanged =
    reset || view.nextSettled !== track.settled || life.sawBuilding !== track.sawBuilding || life.buildingSeenAt !== track.buildingSeenAt;
  if (trackChanged) {
    setTrack({
      followId,
      settled: view.nextSettled,
      sawBuilding: life.sawBuilding,
      buildingSeenAt: life.buildingSeenAt,
      fallbackBaseline: life.fallbackBaseline,
    });
  }
  const purpose = bundle.purpose ?? "block";
  const hiddenEdgesCount = statuses.edges ? Math.max(0, statuses.edges.length - view.visibleEdges.length) : 0;
  return (
    <Panel
      title="Delivery to edges"
      description={
        view.delivered
          ? "A change reaches devices when the bundle is built with it, core publishes that version, and each edge applies it."
          : `A ${label(BUNDLE_PURPOSE, purpose).toLowerCase()} bundle is used by core and is not delivered to edges as a filter.`
      }
    >
      <div className="space-y-3">
        <RolloutChain stages={view.stages} />
        {clock.stopped && (
          <output className="block text-small text-muted-foreground">
            This page stopped checking after {Math.round(FOLLOW_MAX_MS / 60_000)} minutes. The build and edges above show their last known state.
          </output>
        )}
        {d.error && (
          <AttentionCallout
            item={{
              tone: "critical",
              title: "The last build failed",
              effect: failedBuildEffect(d),
              next: view.delivered
                ? "The build is tried again when its feeds change, or with Build now."
                : "The build is tried again when its feeds change.",
            }}
            actions={<SafeText multiline className="block w-full font-mono text-small">{d.error}</SafeText>}
          />
        )}
        {view.showEdgeStages && (
          <>
            <EdgeRolloutList edges={view.visibleEdges} />
            {hiddenEdgesCount > 0 && statuses.edges && (
              <Explain>
                {hiddenEdgesCount} of {statuses.edges.length} edges serve no profile that uses this bundle, so they do not receive it.
              </Explain>
            )}
          </>
        )}
        <UsedBy bundle={bundle} />
      </div>
    </Panel>
  );
}
