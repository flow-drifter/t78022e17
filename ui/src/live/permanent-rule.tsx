import { useState } from "react";
import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { ShieldBan, ShieldCheck } from "lucide-react";
import { listEntities } from "@/api/entities";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import { useAppendFeedLines, useFeedFile, useFeedStatuses } from "@/api/queries/lists";
import type { BundlePurpose } from "@/api/schema";
import type { BundleDef, BundleFeed, Explanation, FeedDef, LogRecord, ProfileDef } from "@/api/types";
import { ruleFor, ruleReach, ruleSafe, type Action, type RuleReach } from "@/features/bundles/rule";
import { splitRule, withComment } from "@/features/bundles/rule-comment";
import {
  CHECKS_EVERY_ANSWER,
  hostMappingRewrites,
  outcomeName,
  PARTIAL_EXPLANATION,
  underZone,
} from "@/features/check/preview";
import { asReason, stageText } from "@/features/queries/reason";
import { displayText } from "@/lib/defang";
import { isOwnList } from "@/features/feeds/state";
import { escapeControl } from "@/lib/text";
import { Choice, FactList, Note, PanelAction, UnavailableAction } from "../../console/primitives";
import { countLabel } from "../../console/routes";
import { RuleComment } from "../../console/rule-comment";
import { timestamp } from "../../console/time";
import { sameStringList } from "./helpers";
import { Loading } from "./loading";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { mapWriteError } from "./write-feedback";

export type PermanentRuleType = "dns" | "ip";

export type PermanentRuleLogContext = Partial<
  Pick<LogRecord, "profile" | "reason" | "decision" | "qname" | "qtype" | "source_addr" | "device" | "ctag">
>;

export interface ManualRuleDestination {
  feed: FeedDef & { id: string };
  reach: RuleReach;
  uncovered: RuleReach["profiles"];
  preferred: number;
  effectiveBundles: string[];
  effectiveProfiles: string[];
}

export interface ActiveLiveRewrite {
  bundleId: string;
  bundleName: string;
  index: number;
  kind: "rewrite" | "host_mapping";
  feedName?: string;
}

export interface LivePermanentRuleResolution {
  choices: ManualRuleDestination[];
  overridden: ManualRuleDestination[];
  /** Destinations whose own exception or `$badfilter` rule would cancel the new block. */
  cancelled: ManualRuleDestination[];
  rewrite: ActiveLiveRewrite | null;
}

const IPV4_LITERAL = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function ruleTypeForTarget(target: string): PermanentRuleType {
  if (!IPV4_LITERAL.test(target)) return "dns";
  const octets = target.split(".").map(Number);
  return octets.every((n) => n >= 0 && n <= 255) ? "ip" : "dns";
}

export type FeedMemberRuleType = "dns" | "ip" | "browser";

/**
 * Rule types a feed can actually supply to a bundle of `purpose`, combining Core's format
 * `produces` metadata (with a fallback only while formats load), the feed's effective storage
 * modes (`browser` defaults to `drop` in Core unless explicitly enabled), and the bundle purpose
 * (`lookup_scope` is DNS-only, `reference` has no browser rules, `ids` uses original signatures, and
 * `ignore` takes every rule for what it is written for).
 */
export function availableFeedRuleTypes(
  feed: FeedDef | undefined,
  purpose?: BundlePurpose,
  formats?: readonly { format: string; produces?: readonly string[] }[],
): FeedMemberRuleType[] {
  if (purpose === "ids" || purpose === "ignore") return [];
  const format = feed?.format ?? "adblock";
  const formatInfo = formats?.find((f) => f.format === format);
  const produces = formatInfo?.produces;
  const formatProducesDns = produces ? produces.includes("dns") : true;
  const formatProducesIp = produces ? produces.includes("ip") : format !== "hosts";
  const formatProducesBrowser = produces ? produces.includes("browser") : format === "adblock";

  const out: FeedMemberRuleType[] = [];
  if (formatProducesDns && feed?.modes?.dns?.mode !== "drop") {
    out.push("dns");
  }
  if (purpose !== "lookup_scope" && formatProducesIp && feed?.modes?.ip?.mode !== "drop") {
    out.push("ip");
  }
  const browserMode = feed?.modes?.browser?.mode;
  const browserEnabled = browserMode === "replace" || browserMode === "aggregate";
  if (purpose !== "lookup_scope" && purpose !== "reference" && formatProducesBrowser && browserEnabled) {
    out.push("browser");
  }
  return out;
}

/**
 * Effective rule types a bundle takes from a feed, combining format capabilities, the feed's
 * storage modes, bundle purpose, and the bundle member's optional `rule_types` restriction.
 */
export function effectiveMemberRuleTypes(
  feed: FeedDef | undefined,
  member?: Pick<BundleFeed, "rule_types">,
  purpose?: BundlePurpose,
  formats?: readonly { format: string; produces?: readonly string[] }[],
): FeedMemberRuleType[] {
  const available = availableFeedRuleTypes(feed, purpose, formats);
  const allowed = member?.rule_types;
  if (!allowed || allowed.length === 0) return available;
  return available.filter((rt) => allowed.includes(rt));
}

export function bundleTakesFeedRuleType(
  bundle: BundleDef,
  feed: FeedDef | undefined,
  feedId: string,
  ruleType: PermanentRuleType,
): boolean {
  const member = (bundle.feeds ?? []).find((f) => f.feed === feedId);
  if (!member) return false;
  return effectiveMemberRuleTypes(feed, member, bundle.purpose).includes(ruleType);
}

export interface PermanentRuleTargetChoice {
  name: string;
  label: string;
  literalRule?: string;
}

function preferredFeedRank(feedId: string, action: Action, suggestedFeed?: string): number {
  if (suggestedFeed && feedId === suggestedFeed) return -1;
  if (feedId === `manual-${action}`) return 0;
  if (feedId === "manual-block") return 1;
  return 2;
}

function feedAcceptsRuleType(feed: FeedDef, ruleType: PermanentRuleType): boolean {
  return ruleType === "ip" ? feed.modes?.ip?.mode !== "drop" : feed.modes?.dns?.mode !== "drop";
}

/** What Core checks before it saves: every allow or block bundle the line works in, and their profiles. */
function effectiveReachBundleAndProfileIds(reach: RuleReach): {
  bundleIds: string[];
  profileIds: string[];
} {
  const bundles = new Set<string>(reach.bundles.map((b) => b.id).filter((id): id is string => Boolean(id)));
  const profiles = new Set<string>(
    reach.profiles.map(({ profile }) => profile.id).filter((id): id is string => Boolean(id)),
  );
  for (const item of reach.elsewhere) {
    if (item.bundle.id) bundles.add(item.bundle.id);
    for (const p of item.profiles) {
      if (p.id) profiles.add(p.id);
    }
  }
  return {
    bundleIds: [...bundles].toSorted((a, b) => a.localeCompare(b)),
    profileIds: [...profiles].toSorted((a, b) => a.localeCompare(b)),
  };
}

/**
 * Whether a rule in a destination reaching `reach` changes the answer asked about. For an allow only
 * an allow bundle does: an exception in a block bundle lifts blocks of its own feed alone, and the
 * name is blocked by another one.
 */
function destinationMatchesContext(
  reach: RuleReach,
  log?: PermanentRuleLogContext,
  blockingReach?: RuleReach,
): { matches: boolean; uncovered: RuleReach["profiles"] } {
  const direct = new Set(reach.profiles.map(({ profile }) => profile.id));
  if (log) return { matches: direct.has(log.profile ?? ""), uncovered: [] };
  if (blockingReach) {
    const coversProfile = blockingReach.profiles.some(({ profile }) => direct.has(profile.id));
    if (!coversProfile) return { matches: false, uncovered: [] };
    const uncovered = blockingReach.profiles.filter(
      ({ profile }) =>
        !direct.has(profile.id) && blockingReach.bundles.some((b) => (profile.block ?? []).includes(b.id ?? "")),
    );
    return { matches: true, uncovered };
  }
  return { matches: reach.profiles.length > 0, uncovered: [] };
}

function activeRewriteKind(
  blockResponseType: string,
  qtype: string | null | undefined,
  outcome: unknown,
): "rewrite" | "host_mapping" | null {
  const kind = outcomeName(outcome);
  if (kind === "rewrite") return "rewrite";
  if (kind === "host_mapping" && hostMappingRewrites(outcome, qtype, blockResponseType)) {
    return "host_mapping";
  }
  return null;
}

function findActiveLiveRewrite(
  profile: ProfileDef | undefined,
  bundles: readonly BundleDef[],
  feeds: readonly FeedDef[],
  explanations: Readonly<Record<string, Explanation | undefined>>,
  qtype?: string | null,
): ActiveLiveRewrite | null {
  const blockOrder = profile?.block ?? [];
  const blockResponseType = profile?.block_response?.type ?? "null_ip";
  for (const [index, bundleId] of blockOrder.entries()) {
    const res = Object.hasOwn(explanations, bundleId) ? explanations[bundleId] : undefined;
    if (!res) continue;
    // Keep scanning past `block` outcomes so destinations in a later rewriting bundle stay excluded.
    const rewriteKind = activeRewriteKind(blockResponseType, qtype, res.outcome);
    if (!rewriteKind) continue;
    const decisive = res.matches.find((m) => m.role === "decisive");
    const feedId = decisive?.feed;
    return {
      bundleId,
      bundleName: bundles.find((b) => b.id === bundleId)?.name || bundleId,
      index,
      kind: rewriteKind,
      feedName: feedId ? (feeds.find((f) => f.id === feedId)?.name || feedId) : undefined,
    };
  }
  return null;
}

/** What stops a block added to `choice` from blocking the name in the profile's block order, if anything. */
function blockStoppedBy(
  choice: ManualRuleDestination,
  blockOrder: readonly string[],
  explanations: Readonly<Record<string, Explanation | undefined>>,
  rewrite: ActiveLiveRewrite | null,
): "own_rule" | "rewrite" | null {
  const holding = choice.reach.bundles.map((b) => b.id ?? "").filter((id) => blockOrder.includes(id));
  const standing = holding.filter(
    (id) => !(Object.hasOwn(explanations, id) && explanations[id]?.block_cancelled_in.includes(choice.feed.id)),
  );
  if (holding.length > 0 && standing.length === 0) return "own_rule";
  if (!rewrite) return null;
  // Inside a single bundle, `$dnsrewrite` runs before network block rules, whereas network
  // block rules run before host-IP mappings (crates/picket-rules/src/matcher.rs).
  const last = rewrite.kind === "host_mapping" ? rewrite.index : rewrite.index - 1;
  return standing.some((id) => blockOrder.indexOf(id) <= last) ? null : "rewrite";
}

/**
 * Computes eligible manual Adblock feed destinations for a permanent allow/block rule, respecting
 * both feed storage modes and per-bundle `rule_types` restrictions.
 */
export function eligibleLiveManualFeeds(
  feeds: readonly FeedDef[],
  bundles: readonly BundleDef[],
  profiles: readonly ProfileDef[],
  action: Action,
  log?: PermanentRuleLogContext,
  blockingReach?: RuleReach,
  options?: Readonly<{ ruleType?: PermanentRuleType; suggestedFeed?: string }>,
): ManualRuleDestination[] {
  const ruleType = options?.ruleType ?? "dns";
  const suggestedFeed = options?.suggestedFeed;
  const policyBundles = bundles.filter((b) => (b.purpose ?? "block") === "block" || b.purpose === "allow");
  const out: ManualRuleDestination[] = [];

  for (const feed of feeds) {
    const feedId = feed.id;
    if (!feedId || !isOwnList(feed) || (feed.format ?? "adblock") !== "adblock") continue;
    if (feed.enabled === false || !feedAcceptsRuleType(feed, ruleType)) continue;

    const effectiveBundles = policyBundles.filter((b) => bundleTakesFeedRuleType(b, feed, feedId, ruleType));
    const reach = ruleReach(action, feedId, effectiveBundles, [...profiles]);
    const check = destinationMatchesContext(reach, log, blockingReach);
    if (!check.matches) continue;

    const ids = effectiveReachBundleAndProfileIds(reach);
    out.push({
      feed: feed as FeedDef & { id: string },
      reach,
      uncovered: check.uncovered,
      preferred: preferredFeedRank(feedId, action, suggestedFeed),
      effectiveBundles: ids.bundleIds,
      effectiveProfiles: ids.profileIds,
    });
  }

  return out.toSorted((a, b) => a.uncovered.length - b.uncovered.length || a.preferred - b.preferred);
}

/**
 * Resolves manual Adblock feed destinations for a permanent rule, setting apart those where a block
 * would not block the name: an active rewrite is read first, or the feed's own rules cancel it.
 */
export function resolveLivePermanentRuleDestinations(opts: {
  feeds: readonly FeedDef[];
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  action: Action;
  log?: PermanentRuleLogContext;
  blockingReach?: RuleReach;
  ruleType?: PermanentRuleType;
  explanations?: Readonly<Record<string, Explanation | undefined>>;
  suggestedFeed?: string;
}): LivePermanentRuleResolution {
  const ruleType = opts.ruleType ?? "dns";
  const all = eligibleLiveManualFeeds(
    opts.feeds,
    opts.bundles,
    opts.profiles,
    opts.action,
    opts.log,
    opts.blockingReach,
    { ruleType, suggestedFeed: opts.suggestedFeed },
  );
  if (opts.action !== "block" || ruleType !== "dns" || !opts.log?.profile || !opts.explanations) {
    return { choices: all, overridden: [], cancelled: [], rewrite: null };
  }
  const profile = opts.profiles.find((p) => p.id === opts.log?.profile);
  const rewrite = findActiveLiveRewrite(profile, opts.bundles, opts.feeds, opts.explanations, opts.log.qtype);
  const blockOrder = profile?.block ?? [];
  const choices: ManualRuleDestination[] = [];
  const overridden: ManualRuleDestination[] = [];
  const cancelled: ManualRuleDestination[] = [];
  for (const choice of all) {
    const stopped = blockStoppedBy(choice, blockOrder, opts.explanations, rewrite);
    if (stopped === "own_rule") cancelled.push(choice);
    else if (stopped === "rewrite") overridden.push(choice);
    else choices.push(choice);
  }
  return { choices, overridden, cancelled, rewrite };
}

function rewriteSourceLabel(rewrite: ActiveLiveRewrite): string {
  const bundle = escapeControl(rewrite.bundleName);
  return rewrite.feedName ? `${escapeControl(rewrite.feedName)} (${bundle})` : bundle;
}

function rewriteRuleNoun(rewrite: ActiveLiveRewrite): string {
  return rewrite.kind === "host_mapping" ? "host mapping" : "rewrite rule";
}

function rewriteBlockedReason(rewrite: ActiveLiveRewrite): string {
  const noun = rewriteRuleNoun(rewrite);
  const editTarget = rewrite.feedName ? ` in ${escapeControl(rewrite.feedName)}` : "";
  const scope = rewrite.kind === "host_mapping" ? "later bundles" : "available destinations";
  return `The ${noun} in ${rewriteSourceLabel(rewrite)} takes precedence over block rules in ${scope}. Edit or remove that ${noun}${editTarget} instead.`;
}

function rewriteOverriddenChoiceReason(rewrite: ActiveLiveRewrite, feedName: string): string {
  const noun = rewriteRuleNoun(rewrite);
  return `The ${noun} in ${rewriteSourceLabel(rewrite)} now takes precedence over ${escapeControl(feedName)}. Edit that ${noun} instead.`;
}

function ownRuleReason(feedName: string): string {
  return `${escapeControl(feedName)} has an exception or $badfilter rule for this name, which cancels a block added to the same feed. Edit that rule instead.`;
}

function allowBundleReason(feedName: string, bundle: BundleDef): string {
  return `The profiles that use the allow bundle ${escapeControl(bundle.name || bundle.id || "")} changed. It also holds ${escapeControl(feedName)}, and a block line there allows the name. Review the updated reach before saving.`;
}

/** Why the destination under review is no longer offered; null when it isn't for what the lists say. */
function lostChoiceReason(
  reviewed: ReviewedSnapshot,
  { overridden, cancelled, rewrite }: LivePermanentRuleResolution,
): string | null {
  const among = (list: readonly ManualRuleDestination[]) => list.some((c) => c.feed.id === reviewed.feedId);
  if (rewrite && among(overridden)) return rewriteOverriddenChoiceReason(rewrite, reviewed.feedName);
  return among(cancelled) ? ownRuleReason(reviewed.feedName) : null;
}

function rewriteHintText(rewrite: ActiveLiveRewrite): string {
  const noun = rewriteRuleNoun(rewrite);
  const position = rewrite.kind === "host_mapping" ? "in or checked before" : "checked before";
  return `Only feeds ${position} ${escapeControl(rewrite.bundleName)} can override its ${noun} in ${rewriteSourceLabel(rewrite)}. Edit that ${noun} if you want to change it there instead.`;
}

function orderedBlockBundles(profile: ProfileDef | undefined): string[] {
  return [...new Set((profile?.block ?? []).filter(Boolean))];
}

class RewriteExplainError extends Error {
  constructor(
    readonly bundleId: string,
    readonly detail: string,
    cause: unknown,
  ) {
    super(detail, { cause });
  }
}

function formatRewriteExplainError(err: unknown, bundles: readonly BundleDef[]): string {
  if (err instanceof RewriteExplainError) {
    const bundleName = bundles.find((b) => b.id === err.bundleId)?.name || err.bundleId;
    return `Could not check active rewrite rules for ${escapeControl(bundleName)}: ${escapeControl(err.detail)}`;
  }
  return `Could not check active rewrite rules: ${escapeControl(errorMessage(err))}`;
}

interface RewriteExplainKey {
  /** The name that was asked for or answered, which the rule is meant to block. */
  name: string;
  /** The name in the rule: the same, or a parent the operator chose. */
  block: string;
  profile: string;
  bundles: string;
  blockResponse: string;
  qtype: string;
  sourceAddr: string;
  device: string;
  ctag: string;
}

const ruleCase = (name: string) => name.replace(/\.$/, "").toLowerCase();

function makeRewriteExplainKey(
  name: string,
  profile: ProfileDef | undefined,
  log: PermanentRuleLogContext | undefined,
): RewriteExplainKey {
  return {
    name: log?.qname && underZone(log.qname, name) ? ruleCase(log.qname) : ruleCase(name),
    block: ruleCase(name),
    profile: log?.profile ?? "",
    bundles: orderedBlockBundles(profile).join(","),
    blockResponse: profile?.block_response?.type ?? "null_ip",
    qtype: log?.qtype ?? "",
    sourceAddr: log?.source_addr ?? "",
    device: log?.device ?? "",
    ctag: log?.ctag ?? "",
  };
}

function explainQueryParamsOf(key: RewriteExplainKey) {
  return {
    name: key.name,
    ...(key.block !== key.name ? { block: key.block } : {}),
    ...(key.qtype ? { qtype: key.qtype } : {}),
    ...(key.device ? { client: key.device } : {}),
    ...(key.sourceAddr ? { source_addr: key.sourceAddr } : {}),
    ...(key.ctag ? { tags: key.ctag } : {}),
  };
}

async function explainSingleBundleForRewrite(
  bundleId: string,
  query: ReturnType<typeof explainQueryParamsOf>,
  signal?: AbortSignal,
): Promise<Explanation | null> {
  try {
    return await unwrap(
      client.GET("/api/ui/v1/bundles/{id}/explain", {
        params: { path: { id: bundleId }, query },
        signal,
      }),
    );
  } catch (err) {
    if (signal?.aborted) throw err;
    if (err instanceof ApiError && err.status === 404) return null;
    throw new RewriteExplainError(bundleId, errorMessage(err), err);
  }
}

async function explainBlockBundlesForRewrite(
  key: RewriteExplainKey,
  signal?: AbortSignal,
): Promise<Record<string, Explanation | undefined>> {
  const explanations = Object.create(null) as Record<string, Explanation | undefined>;
  const bundleIds = key.bundles ? key.bundles.split(",") : [];
  const query = explainQueryParamsOf(key);
  for (const bundleId of bundleIds) {
    if (signal?.aborted) throw new DOMException("Aborted", "AbortError");
    const explanation = await explainSingleBundleForRewrite(bundleId, query, signal);
    if (!explanation) continue;
    explanations[bundleId] = explanation;
    if (activeRewriteKind(key.blockResponse, key.qtype, explanation.outcome) !== null) break;
  }
  return explanations;
}

function useRewritePrecedence(
  key: RewriteExplainKey,
  bundles: readonly BundleDef[],
  enabled: boolean,
) {
  const explainQuery = useQuery({
    queryKey: qk.bundleRewritePrecedence(key),
    queryFn: ({ signal }) => explainBlockBundlesForRewrite(key, signal),
    enabled,
    retry: false,
    refetchOnWindowFocus: false,
  });
  return {
    checkingRewrite: enabled && explainQuery.isPending,
    explainError: enabled && explainQuery.error ? formatRewriteExplainError(explainQuery.error, bundles) : null,
    explanations: enabled ? explainQuery.data : undefined,
  };
}

interface CancelledAllow {
  bundleId: string;
  bundleName: string;
  rules: Explanation["allow_cancelled_by"];
  leavesAnswer: boolean;
}

interface BlockedAnswer {
  value: string;
  stage?: string;
}

/** What of the answer a query was blocked for; null when it was blocked for its own name. */
function blockedAnswer(log: PermanentRuleLogContext | undefined): BlockedAnswer | null {
  const reason = asReason(log?.reason);
  return reason?.value && reason.stage !== "query" ? { value: reason.value, stage: reason.stage } : null;
}

interface CancelledAllowState {
  checking: boolean;
  /** The blocked part of the answer that the block lists still check after the allow. */
  answer: BlockedAnswer | null;
  cancelled: readonly CancelledAllow[];
  error: unknown;
}

/**
 * Asks Core which allow bundles of `choice` have a `$badfilter` rule that would cancel the new allow line, and
 * whether the block lists would still check what the query was blocked for.
 */
function useCancelledAllow(
  choice: ManualRuleDestination | undefined,
  key: RewriteExplainKey,
  log: PermanentRuleLogContext | undefined,
  profile: ProfileDef | undefined,
  { action, safe, opened }: Readonly<{ action: Action; safe: boolean; opened: boolean }>,
): CancelledAllowState {
  const bundles = (choice?.reach.bundles ?? []).flatMap((b) =>
    b.id ? [{ id: b.id, name: b.name || b.id, feeds: b.feeds }] : [],
  );
  const answer = blockedAnswer(log);
  const query = {
    ...explainQueryParamsOf(key),
    ...(answer && log?.profile ? { profile: log.profile, answer: answer.value } : {}),
  };
  const active = opened && safe && action === "allow" && bundles.length > 0;
  const result = useQuery({
    queryKey: qk.allowCancelled({ bundles, query, checks: profile?.response_checks }),
    queryFn: ({ signal }) =>
      Promise.all(
        bundles.map(async ({ id, name }): Promise<CancelledAllow> => {
          const explanation = await unwrap(
            client.GET("/api/ui/v1/bundles/{id}/explain", { params: { path: { id }, query }, signal }),
          );
          return {
            bundleId: id,
            bundleName: name,
            rules: explanation.allow_cancelled_by,
            leavesAnswer: explanation.allow_leaves_answer,
          };
        }),
      ),
    enabled: active,
    retry: false,
    refetchOnWindowFocus: false,
  });
  return {
    // The first check only: feeds can change every second, and each run asks again.
    checking: active && result.isPending,
    answer: active && result.data?.some((b) => b.leavesAnswer) ? answer : null,
    cancelled: active ? (result.data ?? []).filter((b) => b.rules.length > 0) : [],
    error: active ? result.error : null,
  };
}

function CancelledAllowNotice({
  state,
  feeds,
  exists,
  flagged,
}: Readonly<{
  state: CancelledAllowState;
  feeds: readonly FeedDef[];
  exists: boolean;
  flagged: ReadonlySet<string> | undefined;
}>) {
  if (state.checking) return <Loading layout="text">Checking whether another rule cancels this one…</Loading>;
  if (state.error) {
    return (
      <Note severity="warning" title="Could not check whether another rule cancels this one">
        <p>{escapeControl(errorMessage(state.error))}</p>
      </Note>
    );
  }
  return (
    <>
      <CancellingRules cancelled={state.cancelled} feeds={feeds} />
      {state.answer && (
        <Note severity="warning" title="This rule doesn't allow the answer">
          <p>{CHECKS_EVERY_ANSWER}</p>
          <p>
            This query was blocked for {displayText(state.answer.value, flagged ?? new Set())}
            {state.answer.stage ? `, ${stageText(state.answer.stage)}` : ""}. It stays blocked unless another rule allows that.
          </p>
        </Note>
      )}
      {!exists && (state.cancelled.length > 0 || state.answer) && <p>You can still add the rule.</p>}
    </>
  );
}

function CancellingRules({
  cancelled,
  feeds,
}: Readonly<{ cancelled: readonly CancelledAllow[]; feeds: readonly FeedDef[] }>) {
  if (cancelled.length === 0) return null;
  return (
    <Note severity="warning" title="Another rule cancels this one">
      {cancelled.map(({ bundleId, bundleName, rules }) => (
        <div key={bundleId}>
          <p>In the allow bundle {escapeControl(bundleName)}, it doesn't allow this query because of:</p>
          <ul>
            {rules.map(({ feed, rule, line }) => (
              <li key={`${feed}:${line}:${rule}`}>
                <code>{escapeControl(rule)}</code> in {escapeControl(feeds.find((f) => f.id === feed)?.name || feed)}
                {line ? ` (line ${line})` : ""}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </Note>
  );
}

/** More names than these don't fit beside their label. */
const NAMED_PROFILES = 3;

function profileListText(profiles: readonly ProfileDef[]): string {
  if (profiles.length > NAMED_PROFILES) return countLabel(profiles.length, "profile");
  return profiles.map((p) => escapeControl(p.name || p.id || "")).join(", ");
}

function RuleReachSummary({
  action,
  reach,
  uncovered,
}: Readonly<{
  action: Action;
  reach: RuleReach;
  uncovered: RuleReach["profiles"];
}>) {
  const block = action === "block";
  return (
    <>
      {reach.bundles.map((bundle) => {
        const users = reach.profiles
          .filter(({ profile }) => ((block ? profile.block : profile.allow) ?? []).includes(bundle.id ?? ""))
          .map(({ profile }) => profile);
        return (
          <FactList
            key={bundle.id}
            rows={[
              { label: block ? "Block bundle" : "Allow bundle", value: escapeControl(bundle.name || bundle.id || "") },
              { label: block ? "Blocks the name for" : "Used by", value: users.length ? profileListText(users) : "No profiles" },
            ]}
          />
        );
      })}
      {reach.elsewhere.map(({ bundle, what, profiles }) =>
        (bundle.purpose ?? "block") === "block" || bundle.purpose === "allow" ? (
          <FactList
            key={bundle.id}
            rows={[
              { label: block ? "Allows the name instead in" : "Lifts this feed's own blocks in", value: escapeControl(bundle.name || bundle.id || "") },
              { label: "Used by", value: profiles.length ? profileListText(profiles) : "No profiles" },
            ]}
          />
        ) : (
          <p key={bundle.id}>
            {escapeControl(bundle.name || bundle.id || "")} · {what}
          </p>
        ),
      )}
      {uncovered.length > 0 && (
        <FactList
          rows={[
            {
              label: "Not covered",
              value: profileListText(uncovered.map(({ profile }) => profile)),
            },
          ]}
        />
      )}
    </>
  );
}

interface ReviewedSnapshot {
  feedId: string;
  feedName: string;
  bundleIds: string[];
  profileIds: string[];
  openedAtMs: number;
}

function makeReviewedSnapshot(choice: ManualRuleDestination): ReviewedSnapshot {
  return {
    feedId: choice.feed.id,
    feedName: choice.feed.name || choice.feed.id,
    bundleIds: choice.effectiveBundles,
    profileIds: choice.effectiveProfiles,
    openedAtMs: Date.now(),
  };
}

function isIsoExpired(iso: string | null | undefined, atMs: number): boolean {
  if (!iso) return false;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) && parsed <= atMs;
}

function isIsoExpiredNow(iso: string | null | undefined): boolean {
  return isIsoExpired(iso, Date.now());
}

function permanentRuleLabel(block: boolean, hasLog: boolean, buttonLabel?: string): string {
  if (buttonLabel) return buttonLabel;
  if (!hasLog) return block ? "Block…" : "Allow permanently…";
  return block ? "Block" : "Allow permanently";
}

function unavailableRuleReason(opts: {
  safe: boolean;
  loading: boolean;
  checkingRewrite: boolean;
  explainError: string | null;
  block: boolean;
  hasLog: boolean;
  suggestedFeed?: string;
  rewrite: ActiveLiveRewrite | null;
  overriddenCount: number;
  cancelled: readonly ManualRuleDestination[];
  partial: boolean;
}): string {
  // A rule that wasn't checked can lift the rewrite.
  const unchecked = opts.partial ? ` ${PARTIAL_EXPLANATION}` : "";
  if (!opts.safe) return "This name cannot be added as a rule.";
  if (opts.loading) return "Loading manual feeds…";
  if (opts.checkingRewrite) return "Checking active rewrite rules…";
  if (opts.explainError) return opts.explainError;
  if (opts.block && opts.rewrite && opts.overriddenCount > 0) return rewriteBlockedReason(opts.rewrite) + unchecked;
  const cancelled = opts.cancelled[0];
  if (cancelled) return ownRuleReason(cancelled.feed.name || cancelled.feed.id) + unchecked;
  if (!opts.hasLog) {
    if (!opts.block) return "No compatible enabled manual Adblock feed is attached to an active profile.";
    const including = opts.suggestedFeed ? ` (including ${escapeControl(opts.suggestedFeed)})` : "";
    return `No compatible enabled manual Adblock feed${including} can block this name for any profile. A feed that is also in one of a profile's allow bundles would allow the name there.`;
  }
  return opts.block
    ? "No compatible enabled manual Adblock feed can block this name for this profile. A feed that is also in one of its allow bundles would allow the name."
    : "No compatible enabled manual Adblock feed covers this profile.";
}

function feedFileContainsRule(content: string | undefined, line: string): boolean {
  if (!content) return false;
  const needle = splitRule(line).rule.toLowerCase();
  if (!needle) return false;
  return content.split(/\r?\n/).some((row) => splitRule(row).rule.toLowerCase() === needle);
}

function ExistingRuleNotice({
  activeChoice,
  line,
  checking,
  exists,
  error,
  onRetry,
}: Readonly<{
  activeChoice: ManualRuleDestination | undefined;
  line: string;
  checking: boolean;
  exists: boolean;
  error: unknown;
  onRetry: () => void;
}>) {
  if (!activeChoice) return null;
  if (checking) {
    return (
      <p role="status" aria-live="polite">
        Checking existing rules in {escapeControl(activeChoice.feed.name || activeChoice.feed.id)}…
      </p>
    );
  }
  if (error) {
    return (
      <ReadErrorNote title="Could not check existing feed rules" error={error} onRetry={onRetry} />
    );
  }
  if (!exists) return null;
  return (
    <Note title="Rule already in this feed">
      <p>
        <code>{escapeControl(line)}</code> is already present in{" "}
        {escapeControl(activeChoice.feed.name || activeChoice.feed.id)}.
      </p>
    </Note>
  );
}

function TargetScopePicker({
  choices = [],
  selected,
  onSelect,
}: Readonly<{
  choices: readonly PermanentRuleTargetChoice[] | undefined;
  selected: PermanentRuleTargetChoice;
  onSelect: (choice: PermanentRuleTargetChoice) => void;
}>) {
  const options = choices.some((c) => c.name === selected.name) ? choices : [selected, ...choices];
  if (options.length < 2) return null;
  return (
    <div className="rule-destination">
      <span>Rule scope</span>
      <Choice
        label="Rule scope"
        value={selected.name}
        onChange={(name) => onSelect(options.find((c) => c.name === name) ?? selected)}
        options={options.map((c) => ({ value: c.name, label: c.label }))}
      />
    </div>
  );
}

function aggregateExpireAfter(choice: ManualRuleDestination | undefined, ruleType: PermanentRuleType): string | undefined {
  if (!choice) return undefined;
  const spec = ruleType === "ip" ? choice.feed.modes?.ip : choice.feed.modes?.dns;
  return spec?.mode === "aggregate" ? (spec.expire_after ?? undefined) : undefined;
}

function ReachChangedNotice({
  activeChoice,
  fallbackChoice,
  overriddenReason,
  onPin,
}: Readonly<{
  activeChoice: ManualRuleDestination | undefined;
  fallbackChoice: ManualRuleDestination | undefined;
  overriddenReason: string | null;
  onPin: (choice: ManualRuleDestination) => void;
}>) {
  let actionControl = undefined;
  if (activeChoice) {
    actionControl = (
      <button type="button" className="text-link" onClick={() => onPin(activeChoice)}>
        Accept updated reach
      </button>
    );
  } else if (fallbackChoice) {
    actionControl = (
      <button type="button" className="text-link" onClick={() => onPin(fallbackChoice)}>
        Choose available feed
      </button>
    );
  }
  let message = "The selected manual feed is no longer eligible for this rule.";
  if (activeChoice) {
    message = "The bundles or profiles reached by this feed changed since you opened this dialog.";
  } else if (overriddenReason) {
    message = overriddenReason;
  }
  return (
    <Note severity="warning" title="Destination reach changed" action={actionControl}>
      <p>{message}</p>
    </Note>
  );
}

function DestinationPicker({
  activeChoice,
  choices,
  choosing,
  onStartChoosing,
  onSelect,
}: Readonly<{
  activeChoice: ManualRuleDestination;
  choices: readonly ManualRuleDestination[];
  choosing: boolean;
  onStartChoosing: () => void;
  onSelect: (choice: ManualRuleDestination) => void;
}>) {
  return (
    <div className="rule-destination">
      <span>Save to</span>
      {!choosing ? (
        <>
          <strong>{escapeControl(activeChoice.feed.name || activeChoice.feed.id)}</strong>
          {choices.length > 1 && (
            <button type="button" className="text-link" onClick={onStartChoosing}>
              Change
            </button>
          )}
        </>
      ) : (
        <Choice
          label="Manual feed"
          value={activeChoice.feed.id}
          onChange={(nextId) => {
            const found = choices.find((c) => c.feed.id === nextId);
            if (found) onSelect(found);
          }}
          options={choices.map((choice) => ({
            value: choice.feed.id,
            label: escapeControl(choice.feed.name || choice.feed.id),
          }))}
        />
      )}
    </div>
  );
}

function hasReachChanged(reviewed: ReviewedSnapshot | null, activeChoice: ManualRuleDestination | undefined): boolean {
  if (reviewed === null) return false;
  if (!activeChoice) return true;
  return (
    !sameStringList(activeChoice.effectiveBundles, reviewed.bundleIds) ||
    !sameStringList(activeChoice.effectiveProfiles, reviewed.profileIds)
  );
}

async function recheckBlockBeforeSubmit(opts: {
  qc: QueryClient;
  action: Action;
  ruleType: PermanentRuleType;
  cleanName: string;
  log: PermanentRuleLogContext | undefined;
  feeds: readonly FeedDef[];
  bundles: readonly BundleDef[];
  reviewed: ReviewedSnapshot;
  activeChoice: ManualRuleDestination;
}): Promise<void> {
  const elsewhere = opts.activeChoice.reach.elsewhere;
  const rewriteLog = opts.ruleType === "dns" && opts.log?.profile ? opts.log : undefined;
  if (opts.action !== "block" || (!rewriteLog && elsewhere.length === 0)) return;
  let freshProfiles: ProfileDef[];
  try {
    freshProfiles = await opts.qc.query({
      queryKey: qk.config("profiles"),
      queryFn: ({ signal }) => listEntities("profiles", signal),
      staleTime: 0,
      retry: false,
    });
  } catch (e) {
    throw new Error(escapeControl(errorMessage(e)), { cause: e });
  }
  const freshProfile = freshProfiles.find((p) => p.id === opts.log?.profile);
  // Core compares which profiles are reached, not whether the line blocks or allows for each.
  const changed = elsewhere.find(({ bundle, profiles }) => {
    const users = freshProfiles.filter((p) => (p.allow ?? []).includes(bundle.id ?? ""));
    return users.length !== profiles.length || users.some((u) => !profiles.some((p) => p.id === u.id));
  });
  if (changed) throw new Error(allowBundleReason(opts.reviewed.feedName, changed.bundle));
  if (!rewriteLog) return;
  const key = makeRewriteExplainKey(opts.cleanName, freshProfile, opts.log);
  let explanations: Record<string, Explanation | undefined>;
  try {
    explanations = await explainBlockBundlesForRewrite(key);
  } catch (e) {
    throw new Error(formatRewriteExplainError(e, opts.bundles), { cause: e });
  }
  opts.qc.setQueryData(qk.bundleRewritePrecedence(key), explanations);
  const rewrite = findActiveLiveRewrite(freshProfile, opts.bundles, opts.feeds, explanations, rewriteLog.qtype);
  const stopped = blockStoppedBy(opts.activeChoice, freshProfile?.block ?? [], explanations, rewrite);
  if (stopped === "own_rule") throw new Error(ownRuleReason(opts.reviewed.feedName));
  if (stopped === "rewrite" && rewrite) {
    throw new Error(rewriteOverriddenChoiceReason(rewrite, opts.reviewed.feedName));
  }
}

async function submitPermanentRule(opts: {
  qc: QueryClient;
  safe: boolean;
  expiresAt: string | null | undefined;
  reviewed: ReviewedSnapshot | null;
  activeChoice: ManualRuleDestination | undefined;
  reachChanged: boolean;
  checkingRewrite: boolean;
  explainError: string | null;
  ruleAlreadyExists: boolean;
  action: Action;
  ruleType: PermanentRuleType;
  cleanName: string;
  log: PermanentRuleLogContext | undefined;
  feeds: readonly FeedDef[];
  bundles: readonly BundleDef[];
  line: string;
  appendLines: ReturnType<typeof useAppendFeedLines>;
  notify: (msg: string) => void;
}) {
  if (!opts.safe) {
    throw new Error("This target cannot be written as an Adblock rule.");
  }
  if (isIsoExpiredNow(opts.expiresAt)) {
    throw new Error("The temporary allow already expired. Review the current query before adding a permanent rule.");
  }
  if (opts.checkingRewrite) {
    throw new Error("Still checking active rewrite rules for this profile.");
  }
  if (opts.explainError) {
    throw new Error(opts.explainError);
  }
  if (opts.ruleAlreadyExists) {
    throw new Error("This rule is already present in the selected feed.");
  }
  if (!opts.reviewed || !opts.activeChoice || opts.reachChanged) {
    throw new Error(
      "Destination eligibility or bundle reach changed while this panel was open. Review the updated reach before saving.",
    );
  }
  await recheckBlockBeforeSubmit({
    qc: opts.qc,
    action: opts.action,
    ruleType: opts.ruleType,
    cleanName: opts.cleanName,
    log: opts.log,
    feeds: opts.feeds,
    bundles: opts.bundles,
    reviewed: opts.reviewed,
    activeChoice: opts.activeChoice,
  });
  try {
    const saved = await opts.appendLines.mutateAsync({
      id: opts.activeChoice.feed.id,
      lines: [opts.line],
      query: {
        expect_action: opts.action,
        expect_rule_type: opts.ruleType,
        expect_bundles: opts.reviewed.bundleIds.join(","),
        expect_profiles: opts.reviewed.profileIds.join(","),
      },
    });
    const feedName = opts.activeChoice.feed.name || opts.activeChoice.feed.id;
    opts.notify(saved.changed ? `Rule added to ${feedName}` : `Rule already present in ${feedName}`);
  } catch (e) {
    throw new Error(mapWriteError(e).message, { cause: e });
  }
}

interface DialogRewriteState {
  checking: boolean;
  error: string | null;
  active: ActiveLiveRewrite | null;
  overriddenCount: number;
  overriddenReason: string | null;
  /** The block bundles whose wildcard and regular expression rules weren't checked for a rewrite. */
  partial: readonly string[];
}

interface ExistingRuleState {
  checking: boolean;
  exists: boolean;
  error: unknown;
  onRetry: () => void;
}

function PermanentRuleDialogBody({
  cleanName,
  ruleType,
  line,
  action,
  contextNote,
  targetChoices,
  selectedTarget,
  onSelectTarget,
  expiresAt,
  sourceExpired,
  feedExpire,
  reachChanged,
  rewriteState,
  existingState,
  cancelledAllow,
  feeds,
  flagged,
  activeChoice,
  choices,
  choosing,
  comment,
  onComment,
  onStartChoosing,
  onPin,
}: Readonly<{
  cleanName: string;
  ruleType: PermanentRuleType;
  line: string;
  action: Action;
  contextNote?: string;
  targetChoices?: readonly PermanentRuleTargetChoice[];
  selectedTarget: PermanentRuleTargetChoice;
  onSelectTarget: (choice: PermanentRuleTargetChoice) => void;
  expiresAt: string | null | undefined;
  sourceExpired: boolean;
  feedExpire: string | undefined;
  reachChanged: boolean;
  rewriteState: DialogRewriteState;
  existingState: ExistingRuleState;
  cancelledAllow: CancelledAllowState;
  feeds: readonly FeedDef[];
  flagged: ReadonlySet<string> | undefined;
  activeChoice: ManualRuleDestination | undefined;
  choices: readonly ManualRuleDestination[];
  choosing: boolean;
  comment: string;
  onComment: (comment: string) => void;
  onStartChoosing: () => void;
  onPin: (choice: ManualRuleDestination) => void;
}>) {
  const ready = !rewriteState.checking && !rewriteState.error;
  return (
    <>
      <div className="rule-summary">
        <strong>{escapeControl(cleanName)}</strong>
        <small>{ruleType === "ip" ? "IPv4 address" : "Includes subdomains"} · Permanent (no expiry)</small>
        <code className="rule">{escapeControl(line)}</code>
      </div>
      <TargetScopePicker choices={targetChoices} selected={selectedTarget} onSelect={onSelectTarget} />
      {contextNote && <p>{contextNote}</p>}
      {expiresAt && (
        <p>
          {sourceExpired
            ? "The temporary allow has already expired."
            : <>Replaces temporary allow expiring {timestamp(expiresAt)}.</>}
        </p>
      )}
      {feedExpire && (
        <p>
          Note: this manual feed uses aggregate retention ({escapeControl(feedExpire)} after a line is removed); the
          appended line stays active until removed from the file.
        </p>
      )}
      {rewriteState.checking && (
        <p role="status" aria-live="polite">
          Checking active rewrite rules…
        </p>
      )}
      {!rewriteState.checking && rewriteState.error && (
        <Note severity="warning" title="Could not verify rewrite precedence">
          <p>{rewriteState.error}</p>
        </Note>
      )}
      {ready && rewriteState.partial.length > 0 && (
        <Note severity="warning" title={`Could not fully check ${rewriteState.partial.map(escapeControl).join(", ")}`}>
          <p>{PARTIAL_EXPLANATION}</p>
        </Note>
      )}
      {ready && reachChanged && (
        <ReachChangedNotice
          activeChoice={activeChoice}
          fallbackChoice={choices[0]}
          overriddenReason={rewriteState.overriddenReason}
          onPin={onPin}
        />
      )}
      {ready && activeChoice && (
        <>
          <DestinationPicker
            activeChoice={activeChoice}
            choices={choices}
            choosing={choosing}
            onStartChoosing={onStartChoosing}
            onSelect={onPin}
          />
          <ExistingRuleNotice
            activeChoice={activeChoice}
            line={line}
            checking={existingState.checking}
            exists={existingState.exists}
            error={existingState.error}
            onRetry={existingState.onRetry}
          />
          {action === "allow" && (
            <div role="status" aria-live="polite">
              <CancelledAllowNotice state={cancelledAllow} feeds={feeds} exists={existingState.exists} flagged={flagged} />
            </div>
          )}
          <RuleReachSummary action={action} reach={activeChoice.reach} uncovered={activeChoice.uncovered} />
          {rewriteState.active && rewriteState.overriddenCount > 0 && <p>{rewriteHintText(rewriteState.active)}</p>}
          <RuleComment value={comment} onChange={onComment} />
        </>
      )}
    </>
  );
}

function resolveRuleTarget(
  name: string,
  literalRule: string | undefined,
  targetChoices: readonly PermanentRuleTargetChoice[] | undefined,
  selectedTarget: PermanentRuleTargetChoice | null,
  action: Action,
) {
  const target = selectedTarget ?? targetChoices?.[0] ?? { name, label: escapeControl(name), literalRule };
  const cleanName = target.name.replace(/\.$/, "");
  const safe = ruleSafe(cleanName);
  const ruleType = ruleTypeForTarget(cleanName);
  const line = target.literalRule || ruleFor(action, cleanName);
  return { target, cleanName, safe, ruleType, line };
}

function useExistingFeedRuleCheck(
  feedId: string | undefined,
  line: string,
  opened: boolean,
): ExistingRuleState {
  const active = opened && Boolean(feedId);
  const feedStatusesQuery = useFeedStatuses(undefined, { enabled: active });
  const feedStatus = feedStatusesQuery.data?.find((entry) => entry.feed === feedId);
  const knownEmptyFile = feedStatusesQuery.isSuccess && feedStatus !== undefined && !feedStatus.version;
  const shouldFetchFile = active && !feedStatusesQuery.isPending && !knownEmptyFile;
  const feedFileQuery = useFeedFile(feedId, shouldFetchFile);
  const fileNotCreated = feedFileQuery.error instanceof ApiError && feedFileQuery.error.status === 404;
  return {
    checking: active && (feedStatusesQuery.isPending || (shouldFetchFile && feedFileQuery.isPending)),
    exists: shouldFetchFile && feedFileQuery.isSuccess && feedFileContainsRule(feedFileQuery.data.content, line),
    error: shouldFetchFile && feedFileQuery.error && !fileNotCreated ? feedFileQuery.error : null,
    onRetry: () => void feedFileQuery.refetch(),
  };
}

export function LivePermanentRule({
  action,
  name,
  literalRule,
  targetChoices,
  suggestedFeed,
  showUnavailable,
  buttonLabel,
  contextNote,
  log,
  blockingReach,
  expiresAt,
  flagged,
}: Readonly<{
  action: Action;
  name: string;
  literalRule?: string;
  targetChoices?: readonly PermanentRuleTargetChoice[];
  suggestedFeed?: string;
  showUnavailable?: boolean;
  buttonLabel?: string;
  contextNote?: string;
  log?: PermanentRuleLogContext;
  blockingReach?: RuleReach;
  /** Optional expiry timestamp of a temporary allow being promoted, revalidated before write. */
  expiresAt?: string | null;
  /** The domains whose names are shown defanged. */
  flagged?: ReadonlySet<string>;
}>) {
  const { notify } = useLiveSession();
  const qc = useQueryClient();
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const profilesQuery = useEntities("profiles");
  const appendLines = useAppendFeedLines();

  const [opened, setOpened] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const [reviewed, setReviewed] = useState<ReviewedSnapshot | null>(null);
  // Set while the dialog is open: a new hit can take the name off the alert's list, and the rule must not change with it.
  const [selectedTarget, setSelectedTarget] = useState<PermanentRuleTargetChoice | null>(null);
  const [comment, setComment] = useState("");

  const { target, cleanName, safe, ruleType, line } = resolveRuleTarget(
    name,
    literalRule,
    targetChoices,
    selectedTarget,
    action,
  );
  const block = action === "block";
  const actionCopy = block
    ? { icon: <ShieldBan />, title: "New block rule", submit: "Add block rule" }
    : { icon: <ShieldCheck />, title: "New allow rule", submit: "Add allow rule" };
  const label = permanentRuleLabel(block, Boolean(log), buttonLabel);

  const feeds = feedsQuery.data ?? [];
  const bundles = bundlesQuery.data ?? [];
  const profiles = profilesQuery.data ?? [];
  const rawChoices = eligibleLiveManualFeeds(
    feeds,
    bundles,
    profiles,
    action,
    log,
    blockingReach,
    { ruleType, suggestedFeed },
  );
  const targetProfile = log?.profile ? profiles.find((p) => p.id === log.profile) : undefined;
  const explainKey = makeRewriteExplainKey(cleanName, targetProfile, log);
  const needsRewriteCheck =
    safe &&
    block &&
    ruleType === "dns" &&
    Boolean(log?.profile) &&
    rawChoices.length > 0 &&
    Boolean(explainKey.bundles);
  const { checkingRewrite, explainError, explanations } = useRewritePrecedence(explainKey, bundles, needsRewriteCheck);

  const resolved: LivePermanentRuleResolution =
    checkingRewrite || explainError !== null
      ? { choices: [], overridden: [], cancelled: [], rewrite: null }
      : resolveLivePermanentRuleDestinations({
          feeds,
          bundles,
          profiles,
          action,
          log,
          blockingReach,
          ruleType,
          explanations,
          suggestedFeed,
        });
  const { choices, overridden, cancelled, rewrite } = resolved;
  const partial = bundles.filter((b) => b.id && explanations?.[b.id]?.partial).map((b) => b.name || (b.id ?? ""));

  // When a confirmation panel is open, pin the reviewed destination rather than silently switching
  // to another feed if background refreshes invalidate the chosen one.
  const activeChoice = reviewed ? choices.find((c) => c.feed.id === reviewed.feedId) : choices[0];
  const existingState = useExistingFeedRuleCheck(activeChoice?.feed.id, line, opened);
  const cancelledAllow = useCancelledAllow(activeChoice, explainKey, log, targetProfile, { action, safe, opened });
  const reachChanged = hasReachChanged(reviewed, activeChoice);
  const loading = feedsQuery.isPending || bundlesQuery.isPending || profilesQuery.isPending;
  const overriddenReason = reviewed && !activeChoice ? lostChoiceReason(reviewed, resolved) : null;

  const unavailable = !safe || (!reviewed && (checkingRewrite || explainError !== null || !activeChoice));
  if (unavailable) {
    if (!log && !showUnavailable) return null;
    return (
      <UnavailableAction
        reason={unavailableRuleReason({
          safe,
          loading,
          checkingRewrite,
          explainError,
          block,
          hasLog: Boolean(log),
          suggestedFeed,
          rewrite,
          overriddenCount: overridden.length,
          cancelled,
          partial: partial.length > 0,
        })}
      >
        {actionCopy.icon}
        {label}
      </UnavailableAction>
    );
  }

  const pinChoice = (choice: ManualRuleDestination | undefined) =>
    setReviewed(choice ? makeReviewedSnapshot(choice) : null);
  const sourceExpired = reviewed !== null && isIsoExpired(expiresAt, reviewed.openedAtMs);
  const feedExpire = aggregateExpireAfter(activeChoice, ruleType);
  const targetDesc = ruleType === "ip" ? "IP address" : "name and its subdomains";
  const submitDisabled =
    checkingRewrite ||
    explainError !== null ||
    existingState.exists ||
    cancelledAllow.checking ||
    !activeChoice ||
    reachChanged ||
    sourceExpired ||
    appendLines.isPending;

  return (
    <PanelAction
      label={label}
      hint={`Review a rule to ${action} this ${targetDesc} and see which profiles it affects.`}
      compact={!log && !showUnavailable}
      icon={log || showUnavailable ? actionCopy.icon : undefined}
      title={actionCopy.title}
      submit={actionCopy.submit}
      submitDisabled={submitDisabled}
      unsaved={comment !== ""}
      onOpen={() => {
        setOpened(true);
        setComment("");
        setChoosing(false);
        setSelectedTarget(target);
        pinChoice(choices[0]);
      }}
      onOpenChange={(open) => {
        setOpened(open);
        if (!open) {
          setChoosing(false);
          setReviewed(null);
          setSelectedTarget(null);
        }
      }}
      apply={() =>
        submitPermanentRule({
          qc,
          safe,
          expiresAt,
          reviewed,
          activeChoice,
          reachChanged,
          checkingRewrite,
          explainError,
          ruleAlreadyExists: existingState.exists,
          action,
          ruleType,
          cleanName,
          log,
          feeds,
          bundles,
          line: withComment(line, comment),
          appendLines,
          notify,
        })
      }
    >
      <PermanentRuleDialogBody
        cleanName={cleanName}
        ruleType={ruleType}
        line={line}
        action={action}
        contextNote={contextNote}
        targetChoices={targetChoices}
        selectedTarget={target}
        onSelectTarget={setSelectedTarget}
        expiresAt={expiresAt}
        sourceExpired={sourceExpired}
        feedExpire={feedExpire}
        reachChanged={reachChanged}
        rewriteState={{
          checking: checkingRewrite,
          error: explainError,
          active: rewrite,
          overriddenCount: overridden.length,
          overriddenReason,
          partial,
        }}
        existingState={existingState}
        cancelledAllow={cancelledAllow}
        feeds={feeds}
        flagged={flagged}
        activeChoice={activeChoice}
        choices={choices}
        choosing={choosing}
        comment={comment}
        onComment={setComment}
        onStartChoosing={() => setChoosing(true)}
        onPin={pinChoice}
      />
    </PanelAction>
  );
}
