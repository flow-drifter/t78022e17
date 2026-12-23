import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { feedRunsOf, type UiEvent } from "@/api/events";
import { client, unwrap } from "@/api/http";
import type { ExplainValueType } from "@/api/schema";
import type {
  BundleDef,
  BundleStatus,
  Explanation,
  FeedDef,
  FeedStatus,
  ForwardZoneDef,
  LookupProviderDef,
  ProfileDef,
  ProfileLookupScopes,
  UpstreamGroupDef,
} from "@/api/types";
import {
  bundlesToExplain,
  outcomeName,
  PARTIAL_EXPLANATION,
  REWRITE_ORDER_UNKNOWN,
  previewFromLists,
  validateBundleCheckInput,
  validateDomainInput,
  validateRecordedName,
  type LookupScope,
  type Preview,
  type PreviewDecision,
  type PreviewStep,
} from "@/features/check/preview";
import { effectiveScope } from "@/features/profiles/model";
import { isIpAddress } from "@/lib/ip";
import { displayValue, escapeControl } from "@/lib/text";
import { Note, Section, State } from "../../console/primitives";
import { fmt } from "../../console/routes";
import { keyedEntries } from "./dns-message";

export interface FormattedProfileDecision {
  label: string;
  tone: string;
  reason: string;
  notes: string[];
}

/** The stages of the edge's checks of an answer. */
export type ResponseStage = "cname" | "answer_ip" | "svcb_hint" | "svcb";

export function asResponseStage(stage: string | undefined): ResponseStage | null {
  if (stage === "cname" || stage === "answer_ip" || stage === "svcb_hint" || stage === "svcb") return stage;
  return null;
}

/** The record type the edge checks an answer's value with, from its stage and the question's type. */
export function stageQtype(stage: ResponseStage, value: string, originalQtype: string): string {
  if (stage === "cname") return "CNAME";
  const upper = originalQtype.trim().toUpperCase();
  if (stage === "answer_ip") {
    // An AAAA answer can hold an IPv4-mapped address, logged in dotted form and checked as AAAA.
    if (upper === "A" || upper === "AAAA") return upper;
    return value.includes(":") ? "AAAA" : "A";
  }
  return upper === "SVCB" || upper === "HTTPS" ? upper : "HTTPS";
}

/** What the values of a record's `reason.stage` are: a CNAME or service target can be spelled like an address. */
export function stageValueType(stage: string | undefined): ExplainValueType {
  return stage === "answer_ip" || stage === "svcb_hint" ? "address" : "name";
}

/** A recorded value of `stage` as Explain takes it, or null when it can't be checked. */
export function validateStageValue(stage: ResponseStage, value: string): string | null {
  return stageValueType(stage) === "address" ? validateBundleCheckInput(value) : validateRecordedName(value);
}

export interface ExplainContext {
  qtype?: string;
  /** Without it, Core reads text spelled like an address as one. */
  valueType?: ExplainValueType;
  client?: string | null;
  source_addr?: string | null;
  tags?: string | null;
}

export interface ProfileCurrentCheckResult {
  name: string;
  preview: Preview;
  explanations: Record<string, Explanation | undefined>;
  explainErrors: Record<string, string>;
  missing: string[];
  formatted: FormattedProfileDecision;
}

export interface AnswerCheckResult {
  target: string;
  qtype: string;
  steps: PreviewStep[];
  explainErrors: Record<string, string>;
  formatted: FormattedProfileDecision;
}

function buildLookupScopes(
  profile: ProfileDef,
  providers: readonly LookupProviderDef[],
  lookupScopes?: ProfileLookupScopes,
): LookupScope[] {
  if (lookupScopes) {
    return lookupScopes.items
      .filter((item) => item.timing === "before_answer" && Boolean(item.provider))
      .map((item) => {
        if (!item.exists || !item.effective_scope) {
          return { provider: item.provider, skips: [], onlyIn: [], missing: true };
        }
        return {
          provider: item.provider,
          skips: item.effective_scope.exclude_bundles,
          onlyIn: item.effective_scope.include_all_of.map((group) => group.bundles),
          qtypes: item.effective_scope.qtypes,
        };
      });
  }
  return (profile.lookup_providers ?? [])
    .filter((a) => (a.timing ?? "before_answer") === "before_answer" && Boolean(a.provider))
    .map((a) => {
      const id = a.provider ?? "";
      const def = providers.find((p) => p.id === id);
      const scope = effectiveScope(
        {
          provider: id,
          timing: "before_answer",
          include_bundles: a.include_bundles ?? [],
          exclude_bundles: a.exclude_bundles ?? [],
        },
        def,
      );
      if (!scope) return { provider: id, skips: [], onlyIn: [], missing: true };
      return {
        provider: id,
        skips: scope.skips,
        onlyIn: scope.onlyIn,
        qtypes: def?.scope?.qtypes,
      };
    });
}

function decisiveMatchReason(
  bundleId: string,
  explanations: Record<string, Explanation | undefined>,
  bundles: readonly BundleDef[],
  feeds: readonly FeedDef[],
): string {
  const bundleName = bundles.find((b) => b.id === bundleId)?.name || bundleId;
  const hit = explanations[bundleId]?.matches.find((m) => m.role === "decisive");
  if (!hit) return `Matched ${escapeControl(bundleName)}.`;
  const feedName = feeds.find((f) => f.id === hit.feed)?.name || hit.feed;
  return `Matched ${escapeControl(feedName)} in ${escapeControl(bundleName)} (${escapeControl(hit.rule)}).`;
}

function staleBundlesNotice(preview: Preview, bundles: readonly BundleDef[]): string | undefined {
  const staleIds = Array.from(
    new Set(
      preview.steps
        .filter((s) => s.built === "differs" || s.built === "not_built")
        .map((s) => s.id),
    ),
  );
  if (staleIds.length === 0) return undefined;
  const names = staleIds.map((id) => escapeControl(bundles.find((b) => b.id === id)?.name || id));
  return `This check uses current feed entries for ${names.join(", ")}. Published bundle builds may differ until rebuilt.`;
}

function askedLookupsDetail(preview: Preview, providers: readonly LookupProviderDef[]): string | undefined {
  const asked = preview.steps
    .filter((s) => s.step === "lookup" && s.result === "asked")
    .map((s) => escapeControl(providers.find((p) => p.id === s.id)?.name || s.id));
  if (asked.length === 0) return undefined;
  const noun = asked.length === 1 ? "provider" : "providers";
  return `Before-answer lookup ${noun} ${asked.join(", ")} will also be asked for a real query and can still block it.`;
}

function unknownLookupsDetail(preview: Preview, providers: readonly LookupProviderDef[]): string | undefined {
  const unknown = preview.steps
    .filter((s) => s.step === "lookup" && s.result === "unknown")
    .map((s) => escapeControl(providers.find((p) => p.id === s.id)?.name || s.id));
  if (unknown.length === 0) return undefined;
  const noun = unknown.length === 1 ? "provider" : "providers";
  return `Scope bundles for before-answer lookup ${noun} ${unknown.join(", ")} could not be checked; a real query may still be blocked by them.`;
}

function missingLookupsDetail(
  preview: Preview,
  providers: readonly LookupProviderDef[],
  missingLookupIds: ReadonlySet<string>,
): string | undefined {
  const missing = preview.steps
    .filter((s) => s.step === "lookup" && s.result === "skipped" && missingLookupIds.has(s.id))
    .map((s) => escapeControl(providers.find((p) => p.id === s.id)?.name || s.id));
  if (missing.length === 0) return undefined;
  const noun = missing.length === 1 ? "provider" : "providers";
  return `Before-answer lookup ${noun} ${missing.join(", ")} could not be found in Core and will not be asked.`;
}

function collectDecisionNotes(
  preview: Preview,
  bundles: readonly BundleDef[],
  providers: readonly LookupProviderDef[],
  missingLookupIds: ReadonlySet<string>,
): string[] {
  const notes: string[] = [];
  const asked = askedLookupsDetail(preview, providers);
  if (asked) notes.push(asked);
  const unknownLookups = unknownLookupsDetail(preview, providers);
  if (unknownLookups) notes.push(unknownLookups);
  const missingLookups = missingLookupsDetail(preview, providers, missingLookupIds);
  if (missingLookups) notes.push(missingLookups);
  for (const caveat of preview.could_change) {
    if (
      caveat.includes("private-range address") ||
      caveat.includes("still checked against the block lists") ||
      caveat.includes("verdict it already gave")
    ) {
      notes.push(caveat);
    }
  }
  const stale = staleBundlesNotice(preview, bundles);
  if (stale) notes.push(stale);
  return notes;
}

/** Why nothing blocks a name or an answer value that no list decided. */
function undecidedReason(
  decision: Extract<PreviewDecision, { kind: "none" }>,
  steps: readonly PreviewStep[],
  bundleName: (id: string) => string,
): string {
  if (decision.rewrite) {
    return `A rewrite in ${bundleName(decision.rewrite)} ended the check of this answer value. It does not change or block the answer.`;
  }
  if (decision.exception) {
    return `An exception in ${bundleName(decision.exception)} cancelled its own feed's block, and nothing else blocks the name.`;
  }
  const trial = steps.find((s) => s.result === "would_block");
  return trial
    ? `${bundleName(trial.id)} is on trial and only monitors matches.`
    : "No blocking rule matched in this profile's saved lists.";
}

function formatProfileDecision(params: {
  name: string;
  preview: Preview;
  explanations: Record<string, Explanation | undefined>;
  explainErrors: Record<string, string>;
  zones: readonly ForwardZoneDef[];
  groups: readonly UpstreamGroupDef[];
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  providers: readonly LookupProviderDef[];
  missingLookupIds: ReadonlySet<string>;
}): FormattedProfileDecision {
  const { name, preview, explanations, explainErrors, zones, groups, bundles, feeds, providers, missingLookupIds } = params;
  const bundleName = (id: string) => escapeControl(bundles.find((b) => b.id === id)?.name || id);
  const notes = collectDecisionNotes(preview, bundles, providers, missingLookupIds);
  const { decision, steps } = preview;
  if (steps.some((s) => s.step.endsWith("_bundle") && s.result !== "skipped" && explanations[s.id]?.rewrite_order_unknown)) {
    notes.push(REWRITE_ORDER_UNKNOWN);
  }

  switch (decision.kind) {
    case "local":
      return {
        label: "Local answer",
        tone: "blue",
        reason: `The edge answers ${escapeControl(name)} locally with ${decision.answer}.`,
        notes: preview.could_change.filter((caveat) => caveat.length > 0),
      };
    case "forward": {
      const zone = zones.find((z) => z.id === decision.zone);
      const zoneLabel = zone?.zone || steps.find((s) => s.step === "forward_zone")?.note || decision.zone;
      const groupId = decision.group ?? zone?.group ?? "";
      const groupLabel = groupId ? groups.find((g) => g.id === groupId)?.name || groupId : "its upstream group";
      return {
        label: "Forwarded",
        tone: "blue",
        reason: `Matches forward zone ${escapeControl(zoneLabel)} and routes to ${escapeControl(groupLabel)}.`,
        notes: preview.could_change.filter((caveat) => caveat.length > 0),
      };
    }
    case "allow":
      return {
        label: "Allowed",
        tone: "green",
        reason: decisiveMatchReason(decision.bundle, explanations, bundles, feeds),
        notes,
      };
    case "block":
      return {
        label: "Blocked",
        tone: "red",
        reason: decisiveMatchReason(decision.bundle, explanations, bundles, feeds),
        notes,
      };
    case "replace": {
      const trialHits = decision.records
        ? steps
            .filter((s) => s.step === "trial_bundle" && s.result === "would_block")
            .map((s) => `${bundleName(s.id)} is on trial and would record a match for this rewritten answer.`)
        : [];
      return {
        label: decision.records ? "Rewritten" : "Refused",
        tone: decision.records ? "amber" : "red",
        reason: decisiveMatchReason(decision.bundle, explanations, bundles, feeds),
        notes: [...trialHits, ...notes],
      };
    }
    case "unknown": {
      const err = explainErrors[decision.bundle];
      return {
        label: "Unknown",
        tone: "amber",
        reason: err
          ? `Could not check ${bundleName(decision.bundle)}: ${err}`
          : `Could not check ${bundleName(decision.bundle)}.`,
        notes,
      };
    }
    case "none":
      return { label: "Allowed", tone: "green", reason: undecidedReason(decision, steps, bundleName), notes };
  }
}

export function prerequisiteError(params: {
  profile: ProfileDef;
  zonesPending: boolean;
  zonesError: unknown;
  providersPending: boolean;
  providersError: unknown;
  lookupScopesPending?: boolean;
  lookupScopesError?: unknown;
}): string | null {
  const {
    profile,
    zonesPending,
    zonesError,
    providersPending,
    providersError,
    lookupScopesPending,
    lookupScopesError,
  } = params;
  const hasZones = (profile.forward_zones?.length ?? 0) > 0;
  if (hasZones && zonesError) return `Could not load forward zones: ${errorMessage(zonesError)}`;
  if (hasZones && zonesPending) return "Forward zones are still loading. Try again in a moment.";
  const hasBeforeLookups = (profile.lookup_providers ?? []).some(
    (a) => (a.timing ?? "before_answer") === "before_answer" && Boolean(a.provider),
  );
  if (hasBeforeLookups && lookupScopesError) {
    return `Could not load effective lookup scopes: ${errorMessage(lookupScopesError)}`;
  }
  if (hasBeforeLookups && lookupScopesPending) {
    return "Effective lookup scopes are still loading. Try again in a moment.";
  }
  if (hasBeforeLookups && providersError) return `Could not load lookup providers: ${errorMessage(providersError)}`;
  if (hasBeforeLookups && providersPending) return "Lookup providers are still loading. Try again in a moment.";
  return null;
}

async function explainSingleBundle(
  bundleId: string,
  name: string,
  signal: AbortSignal,
  ctx?: ExplainContext,
): Promise<{ explanation?: Explanation; missing?: boolean; error?: string }> {
  const qtype = ctx?.qtype?.trim() || "A";
  const clientMac = ctx?.client?.trim() || undefined;
  const sourceAddr = ctx?.source_addr?.trim() || undefined;
  const tags = ctx?.tags?.trim() || undefined;
  try {
    const explanation = await unwrap(
      client.GET("/api/ui/v1/bundles/{id}/explain", {
        params: {
          path: { id: bundleId },
          query: {
            name,
            qtype,
            ...(ctx?.valueType ? { value_type: ctx.valueType } : {}),
            ...(clientMac ? { client: clientMac } : {}),
            ...(sourceAddr && isIpAddress(sourceAddr) ? { source_addr: sourceAddr } : {}),
            ...(tags ? { tags } : {}),
          },
        },
        signal,
      }),
    );
    return explanation.partial ? { error: PARTIAL_EXPLANATION } : { explanation };
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return { missing: true };
    return { error: errorMessage(err) };
  }
}

async function explainProfileBundles(
  bundleIds: readonly string[],
  name: string,
  signal: AbortSignal,
  isCurrent: () => boolean,
  ctx?: ExplainContext,
): Promise<{
  explanations: Record<string, Explanation | undefined>;
  explainErrors: Record<string, string>;
  missing: string[];
} | null> {
  const explanations = Object.create(null) as Record<string, Explanation | undefined>;
  const explainErrors = Object.create(null) as Record<string, string>;
  const missing: string[] = [];

  for (const bundleId of bundleIds) {
    if (!isCurrent()) return null;
    const result = await explainSingleBundle(bundleId, name, signal, ctx);
    if (!isCurrent()) return null;
    if (result.explanation) explanations[bundleId] = result.explanation;
    else if (result.missing) missing.push(bundleId);
    else if (result.error) explainErrors[bundleId] = result.error;
  }

  return { explanations, explainErrors, missing };
}

export interface ProfileCheckScope {
  zoneIds: ReadonlySet<string>;
  groupIds: ReadonlySet<string>;
  providerIds: ReadonlySet<string>;
  bundleIds: ReadonlySet<string>;
  feedIds: ReadonlySet<string>;
}

function collectScopedFeedIds(bundles: readonly BundleDef[], bundleIds: ReadonlySet<string>): Set<string> {
  const feedIds = new Set<string>();
  for (const b of bundles) {
    if (!b.id || !bundleIds.has(b.id)) continue;
    for (const member of b.feeds ?? []) {
      if (member.feed) feedIds.add(member.feed);
    }
  }
  return feedIds;
}

export function profileCheckScope(
  profile: ProfileDef,
  zones: readonly ForwardZoneDef[],
  bundles: readonly BundleDef[],
  providers: readonly LookupProviderDef[],
  lookupScopes?: ProfileLookupScopes,
): ProfileCheckScope {
  const zoneIds = new Set((profile.forward_zones ?? []).filter(Boolean));
  const groupIds = new Set(
    zones
      .filter((z) => Boolean(z.id && zoneIds.has(z.id) && z.group))
      .map((z) => z.group ?? ""),
  );
  const providerIds = new Set(
    (profile.lookup_providers ?? [])
      .filter((a) => (a.timing ?? "before_answer") === "before_answer" && Boolean(a.provider))
      .map((a) => a.provider ?? ""),
  );
  const lookups = buildLookupScopes(profile, providers, lookupScopes);
  const scopeBundleIds = lookups.flatMap((l) => [...l.skips, ...l.onlyIn.flat()]);
  const bundleIds = new Set(bundlesToExplain(profile, scopeBundleIds));
  const feedIds = collectScopedFeedIds(bundles, bundleIds);
  return { zoneIds, groupIds, providerIds, bundleIds, feedIds };
}

export interface ProfileSnapshotRevisions {
  bundles?: readonly BundleDef[];
  feeds?: readonly FeedDef[];
  lookupScopes?: ProfileLookupScopes;
}

export function projectScopedBundles(bundles: readonly BundleDef[], bundleIds: ReadonlySet<string>) {
  return bundles
    .filter((b) => Boolean(b.id && bundleIds.has(b.id)))
    .toSorted((a, b) => (a.id ?? "").localeCompare(b.id ?? ""))
    .map((b) => [
      b.id,
      b.revision ?? null,
      b.purpose ?? null,
      (b.feeds ?? []).map((f) => [f.feed, f.rule_types ?? null, f.tier ?? null]),
    ]);
}

export function projectScopedFeeds(feeds: readonly FeedDef[], feedIds: ReadonlySet<string>) {
  return feeds
    .filter((f) => Boolean(f.id && feedIds.has(f.id)))
    .toSorted((a, b) => (a.id ?? "").localeCompare(b.id ?? ""))
    .map((f) => [f.id, f.enabled ?? true, f.provider ?? null, f.format ?? null, f.modes ?? null, f.rule_policy ?? null]);
}

export function projectScopedBundleHeads(bundleStatuses: readonly BundleStatus[], bundleIds: ReadonlySet<string>) {
  return bundleStatuses
    .filter((s) => bundleIds.has(s.bundle))
    .toSorted((a, b) => a.bundle.localeCompare(b.bundle))
    .map((s) => [s.bundle, s.head ?? null]);
}

export function projectScopedFeedRevisions(feedStatuses: readonly FeedStatus[], feedIds: ReadonlySet<string>) {
  return feedStatuses
    .filter((s) => feedIds.has(s.feed))
    .toSorted((a, b) => a.feed.localeCompare(b.feed))
    .map((s) => [s.feed, s.enabled, s.last_change ?? null, s.totals, s.active_by_kind]);
}

export function profileCheckSnapshot(
  profile: ProfileDef,
  zones: readonly ForwardZoneDef[],
  groups: readonly UpstreamGroupDef[],
  providers: readonly LookupProviderDef[],
  revisions: ProfileSnapshotRevisions = {},
): string {
  const bundles = revisions.bundles ?? [];
  const lookupScopes = revisions.lookupScopes;
  const scope = profileCheckScope(profile, zones, bundles, providers, lookupScopes);
  const relevantZones = zones
    .filter((z) => Boolean(z.id && scope.zoneIds.has(z.id)))
    .toSorted((a, b) => (a.id ?? "").localeCompare(b.id ?? ""))
    .map((z) => [z.id, z.zone, z.group]);
  const relevantGroups = groups
    .filter((g) => Boolean(g.id && scope.groupIds.has(g.id)))
    .toSorted((a, b) => (a.id ?? "").localeCompare(b.id ?? ""))
    .map((g) => [g.id, g.name]);
  const relevantProviders = providers
    .filter((p) => Boolean(p.id && scope.providerIds.has(p.id)))
    .toSorted((a, b) => (a.id ?? "").localeCompare(b.id ?? ""))
    .map((p) => [p.id, p.name, p.scope]);

  return JSON.stringify({
    id: profile.id,
    forward_zones: profile.forward_zones ?? [],
    allow: profile.allow ?? [],
    block: profile.block ?? [],
    trial_bundles: profile.trial_bundles ?? [],
    lookup_providers: profile.lookup_providers ?? [],
    block_response: profile.block_response ?? null,
    lookup_scopes: lookupScopes?.items ?? null,
    private_reverse: profile.private_reverse ?? null,
    response_checks: profile.response_checks ?? null,
    zones: relevantZones,
    groups: relevantGroups,
    providers: relevantProviders,
    bundles: projectScopedBundles(bundles, scope.bundleIds),
    feeds: projectScopedFeeds(revisions.feeds ?? [], scope.feedIds),
  });
}

export function profileCheckEventAffectsScope(
  ev: UiEvent,
  scope: ProfileCheckScope,
  opts: { bundlesUnavailable?: boolean } = {},
): boolean {
  if (ev.type === "resync") return true;
  if (ev.type === "bundle_version") {
    const data = ev.data && typeof ev.data === "object" ? (ev.data as Record<string, unknown>) : null;
    const bundleId = typeof data?.bundle === "string" ? data.bundle : "";
    return data?.published === true && Boolean(bundleId) && scope.bundleIds.has(bundleId);
  }
  if (ev.type === "feed_run") {
    const { runs, truncated } = feedRunsOf(ev.data);
    const fallbackAllFeeds = Boolean(opts.bundlesUnavailable) && scope.feedIds.size === 0 && scope.bundleIds.size > 0;
    return (
      truncated ||
      runs.some(
        (run) =>
          (run.status === "accepted" || run.status === "entries_expired") &&
          (scope.feedIds.has(run.feed) || fallbackAllFeeds),
      )
    );
  }
  return false;
}

export function responseCheckSkipReason(
  profile: ProfileDef,
  decisionKind: ProfileCurrentCheckResult["preview"]["decision"]["kind"],
): string {
  if (decisionKind === "unknown") {
    return "Response checks did not run because the query-name check could not be completed against current feeds.";
  }
  if (decisionKind === "allow") {
    return `Response checks are skipped after an allow bundle matched under this profile (${escapeControl(profile.response_checks ?? "skip_after_allow")}).`;
  }
  return "Response checks do not run because the query-name step already decided this request.";
}

function stepRoleLabel(step: PreviewStep["step"]): string {
  if (step === "allow_bundle") return "Allow bundle";
  if (step === "trial_bundle") return "Trial bundle";
  return "Block bundle";
}

function stepOutcomeLabel(step: PreviewStep): string {
  if (step.result === "skipped") return "Skipped";
  if (step.result === "unknown") return "Unavailable";
  if (step.result === "would_block") return "Would block";
  if (step.result === "exception") return "Exception";
  const kind = outcomeName(step.outcome);
  if (kind === "allow") return "Allowed";
  if (kind === "block") return "Blocked";
  if (kind === "rewrite") return "Rewritten";
  if (kind === "host_mapping") return "Host mapping";
  return "No match";
}

function formatStepRoleValue(value: unknown): string {
  return typeof value === "string" ? escapeControl(value) : displayValue(value);
}

export function ProfileBundleStepList({
  steps,
  explainErrors,
  bundles,
  feeds,
  emptyMessage,
}: Readonly<{
  steps: readonly PreviewStep[];
  explainErrors: Record<string, string>;
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  emptyMessage?: string;
}>) {
  const bundleSteps = steps.filter(
    (s) => s.step === "allow_bundle" || s.step === "block_bundle" || s.step === "trial_bundle",
  );
  if (bundleSteps.length === 0) {
    return emptyMessage ? <p>{emptyMessage}</p> : null;
  }
  const keyedSteps = keyedEntries(bundleSteps, (s) => `${s.step}:${s.id}`);
  return (
    <>
      {keyedSteps.map(({ key, item: step }) => {
        const bundleName = bundles.find((b) => b.id === step.id)?.name || step.id;
        const matches = keyedEntries(step.matches ?? [], (m) => `${m.feed}\0${m.line ?? "none"}\0${m.rule}`);
        const stepErr = Object.hasOwn(explainErrors, step.id) ? explainErrors[step.id] : undefined;
        return (
          <div className="rule-check" key={key}>
            <div>
              <span>
                {escapeControl(bundleName)} <small>· {stepRoleLabel(step.step)}</small>
              </span>
              <small>{stepOutcomeLabel(step)}</small>
            </div>
            {step.note && <small>{escapeControl(step.note)}</small>}
            {step.result === "unknown" && stepErr && <small>{escapeControl(stepErr)}</small>}
            {matches.map(({ key: matchKey, item: m }) => {
              const feedName = feeds.find((f) => f.id === m.feed)?.name || m.feed;
              return (
                <div key={matchKey}>
                  <small>
                    {escapeControl(feedName)}
                    {m.line != null ? ` · line ${fmt(m.line)}` : ""} ({formatStepRoleValue(m.role)})
                  </small>
                  {/* Never defang rules: keep exact rule text with control escaping only. */}
                  <code className="rule">{escapeControl(m.rule)}</code>
                </div>
              );
            })}
          </div>
        );
      })}
    </>
  );
}

/**
 * Whether the answer's names and addresses are checked after the query name's decision, as Core and
 * the edge decide it (`ResponseChecks::apply` in crates/picket-api/src/edge_config.rs): always when
 * no list decided, a blocklist exception included; after an allow bundle only under `all`.
 */
export function shouldRunResponseChecks(profile: ProfileDef, decision: PreviewDecision): boolean {
  return decision.kind === "none" || (decision.kind === "allow" && profile.response_checks === "all");
}

export function useAsyncCheckRunner<T>() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [data, setData] = useState<T | null>(null);
  const reqIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  const reset = useCallback(() => {
    abortRef.current?.abort();
    reqIdRef.current += 1;
    setBusy(false);
    setError("");
    setData(null);
  }, []);

  useEffect(() => {
    return () => {
      reqIdRef.current += 1;
      abortRef.current?.abort();
    };
  }, []);

  const run = useCallback(async (task: (signal: AbortSignal, isCurrent: () => boolean) => Promise<T | null>) => {
    abortRef.current?.abort();
    const reqId = ++reqIdRef.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const result = await task(controller.signal, () => reqId === reqIdRef.current);
      if (result === null || reqId !== reqIdRef.current) return;
      setData(result);
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(errorMessage(err));
      setData(null);
    } finally {
      if (reqId === reqIdRef.current) setBusy(false);
    }
  }, []);

  return { busy, error, data, setError, setData, run, reset };
}

export async function evaluateProfileCurrentFeeds(params: {
  name: string;
  profile: ProfileDef;
  zones: readonly ForwardZoneDef[];
  groups: readonly UpstreamGroupDef[];
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  providers: readonly LookupProviderDef[];
  lookupScopes?: ProfileLookupScopes;
  signal: AbortSignal;
  isCurrent: () => boolean;
  ctx?: Omit<ExplainContext, "valueType">;
}): Promise<ProfileCurrentCheckResult | null> {
  const { name, profile, zones, groups, bundles, feeds, providers, lookupScopes, signal, isCurrent, ctx } = params;
  const qtype = ctx?.qtype?.trim() || "A";
  const lookups = buildLookupScopes(profile, providers, lookupScopes);
  const missingLookupIds = new Set(lookups.filter((l) => l.missing).map((l) => l.provider));

  const quick = previewFromLists(
    { name, profile, forwardZones: [...zones], explanations: {}, qtype },
    lookups,
  );
  if (quick.decision.kind === "local" || quick.decision.kind === "forward") {
    const formatted = formatProfileDecision({
      name,
      preview: quick,
      explanations: {},
      explainErrors: {},
      zones,
      groups,
      bundles,
      feeds,
      providers,
      missingLookupIds,
    });
    return { name, preview: quick, explanations: {}, explainErrors: {}, missing: [], formatted };
  }

  const scopeBundleIds = lookups.flatMap((l) => [...l.skips, ...l.onlyIn.flat()]);
  const bundleIds = bundlesToExplain(profile, scopeBundleIds);
  const explained = await explainProfileBundles(bundleIds, name, signal, isCurrent, { ...ctx, valueType: "name" });
  if (!explained) return null;

  const preview = previewFromLists(
    {
      name,
      profile,
      forwardZones: [...zones],
      explanations: explained.explanations,
      missing: explained.missing,
      qtype,
    },
    lookups,
  );
  const formatted = formatProfileDecision({
    name,
    preview,
    explanations: explained.explanations,
    explainErrors: explained.explainErrors,
    zones,
    groups,
    bundles,
    feeds,
    providers,
    missingLookupIds,
  });
  return {
    name,
    preview,
    explanations: explained.explanations,
    explainErrors: explained.explainErrors,
    missing: explained.missing,
    formatted,
  };
}

function evalAnswerAllowStep(
  id: string,
  explanations: Record<string, Explanation | undefined>,
  gone: ReadonlySet<string>,
  current: PreviewDecision | null,
): { step: PreviewStep; decision: PreviewDecision | null } {
  if (gone.has(id)) {
    return {
      step: { step: "allow_bundle", id, result: "skipped", note: "This bundle does not exist: an edge skips a bundle it does not hold." },
      decision: current,
    };
  }
  const e = explanations[id];
  const base = { step: "allow_bundle" as const, id, outcome: e?.outcome, matches: e?.matches, built: e?.built };
  if (current) return { step: { ...base, result: "skipped", note: "An earlier step already decided." }, decision: current };
  if (!e) return { step: { ...base, result: "unknown" }, decision: { kind: "unknown", bundle: id } };
  if (outcomeName(e.outcome) === "allow") return { step: { ...base, result: "decides" }, decision: { kind: "allow", bundle: id } };
  return { step: { ...base, result: "passes" }, decision: null };
}

function evalAnswerBlockStep(
  id: string,
  explanations: Record<string, Explanation | undefined>,
  gone: ReadonlySet<string>,
  current: PreviewDecision | null,
  exception: string | null,
): { step: PreviewStep; decision: PreviewDecision | null; exception: string | null } {
  if (gone.has(id)) {
    return {
      step: { step: "block_bundle", id, result: "skipped", note: "This bundle does not exist: an edge skips a bundle it does not hold." },
      decision: current,
      exception,
    };
  }
  const e = explanations[id];
  const base = { step: "block_bundle" as const, id, outcome: e?.outcome, matches: e?.matches, built: e?.built };
  if (current) {
    let why = "An earlier block bundle decided.";
    if (current.kind === "allow") why = "Allow bundles are checked before block bundles.";
    else if (current.kind === "unknown") why = "An earlier bundle could not be checked.";
    else if (current.kind === "none") why = "An earlier block bundle's rewrite ended the check of this answer value.";
    return { step: { ...base, result: "skipped", note: why }, decision: current, exception };
  }
  if (!e) return { step: { ...base, result: "unknown" }, decision: { kind: "unknown", bundle: id }, exception };
  const kind = outcomeName(e.outcome);
  if (kind === "block" || kind === "host_mapping") {
    return { step: { ...base, result: "decides" }, decision: { kind: "block", bundle: id }, exception };
  }
  if (kind === "rewrite") {
    return {
      step: {
        ...base,
        result: "passes",
        note: "A rewrite does not change or block an answer value, and ends its check. Later block bundles are not read for it.",
      },
      decision: { kind: "none", exception: null, rewrite: id },
      exception,
    };
  }
  if (kind === "exception") {
    return {
      step: {
        ...base,
        result: "exception",
        note: "An exception cancelled its own feed's block, and no other feed here blocks it. The next block bundle is still read.",
      },
      decision: null,
      exception: exception ?? id,
    };
  }
  return { step: { ...base, result: "passes" }, decision: null, exception };
}

/**
 * Evaluates a Step 5 response-check target (CNAME, answer IP, or SVCB/HTTPS target) against the
 * profile's allow and block bundles only: no special-name defaults, forward zones, or before-answer
 * lookups apply, only `block` or `host_mapping` outcomes block an answer, and a rewrite ends the
 * check of the value without blocking it (matching Edge `ladder` in filter.rs and
 * `response_checks` in apps/picket-edge/src/dns/pipeline.rs).
 */
export async function evaluateAnswerValueCurrentFeeds(params: {
  target: string;
  qtype: string;
  valueType: ExplainValueType;
  profile: ProfileDef;
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  signal: AbortSignal;
  isCurrent: () => boolean;
  ctx?: Omit<ExplainContext, "qtype" | "valueType">;
}): Promise<AnswerCheckResult | null> {
  const { target, qtype, valueType, profile, bundles, feeds, signal, isCurrent, ctx } = params;
  const bundleIds = [...new Set([...(profile.allow ?? []), ...(profile.block ?? [])])];
  const explained = await explainProfileBundles(bundleIds, target, signal, isCurrent, { ...ctx, qtype, valueType });
  if (!explained) return null;

  const gone = new Set(explained.missing);
  const steps: PreviewStep[] = [];
  let decision: PreviewDecision | null = null;
  let exception: string | null = null;

  for (const id of profile.allow ?? []) {
    const next = evalAnswerAllowStep(id, explained.explanations, gone, decision);
    steps.push(next.step);
    decision = next.decision;
  }
  for (const id of profile.block ?? []) {
    const next = evalAnswerBlockStep(id, explained.explanations, gone, decision, exception);
    steps.push(next.step);
    decision = next.decision;
    exception = next.exception;
  }

  const preview: Preview = {
    policy: { kind: "current_feed_content" },
    steps,
    decision: decision ?? { kind: "none", exception },
    could_change: [],
  };
  const formatted = formatProfileDecision({
    name: target,
    preview,
    explanations: explained.explanations,
    explainErrors: explained.explainErrors,
    zones: [],
    groups: [],
    bundles,
    feeds,
    providers: [],
    missingLookupIds: new Set(),
  });
  return { target, qtype, steps, explainErrors: explained.explainErrors, formatted };
}

export function ProfileCheckName({
  profile,
  zones,
  zonesPending,
  zonesError,
  groups,
  bundles,
  feeds,
  providers,
  providersPending,
  providersError,
  lookupScopes,
  lookupScopesPending,
  lookupScopesError,
  onRetryLookupScopes,
}: Readonly<{
  profile: ProfileDef;
  zones: readonly ForwardZoneDef[];
  zonesPending: boolean;
  zonesError: unknown;
  groups: readonly UpstreamGroupDef[];
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  providers: readonly LookupProviderDef[];
  providersPending: boolean;
  providersError: unknown;
  lookupScopes?: ProfileLookupScopes;
  lookupScopesPending?: boolean;
  lookupScopesError?: unknown;
  onRetryLookupScopes?: () => void;
}>) {
  const [input, setInput] = useState("");
  const runner = useAsyncCheckRunner<{
    name: string;
    snapshot: string;
    formatted: FormattedProfileDecision;
  }>();

  const savedSnapshot = useMemo(
    () => profileCheckSnapshot(profile, zones, groups, providers, { bundles, feeds, lookupScopes }),
    [profile, zones, groups, providers, bundles, feeds, lookupScopes],
  );

  async function runCheck(e: React.SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    const cleaned = validateDomainInput(input);
    if (!cleaned) {
      runner.reset();
      runner.setError("Enter a valid domain name such as ads.example.net.");
      return;
    }
    const prereq = prerequisiteError({
      profile,
      zonesPending,
      zonesError,
      providersPending,
      providersError,
      lookupScopesPending,
      lookupScopesError,
    });
    if (prereq) {
      runner.reset();
      runner.setError(prereq);
      return;
    }

    await runner.run(async (signal, isCurrent) => {
      const result = await evaluateProfileCurrentFeeds({
        name: cleaned,
        profile,
        zones,
        groups,
        bundles,
        feeds,
        providers,
        lookupScopes,
        signal,
        isCurrent,
        ctx: { qtype: "A" },
      });
      return result ? { name: cleaned, snapshot: savedSnapshot, formatted: result.formatted } : null;
    });
  }

  const normalizedInput = validateDomainInput(input);
  const active =
    runner.data && runner.data.snapshot === savedSnapshot && runner.data.name === normalizedInput
      ? runner.data.formatted
      : null;

  return (
    <Section title="Check a name" icon={Search}>
      <p>Check how this saved profile handles a domain name using its forward zones, saved lookup scopes, and current bundle lists.</p>
      <form className="profile-check" onSubmit={(e) => void runCheck(e)}>
        <input
          aria-label="Domain name"
          placeholder="ads.example.net"
          value={input}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          onChange={(e) => {
            setInput(e.target.value);
            runner.reset();
          }}
        />
        <button className="primary action" type="submit" disabled={runner.busy}>
          {runner.busy ? "Checking…" : "Check"}
        </button>
      </form>
      <output className="check-result">
        {runner.error && (
          <Note
            severity="warning"
            action={
              Boolean(lookupScopesError) && onRetryLookupScopes ? (
                <button type="button" className="text-link" onClick={onRetryLookupScopes}>
                  Retry
                </button>
              ) : undefined
            }
          >
            {runner.error}
          </Note>
        )}
        {active && (
          <>
            <State tone={active.tone}>{active.label}</State> {active.reason}
            {active.notes.map((note) => (
              <p key={note}>{note}</p>
            ))}
          </>
        )}
      </output>
    </Section>
  );
}
