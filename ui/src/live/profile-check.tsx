import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { feedRunsOf, type UiEvent } from "@/api/events";
import { client, unwrap } from "@/api/http";
import type { ExplainValueType } from "@/api/schema";
import type {
  BundleDef,
  BundleStatus,
  FeedDef,
  FeedStatus,
  ForwardZoneDef,
  LookupProviderDef,
  NameCheck,
  ProfileDef,
  UpstreamGroupDef,
} from "@/api/types";
import {
  CHECKS_EVERY_ANSWER,
  outcomeName,
  PARTIAL_EXPLANATION,
  REWRITE_ORDER_UNKNOWN,
  validateBundleCheckInput,
  validateDomainInput,
  validateRecordedName,
} from "@/features/check/preview";
import { isIpAddress } from "@/lib/ip";
import { DECISION, label, matchRoleLabel } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Note, Section, State } from "../../console/primitives";
import { fmt } from "../../console/routes";
import { keyedEntries } from "./dns-message";
import { nameIn } from "./entity-name";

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

type CheckStep = NameCheck["steps"][number];
type CheckDecision = NameCheck["decision"];

/** An answer's value to check after the name, with the record type the edge checks it with. */
export interface AnswerValue {
  value: string;
  value_type: ExplainValueType;
  qtype: string;
}

/** What Core said of a value, and the words for it. */
export interface FormattedCheck<T> {
  check: T;
  formatted: FormattedProfileDecision;
}

export interface ProfileCheckResult extends FormattedCheck<NameCheck> {
  /** In the order asked; empty unless `check.checks_answer`. */
  answers: FormattedCheck<NameCheck["answers"][number]>[];
}

/** What gives the ids in a check their names. */
interface CheckNames {
  zones: readonly ForwardZoneDef[];
  groups: readonly UpstreamGroupDef[];
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  providers: readonly LookupProviderDef[];
}

const isBundleStep = (s: CheckStep) => s.step === "allow_bundle" || s.step === "block_bundle" || s.step === "trial_bundle";

/** Why a trial bundle's match isn't counted, by what decided the name before it. */
function trialNotCounted(kind: CheckDecision["kind"]): string {
  if (kind === "allow") return "Not counted: an allow bundle answers this name.";
  if (kind === "unknown") return "An earlier bundle could not be checked.";
  if (kind === "replace") return "Not counted: the profile's own lists refuse this name (a rewrite to an error or an empty answer counts as a block).";
  return "Not counted: the profile's own lists already block this name.";
}

function skippedNote(step: CheckStep["step"], kind: CheckDecision["kind"]): string {
  if (kind === "local") return "The edge answers this special name itself.";
  if (kind === "forward") return "The name is sent to a forward zone.";
  if (step === "trial_bundle") return trialNotCounted(kind);
  if (step === "allow_bundle") return "An earlier step already decided.";
  if (kind === "allow") return "Allow bundles are checked before block bundles.";
  if (kind === "unknown") return "An earlier bundle could not be checked.";
  if (kind === "none") return "An earlier block bundle's rewrite ended the check of this answer value.";
  return "An earlier block bundle decided.";
}

/** Why a bundle couldn't be checked. */
function unreadNote(reason: CheckStep["reason"]): string {
  return reason === "too_many_patterns" ? PARTIAL_EXPLANATION : "Core could not read its rules.";
}

function bundleStepNote(step: CheckStep, decision: CheckDecision): string | undefined {
  if (step.reason === "missing") return "This bundle does not exist: an edge skips a bundle it does not hold.";
  switch (step.result) {
    case "skipped":
      return skippedNote(step.step, decision.kind);
    case "unknown":
      return unreadNote(step.reason);
    case "exception":
      return "An exception cancelled its own feed's block, and no other feed here blocks it. The next block bundle is still read.";
    case "would_block":
      return "Recorded as “would block”; the reply does not change. Core matches a trial bundle's built version.";
    case "passes":
      return outcomeName(step.rules?.outcome) === "rewrite"
        ? "A rewrite does not change or block an answer value, and ends its check. Later block bundles are not read for it."
        : undefined;
    default:
      return undefined;
  }
}

function decisiveMatchReason(
  bundleId: string,
  steps: readonly CheckStep[],
  { bundles, feeds }: CheckNames,
): string {
  const bundleName = bundles.find((b) => b.id === bundleId)?.name || bundleId;
  const step = steps.find((s) => s.id === bundleId && s.result === "decides");
  const hit = step?.rules?.matches.find((m) => m.role === "decisive");
  if (!hit) return `Matched ${escapeControl(bundleName)}.`;
  const feedName = feeds.find((f) => f.id === hit.feed)?.name || hit.feed;
  return `Matched ${escapeControl(feedName)} in ${escapeControl(bundleName)} (${escapeControl(hit.rule)}).`;
}

function staleBundlesNotice(steps: readonly CheckStep[], bundles: readonly BundleDef[]): string | undefined {
  const stale = steps.filter((s) => s.rules?.built === "differs" || s.rules?.built === "not_built").map((s) => s.id);
  if (stale.length === 0) return undefined;
  const names = [...new Set(stale)].map((id) => escapeControl(bundles.find((b) => b.id === id)?.name || id));
  return `This check uses current feed entries for ${names.join(", ")}. Published bundle builds may differ until rebuilt.`;
}

/** What the lookups before the answer can add to the decision. */
function lookupNotes(steps: readonly CheckStep[], providers: readonly LookupProviderDef[]): string[] {
  const lookups = steps.filter((s) => s.step === "lookup");
  const note = (matching: readonly CheckStep[], text: (names: string) => string) => {
    const names = matching.map((s) => escapeControl(providers.find((p) => p.id === s.id)?.name || s.id));
    return names.length > 0 ? [text(`${names.length === 1 ? "provider" : "providers"} ${names.join(", ")}`)] : [];
  };
  return [
    ...note(
      lookups.filter((s) => s.result === "asked"),
      (names) => `Before-answer lookup ${names} will also be asked for a real query and can still block it.`,
    ),
    ...note(
      lookups.filter((s) => s.result === "unknown"),
      (names) => `Scope bundles for before-answer lookup ${names} could not be checked; a real query may still be blocked by them.`,
    ),
    ...note(
      lookups.filter((s) => s.reason === "missing"),
      (names) => `Before-answer lookup ${names} could not be found in Core and will not be asked.`,
    ),
  ];
}

function decisionNotes(check: NameCheck, { providers }: CheckNames): string[] {
  const { decision, steps, qtype } = check;
  const notes = lookupNotes(steps, providers);
  for (const s of steps) {
    if (s.step === "lookup" && s.reason === "query_type") {
      notes.push(`The lookup provider ${escapeControl(nameIn(providers, s.id))} is not asked for ${qtype} queries, but a verdict it already gave for this name can still block it.`);
    }
  }
  if (check.checks_answer && decision.kind === "allow") notes.push(CHECKS_EVERY_ANSWER);
  if (check.checks_answer && decision.kind === "none" && decision.exception) {
    notes.push("The exception does not cover the answer: names it points to and its addresses are still checked against the block lists.");
  }
  return notes;
}

/** What to say of the lists that were read, for a name or an answer's value. */
function listNotes(steps: readonly CheckStep[], bundles: readonly BundleDef[]): string[] {
  const stale = staleBundlesNotice(steps, bundles);
  const unordered = steps.some((s) => isBundleStep(s) && s.result !== "skipped" && s.rules?.rewrite_order_unknown);
  return [...(stale ? [stale] : []), ...(unordered ? [REWRITE_ORDER_UNKNOWN] : [])];
}

/** Why nothing blocks a name or an answer value that no list decided. */
function undecidedReason(
  decision: Extract<CheckDecision, { kind: "none" }>,
  steps: readonly CheckStep[],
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

function localAnswer({ rcode, addresses }: Extract<CheckDecision, { kind: "local" }>): string {
  if (rcode !== "NOERROR") return "“no such name” (NXDOMAIN)";
  return addresses.length > 0 ? addresses.join(", ") : "an empty answer (NODATA)";
}

function formatDecision(
  name: string,
  { decision, steps }: Pick<NameCheck, "decision" | "steps">,
  names: CheckNames,
  notes: string[],
): FormattedProfileDecision {
  const { zones, groups, bundles } = names;
  const bundleName = (id: string) => escapeControl(bundles.find((b) => b.id === id)?.name || id);
  const matched = (bundle: string) => decisiveMatchReason(bundle, steps, names);
  switch (decision.kind) {
    case "local":
      return {
        label: "Local answer",
        tone: "blue",
        reason: `The edge answers ${escapeControl(name)} locally with ${localAnswer(decision)}.`,
        notes,
      };
    case "forward": {
      const zoneLabel = zones.find((z) => z.id === decision.zone)?.zone || decision.zone;
      const groupLabel = groups.find((g) => g.id === decision.group)?.name || decision.group || "its upstream group";
      return {
        label: "Forwarded",
        tone: "blue",
        reason: `Matches forward zone ${escapeControl(zoneLabel)} and routes to ${escapeControl(groupLabel)}.`,
        notes,
      };
    }
    case "allow":
      return { label: "Allowed", tone: "green", reason: matched(decision.bundle), notes };
    case "block":
      return { label: "Blocked", tone: "red", reason: matched(decision.bundle), notes };
    case "replace": {
      const trialHits = steps
        .filter((s) => s.step === "trial_bundle" && s.result === "would_block")
        .map((s) => `${bundleName(s.id)} is on trial and would record a match for this rewritten answer.`);
      return {
        label: decision.records ? "Rewritten" : "Refused",
        tone: decision.records ? "amber" : "red",
        reason: matched(decision.bundle),
        notes: [...trialHits, ...notes],
      };
    }
    case "unknown": {
      const why = unreadNote(steps.find((s) => s.result === "unknown")?.reason ?? null);
      return { label: "Unknown", tone: "amber", reason: `Could not check ${bundleName(decision.bundle)}: ${why}`, notes };
    }
    case "none":
      return { label: "Allowed", tone: "green", reason: undecidedReason(decision, steps, bundleName), notes };
  }
}

function formatNameCheck(check: NameCheck, names: CheckNames): FormattedProfileDecision {
  const listed = check.decision.kind !== "local" && check.decision.kind !== "forward";
  let notes: string[] = [];
  if (listed) notes = [...decisionNotes(check, names), ...listNotes(check.steps, names.bundles)];
  else if (check.edge_names_first) {
    notes = ["The edge answers its own name and its direct children, and core's names, before forward zones, local defaults or lists."];
  }
  return formatDecision(check.name, check, names, notes);
}

export function prerequisiteError(params: {
  profile: ProfileDef;
  zonesPending: boolean;
  zonesError: unknown;
  providersPending: boolean;
  providersError: unknown;
}): string | null {
  const {
    profile,
    zonesPending,
    zonesError,
    providersPending,
    providersError,
  } = params;
  const hasZones = (profile.forward_zones?.length ?? 0) > 0;
  if (hasZones && zonesError) return `Could not load forward zones: ${errorMessage(zonesError)}`;
  if (hasZones && zonesPending) return "Forward zones are still loading. Try again in a moment.";
  const hasBeforeLookups = (profile.lookup_providers ?? []).some(
    (a) => (a.timing ?? "before_answer") === "before_answer" && Boolean(a.provider),
  );
  if (hasBeforeLookups && providersError) return `Could not load lookup providers: ${errorMessage(providersError)}`;
  if (hasBeforeLookups && providersPending) return "Lookup providers are still loading. Try again in a moment.";
  return null;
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
): ProfileCheckScope {
  const zoneIds = new Set((profile.forward_zones ?? []).filter(Boolean));
  const groupIds = new Set(
    zones
      .filter((z) => Boolean(z.id && zoneIds.has(z.id) && z.group))
      .map((z) => z.group ?? ""),
  );
  const lookups = (profile.lookup_providers ?? []).filter(
    (a) => (a.timing ?? "before_answer") === "before_answer" && Boolean(a.provider),
  );
  const providerIds = new Set(lookups.map((a) => a.provider ?? ""));
  const scopes = [...lookups, ...providers.filter((p) => p.id && providerIds.has(p.id)).map((p) => p.scope)];
  const bundleIds = new Set([
    ...(profile.allow ?? []),
    ...(profile.block ?? []),
    ...(profile.trial_bundles ?? []),
    ...scopes.flatMap((s) => [...(s?.include_bundles ?? []), ...(s?.exclude_bundles ?? [])]),
  ]);
  const feedIds = collectScopedFeedIds(bundles, bundleIds);
  return { zoneIds, groupIds, providerIds, bundleIds, feedIds };
}

export interface ProfileSnapshotRevisions {
  bundles?: readonly BundleDef[];
  feeds?: readonly FeedDef[];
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
  const scope = profileCheckScope(profile, zones, bundles, providers);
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
  decisionKind: CheckDecision["kind"],
): string {
  if (decisionKind === "unknown") {
    return "Response checks did not run because the query-name check could not be completed against current feeds.";
  }
  if (decisionKind === "allow") {
    return `Response checks are skipped after an allow bundle matched under this profile (${escapeControl(profile.response_checks ?? "skip_after_allow")}).`;
  }
  if (decisionKind === "none") return "Response checks do not run: the edge gives an ANY query a minimal reply of its own.";
  return "Response checks do not run because the query-name step already decided this request.";
}

function stepRoleLabel(step: CheckStep["step"]): string {
  if (step === "allow_bundle") return "Allow bundle";
  if (step === "trial_bundle") return "Trial bundle";
  return "Block bundle";
}

function stepOutcomeLabel(step: CheckStep): string {
  if (step.result === "skipped") return "Skipped";
  if (step.result === "unknown") return "Unavailable";
  if (step.result === "would_block") return "Would block";
  if (step.result === "exception") return "Exception";
  const kind = outcomeName(step.rules?.outcome);
  if (kind === "allow" || kind === "block" || kind === "rewrite") return label(DECISION, kind);
  if (kind === "host_mapping") return "Host mapping";
  return "No match";
}

export function ProfileBundleStepList({
  check: { steps, decision },
  bundles,
  feeds,
  emptyMessage,
}: Readonly<{
  check: Pick<NameCheck, "steps" | "decision">;
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  emptyMessage?: string;
}>) {
  const bundleSteps = steps.filter(isBundleStep);
  if (bundleSteps.length === 0) {
    return emptyMessage ? <p>{emptyMessage}</p> : null;
  }
  const keyedSteps = keyedEntries(bundleSteps, (s) => `${s.step}:${s.id}`);
  return (
    <>
      {keyedSteps.map(({ key, item: step }) => {
        const bundleName = bundles.find((b) => b.id === step.id)?.name || step.id;
        const matches = keyedEntries(step.rules?.matches ?? [], (m) => `${m.feed}\0${m.line ?? "none"}\0${m.rule}`);
        const note = bundleStepNote(step, decision);
        const more = step.rules?.more_matches ?? 0;
        return (
          <div className="rule-check" key={key}>
            <div>
              <span>
                {escapeControl(bundleName)} <small>· {stepRoleLabel(step.step)}</small>
              </span>
              <small>{stepOutcomeLabel(step)}</small>
            </div>
            {note && <small>{note}</small>}
            {matches.map(({ key: matchKey, item: m }) => {
              const feedName = feeds.find((f) => f.id === m.feed)?.name || m.feed;
              return (
                <div key={matchKey}>
                  <small>
                    {escapeControl(feedName)}
                    {m.line != null ? ` · line ${fmt(m.line)}` : ""} ({matchRoleLabel(m.role)})
                  </small>
                  {/* Never defang rules: keep exact rule text with control escaping only. */}
                  <code className="rule">{escapeControl(m.rule)}</code>
                </div>
              );
            })}
            {more > 0 && <small>{fmt(more)} more matching rules are not shown.</small>}
          </div>
        );
      })}
    </>
  );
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

  const run = useCallback(async (task: (signal: AbortSignal) => Promise<T>) => {
    abortRef.current?.abort();
    const reqId = ++reqIdRef.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const result = await task(controller.signal);
      if (reqId !== reqIdRef.current) return;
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

/**
 * Asks Core what the profile's lists do with a name now, and with the values of an answer the edge
 * would check after it.
 */
export async function checkProfileName({
  profile,
  name,
  qtype,
  client: mac,
  source_addr,
  answers = [],
  names,
  signal,
}: {
  profile: string;
  name: string;
  qtype: string;
  client?: string | null;
  source_addr?: string | null;
  answers?: AnswerValue[];
  names: CheckNames;
  signal: AbortSignal;
}): Promise<ProfileCheckResult> {
  const check = await unwrap(
    client.POST("/api/ui/v1/profiles/{id}/check-name", {
      params: { path: { id: profile } },
      body: {
        name,
        qtype,
        ...(mac ? { client: mac } : {}),
        ...(source_addr && isIpAddress(source_addr) ? { source_addr } : {}),
        answers,
      },
      signal,
    }),
  );
  return {
    check,
    formatted: formatNameCheck(check, names),
    answers: check.answers.map((answer) => ({
      check: answer,
      formatted: formatDecision(answer.value, answer, names, listNotes(answer.steps, names.bundles)),
    })),
  };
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
}>) {
  const [input, setInput] = useState("");
  const runner = useAsyncCheckRunner<{
    name: string;
    snapshot: string;
    formatted: FormattedProfileDecision;
  }>();

  const savedSnapshot = useMemo(
    () => profileCheckSnapshot(profile, zones, groups, providers, { bundles, feeds }),
    [profile, zones, groups, providers, bundles, feeds],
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
    });
    if (prereq) {
      runner.reset();
      runner.setError(prereq);
      return;
    }

    await runner.run(async (signal) => {
      const names = { zones, groups, bundles, feeds, providers };
      const { formatted } = await checkProfileName({ profile: profile.id ?? "", name: cleaned, qtype: "A", names, signal });
      return { name: cleaned, snapshot: savedSnapshot, formatted };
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
        {runner.error && <Note severity="warning">{runner.error}</Note>}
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
