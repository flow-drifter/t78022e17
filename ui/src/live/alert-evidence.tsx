import { useCallback, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Download, FileText, SearchCheck } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { alertsOf, invalidateFresh, useUiEvent } from "@/api/events";
import { client, download, saveBlob, unwrap } from "@/api/http";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import { refreshPagedLists, usePagedList } from "@/api/queries/paged";
import type {
  Alert,
  BundleDef,
  DecodedMessage,
  EdgeView,
  EvidenceAnswer,
  EvidenceCopy,
  EvidenceRecord,
  EvidenceRule,
  EvidenceView,
  FeedDef,
  ForwardZoneDef,
  LookupProviderDef,
  ProfileDef,
  UpstreamGroupDef,
  WireExample,
} from "@/api/types";
import {
  outcomeName,
  validateBundleCheckInput,
  validateDomainInput,
  type PreviewStep,
} from "@/features/check/preview";
import { asReason, reasonWords, stageText, type Reason } from "@/features/queries/reason";
import { assignmentReason } from "@/features/unifi/reasons";
import { displayText } from "@/lib/defang";
import { isIpAddress } from "@/lib/ip";
import { displayValue, escapeControl } from "@/lib/text";
import {
  ActionHint,
  FactList,
  Note,
  QuickActions,
  Section,
  State,
  UnavailableAction,
  type FactRow,
} from "../../console/primitives";
import { fmt, names, type Go } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import {
  evaluateAnswerValueCurrentFeeds,
  evaluateProfileCurrentFeeds,
  prerequisiteError,
  profileCheckSnapshot,
  shouldRunResponseChecks,
  useAsyncCheckRunner,
  type AnswerCheckResult,
  type ProfileCurrentCheckResult,
} from "./profile-check";

const SELECTION_LABELS: Record<string, string> = {
  network_profile: "Network profile",
  group_profile: "Client group profile",
  groups_include_network: "Group and network profile",
  device_tag: "Device tag profile",
  routed_network: "Routed network profile",
  named_network: "Named network profile",
  named_group: "Named group profile",
  named_tag: "Named tag profile",
};

type ResponseStage = "cname" | "answer_ip" | "svcb";

interface AnswerTarget {
  stage: ResponseStage;
  value: string;
  qtype: string;
}

interface CopyCheckSpec {
  key: string;
  qname: string;
  normalizedQname: string | null;
  qtype: string;
  profileId: string | null;
  refusal: string | null;
  client: string | null;
  sourceAddr: string | null;
  tags: string | null;
  answerTarget: AnswerTarget | null;
}

interface EvidenceCheckOutcome {
  snapshot: string;
  query: ProfileCurrentCheckResult;
  answer: AnswerCheckResult | null;
  answerSkippedReason: string | null;
}

interface LiveCheckCatalog {
  edges: readonly EdgeView[];
  profiles: readonly ProfileDef[];
  profilesPending: boolean;
  profilesError: unknown;
  retryProfiles: () => void;
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  zones: readonly ForwardZoneDef[];
  zonesPending: boolean;
  zonesError: unknown;
  groups: readonly UpstreamGroupDef[];
  providers: readonly LookupProviderDef[];
  providersPending: boolean;
  providersError: unknown;
  retryPrereqs: () => void;
}

interface TriggerAlertContext {
  feeds: Array<{ feed: string; category?: string }>;
  retroRule?: {
    feed?: string;
    category?: string;
    rule?: string;
    line?: number;
    value?: string;
    run?: number;
  };
}

function decodedBytesSize(base64: string): number {
  const trimmed = base64.trim();
  if (!trimmed) return 0;
  let pad = 0;
  if (trimmed.endsWith("==")) pad = 2;
  else if (trimmed.endsWith("=")) pad = 1;
  return Math.max(0, Math.floor((trimmed.length * 3) / 4) - pad);
}

function decisionTone(decision: string): string {
  if (decision === "block") return "red";
  if (decision === "allow") return "green";
  if (decision === "rewrite") return "blue";
  return "amber";
}

function detailsObject(details: unknown): Record<string, unknown> {
  return details && typeof details === "object" && !Array.isArray(details)
    ? (details as Record<string, unknown>)
    : {};
}

function strField(obj: Record<string, unknown>, key: string): string | undefined {
  const v = Object.hasOwn(obj, key) ? obj[key] : undefined;
  return typeof v === "string" && v.trim().length > 0 ? v : undefined;
}

function numField(obj: Record<string, unknown>, key: string): number | undefined {
  const v = Object.hasOwn(obj, key) ? obj[key] : undefined;
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function normDomain(value: string): string {
  return value.trim().replace(/\.$/, "").toLowerCase();
}

function formatRetainedAssignment(selected?: string | null, refusal?: string | null): string {
  if (refusal) return `Refused · ${escapeControl(assignmentReason(refusal))}`;
  if (selected) return escapeControl(SELECTION_LABELS[selected] ?? assignmentReason(selected));
  return "Not recorded";
}

function recordedBundleHead(versions: unknown, bundleId: string): string | null {
  if (!versions || typeof versions !== "object" || Array.isArray(versions)) return null;
  const vObj = versions as Record<string, unknown>;
  const bundles = Object.hasOwn(vObj, "bundles") ? vObj.bundles : undefined;
  if (!bundles || typeof bundles !== "object" || Array.isArray(bundles)) return null;
  const bMap = bundles as Record<string, unknown>;
  if (!Object.hasOwn(bMap, bundleId)) return null;
  const entry = bMap[bundleId];
  if (typeof entry === "string" && entry.trim().length > 0) return entry.trim();
  if (entry && typeof entry === "object" && !Array.isArray(entry)) {
    const head = (entry as Record<string, unknown>).head;
    if (typeof head === "string" && head.trim().length > 0) return head.trim();
  }
  return null;
}

function bundleRoleLabel(decision: string, reason: Reason): string {
  if (decision === "block") return "Block bundle";
  if (decision === "rewrite") return "Rewrite bundle";
  if (decision === "allow" && reason.step === 3) return "Exception bundle";
  if (decision === "allow") return "Allow bundle";
  return "Deciding bundle";
}

function parseAlertFeeds(raw: unknown): Array<{ feed: string; category?: string }> {
  if (!Array.isArray(raw)) return [];
  const out: Array<{ feed: string; category?: string }> = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    const obj = entry as Record<string, unknown>;
    const feed = strField(obj, "feed");
    if (feed) out.push({ feed, category: strField(obj, "category") });
  }
  return out;
}

function extractTriggerAlertContext(alert: Alert, item: EvidenceRecord): TriggerAlertContext {
  const details = detailsObject(alert.details);
  const triggerRecord = strField(details, "record");
  if (!triggerRecord || triggerRecord !== item.id) return { feeds: [] };

  const detailFeeds = parseAlertFeeds(Object.hasOwn(details, "feeds") ? details.feeds : undefined);
  let feeds = detailFeeds;
  if (feeds.length === 0 && alert.kind === "category_blocked" && alert.feed) {
    feeds = [{ feed: alert.feed }];
  }

  const retroFeed = strField(details, "feed") ?? alert.feed ?? undefined;
  const retroRuleText = strField(details, "rule");
  const hasRetro = alert.kind === "category_answered" && Boolean(retroFeed || retroRuleText);

  return {
    feeds,
    retroRule: hasRetro
      ? {
          feed: retroFeed,
          category: strField(details, "category"),
          rule: retroRuleText,
          line: numField(details, "line"),
          value: strField(details, "value"),
          run: numField(details, "run"),
        }
      : undefined,
  };
}

function asResponseStage(stage: string | undefined): ResponseStage | null {
  if (stage === "cname" || stage === "answer_ip" || stage === "svcb") return stage;
  return null;
}

function stageQtypeFor(stage: ResponseStage, target: string, originalQtype: string): string {
  if (stage === "cname") return "CNAME";
  if (stage === "answer_ip") return target.includes(".") ? "A" : "AAAA";
  const upper = originalQtype.trim().toUpperCase();
  return upper === "SVCB" || upper === "HTTPS" ? upper : "HTTPS";
}

function answerStageNoun(stage: ResponseStage): string {
  if (stage === "cname") return "CNAME target";
  if (stage === "answer_ip") return "answer IP";
  return "SVCB/HTTPS target";
}

function resolveAnswerTarget(alert: Alert, item: EvidenceRecord): AnswerTarget | null {
  const parsedReason = asReason(item.reason);
  const reasonStage = asResponseStage(parsedReason?.stage);
  if (reasonStage && parsedReason?.value) {
    const normalized = validateBundleCheckInput(parsedReason.value);
    if (!normalized) return null;
    return { stage: reasonStage, value: normalized, qtype: stageQtypeFor(reasonStage, normalized, item.qtype) };
  }

  const triggerCtx = extractTriggerAlertContext(alert, item);
  const retroVal = triggerCtx.retroRule?.value;
  if (!retroVal || normDomain(retroVal) === normDomain(item.qname)) return null;
  const normalized = validateBundleCheckInput(retroVal);
  if (!normalized) return null;
  let stage: ResponseStage = "cname";
  if (isIpAddress(normalized)) stage = "answer_ip";
  else if (
    !item.cname.some((c) => normDomain(c) === normDomain(normalized)) &&
    item.targets.some((t) => normDomain(t) === normDomain(normalized))
  ) {
    stage = "svcb";
  }
  return { stage, value: normalized, qtype: stageQtypeFor(stage, normalized, item.qtype) };
}

function resolveCopyCheckSpec(alert: Alert, item: EvidenceRecord): CopyCheckSpec {
  return {
    key: `copy:${item.id}`,
    qname: item.qname,
    normalizedQname: validateDomainInput(item.qname),
    qtype: item.qtype.trim() || "A",
    profileId: item.profile?.trim() || null,
    refusal: item.refusal?.trim() || null,
    client: item.device?.trim() || null,
    sourceAddr: item.source_addr.trim() || null,
    tags: item.ctag?.trim() || null,
    answerTarget: resolveAnswerTarget(alert, item),
  };
}

type CheckAvailability =
  | { available: true; qname: string; profile: ProfileDef }
  | { available: false; reason: string; retry?: () => void };

function getCheckAvailability(spec: CopyCheckSpec, catalog: LiveCheckCatalog): CheckAvailability {
  if (!spec.qname.trim()) {
    return { available: false, reason: "This evidence copy does not retain a domain name to check." };
  }
  if (!spec.normalizedQname) {
    return {
      available: false,
      reason: `The retained name (${escapeControl(spec.qname)}) cannot be checked against current feeds.`,
    };
  }
  if (!spec.profileId) {
    return {
      available: false,
      reason: spec.refusal
        ? `No profile was applied to this query (${escapeControl(assignmentReason(spec.refusal))}), so current profile lists cannot be checked.`
        : "This evidence copy does not record an applicable profile, so current profile lists cannot be checked.",
    };
  }
  if (catalog.profilesError) {
    return {
      available: false,
      reason: `Could not load current profiles: ${errorMessage(catalog.profilesError)}`,
      retry: catalog.retryProfiles,
    };
  }
  if (catalog.profilesPending) {
    return { available: false, reason: "Loading current profile configuration from Core…" };
  }
  const profile = catalog.profiles.find((p) => p.id === spec.profileId);
  if (!profile) {
    return {
      available: false,
      reason: `Profile ${escapeControl(spec.profileId)} no longer exists on Core. Current profile lists cannot be checked for a deleted profile.`,
    };
  }
  const prereq = prerequisiteError({
    profile,
    zonesPending: catalog.zonesPending,
    zonesError: catalog.zonesError,
    providersPending: catalog.providersPending,
    providersError: catalog.providersError,
  });
  if (prereq) {
    return {
      available: false,
      reason: prereq,
      retry: catalog.zonesError || catalog.providersError ? catalog.retryPrereqs : undefined,
    };
  }
  return { available: true, qname: spec.normalizedQname, profile };
}

function formatOutcomeValue(outcome: unknown): string {
  if (typeof outcome === "string") return escapeControl(outcome);
  return displayValue(outcome);
}

function formatProfileLabel(
  profileId: string | null | undefined,
  profiles: readonly ProfileDef[],
  profilesLoaded: boolean,
): string {
  if (!profileId) return "None";
  if (!profilesLoaded) return escapeControl(profileId);
  const found = profiles.find((p) => p.id === profileId);
  return found ? escapeControl(found.name || profileId) : `${escapeControl(profileId)} (deleted)`;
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

function answerSkipReason(profile: ProfileDef, decisionKind: ProfileCurrentCheckResult["preview"]["decision"]["kind"]): string {
  if (decisionKind === "unknown") {
    return "Response checks did not run because the query-name check could not be completed against current feeds.";
  }
  if (decisionKind === "allow" || decisionKind === "none") {
    return `Response checks are skipped after an allow or exception under this profile (${escapeControl(profile.response_checks ?? "skip_after_allow")}).`;
  }
  return "Response checks do not run because the query-name step already decided this request.";
}

function CurrentBundleStepList({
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
                    {m.line != null ? ` · line ${fmt(m.line)}` : ""} ({formatOutcomeValue(m.role)})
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

async function runEvidenceCopyCheck(params: {
  spec: CopyCheckSpec;
  qname: string;
  profile: ProfileDef;
  catalog: LiveCheckCatalog;
  snapshot: string;
  signal: AbortSignal;
  isCurrent: () => boolean;
}): Promise<EvidenceCheckOutcome | null> {
  const { spec, qname, profile, catalog, snapshot, signal, isCurrent } = params;
  const sharedCtx = { client: spec.client, source_addr: spec.sourceAddr, tags: spec.tags };
  const query = await evaluateProfileCurrentFeeds({
    name: qname,
    profile,
    zones: catalog.zones,
    groups: catalog.groups,
    bundles: catalog.bundles,
    feeds: catalog.feeds,
    providers: catalog.providers,
    signal,
    isCurrent,
    ctx: { ...sharedCtx, qtype: spec.qtype },
  });
  if (!query || !isCurrent()) return null;
  if (!spec.answerTarget) {
    return { snapshot, query, answer: null, answerSkippedReason: null };
  }
  if (!shouldRunResponseChecks(profile, query.preview.decision)) {
    return {
      snapshot,
      query,
      answer: null,
      answerSkippedReason: answerSkipReason(profile, query.preview.decision.kind),
    };
  }
  const answer = await evaluateAnswerValueCurrentFeeds({
    target: spec.answerTarget.value,
    qtype: spec.answerTarget.qtype,
    profile,
    bundles: catalog.bundles,
    feeds: catalog.feeds,
    signal,
    isCurrent,
    ctx: sharedCtx,
  });
  if (!answer || !isCurrent()) return null;
  return { snapshot, query, answer, answerSkippedReason: null };
}

function EvidenceCheckOutcomeView({
  outcome,
  answerTarget,
  bundles,
  feeds,
  flagged,
}: Readonly<{
  outcome: EvidenceCheckOutcome;
  answerTarget: AnswerTarget | null;
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  flagged: ReadonlySet<string>;
}>) {
  return (
    <>
      <output className="check-result">
        <State tone={outcome.query.formatted.tone}>{outcome.query.formatted.label}</State>{" "}
        {outcome.query.formatted.reason}
        {outcome.query.formatted.notes.map((note) => (
          <p key={note}>{note}</p>
        ))}
      </output>
      <CurrentBundleStepList
        steps={outcome.query.preview.steps}
        explainErrors={outcome.query.explainErrors}
        bundles={bundles}
        feeds={feeds}
        emptyMessage={
          outcome.query.preview.decision.kind === "none"
            ? "No allow, block, or trial bundles are assigned to this profile."
            : undefined
        }
      />
      {answerTarget && outcome.answerSkippedReason && (
        <p>
          Recorded {answerStageNoun(answerTarget.stage)} ({displayText(answerTarget.value, flagged)}):{" "}
          {outcome.answerSkippedReason}
        </p>
      )}
      {answerTarget && outcome.answer && (
        <>
          <h4>
            Response check · {answerStageNoun(answerTarget.stage)} {displayText(answerTarget.value, flagged)} (
            {escapeControl(outcome.answer.qtype)})
          </h4>
          <output className="check-result">
            <State tone={outcome.answer.formatted.tone}>{outcome.answer.formatted.label}</State>{" "}
            {outcome.answer.formatted.reason}
            {outcome.answer.formatted.notes.map((note) => (
              <p key={note}>{note}</p>
            ))}
          </output>
          <CurrentBundleStepList
            steps={outcome.answer.steps}
            explainErrors={outcome.answer.explainErrors}
            bundles={bundles}
            feeds={feeds}
          />
        </>
      )}
    </>
  );
}

function AvailableCurrentFeedCheck({
  spec,
  qname,
  profile,
  catalog,
  flagged,
}: Readonly<{
  spec: CopyCheckSpec;
  qname: string;
  profile: ProfileDef;
  catalog: LiveCheckCatalog;
  flagged: ReadonlySet<string>;
}>) {
  const [open, setOpen] = useState(false);
  const runner = useAsyncCheckRunner<EvidenceCheckOutcome>();

  const currentSnapshot = useMemo(
    () =>
      JSON.stringify({
        key: spec.key,
        qname,
        qtype: spec.qtype,
        client: spec.client,
        sourceAddr: spec.sourceAddr,
        tags: spec.tags,
        answer: spec.answerTarget,
        profile: profileCheckSnapshot(profile, catalog.zones, catalog.groups, catalog.providers),
      }),
    [spec, qname, profile, catalog.zones, catalog.groups, catalog.providers],
  );

  function executeCheck() {
    setOpen(true);
    void runner.run((signal, isCurrent) =>
      runEvidenceCopyCheck({ spec, qname, profile, catalog, snapshot: currentSnapshot, signal, isCurrent }),
    );
  }

  function handleHide() {
    runner.reset();
    setOpen(false);
  }

  const profileName = profile.name || profile.id || spec.profileId || "";
  const outcome = runner.data;
  const isStale = Boolean(outcome && outcome.snapshot !== currentSnapshot);

  return (
    <Section
      title="Current feeds check"
      action={
        open ? (
          <button type="button" className="text-link" onClick={handleHide}>
            Hide
          </button>
        ) : undefined
      }
    >
      <div className="live-banner-actions">
        <ActionHint hint="Check how the retained profile's current feeds and forward zones decide this request now. The recorded decision and exported evidence stay unchanged.">
          <button type="button" className="action secondary" disabled={runner.busy} onClick={executeCheck}>
            <SearchCheck size={15} /> {runner.busy ? "Checking current feeds…" : "Check current feeds"}
          </button>
        </ActionHint>
      </div>
      {open && (
        <>
          <p>
            Evaluated against current feeds for profile <strong>{escapeControl(profileName)}</strong> (
            {displayText(qname, flagged)} · {escapeControl(spec.qtype)}). The recorded decision and exported evidence
            stay unchanged.
          </p>
          {runner.busy && <p>Checking current feeds for {escapeControl(profileName)}…</p>}
          {runner.error && (
            <Note severity="warning" title="Could not check current feeds">
              <p>{runner.error}</p>
            </Note>
          )}
          {isStale && (
            <Note title="Profile configuration changed since this check">
              <p>This profile&apos;s lists or settings changed after the check ran. Run Check current feeds again to refresh.</p>
            </Note>
          )}
          {outcome && (
            <EvidenceCheckOutcomeView
              outcome={outcome}
              answerTarget={spec.answerTarget}
              bundles={catalog.bundles}
              feeds={catalog.feeds}
              flagged={flagged}
            />
          )}
        </>
      )}
    </Section>
  );
}

function EvidenceCurrentFeedCheck({
  spec,
  catalog,
  flagged,
}: Readonly<{
  spec: CopyCheckSpec;
  catalog: LiveCheckCatalog;
  flagged: ReadonlySet<string>;
}>) {
  const availability = getCheckAvailability(spec, catalog);
  if (!availability.available) {
    return (
      <Section title="Current feeds check">
        <div className="live-banner-actions">
          <UnavailableAction reason={availability.reason}>
            <SearchCheck size={15} /> Check current feeds
          </UnavailableAction>
        </div>
        <Note
          title="Current feed check unavailable"
          action={
            availability.retry ? (
              <button type="button" className="text-link" onClick={availability.retry}>
                Retry
              </button>
            ) : undefined
          }
        >
          <p>{availability.reason}</p>
        </Note>
      </Section>
    );
  }
  return (
    <AvailableCurrentFeedCheck
      key={`${spec.key}:${availability.profile.id ?? ""}`}
      spec={spec}
      qname={availability.qname}
      profile={availability.profile}
      catalog={catalog}
      flagged={flagged}
    />
  );
}

function CaptureRuleSection({ rule }: Readonly<{ rule: EvidenceRule }>) {
  const rows: FactRow[] = [
    // Never defang capture rules: show exact domain / IPs with control escaping only.
    { label: "Domain scope", value: <code className="rule">{escapeControl(rule.domain)}</code> },
  ];
  if (rule.edge) rows.push({ label: "Gateway", value: escapeControl(rule.edge) });
  if (rule.device) rows.push({ label: "Device key", value: escapeControl(rule.device) });
  if (rule.decisions && rule.decisions.length > 0) {
    rows.push({ label: "Decisions", value: rule.decisions.map((d) => escapeControl(d)).join(", ") });
  }
  if (rule.profiles && rule.profiles.length > 0) {
    rows.push({ label: "Profiles", value: rule.profiles.map((p) => escapeControl(p)).join(", ") });
  }
  if (rule.ips && rule.ips.length > 0) {
    rows.push({ label: "Matched IPs", value: rule.ips.map((ip) => escapeControl(ip)).join(", ") });
  }
  if (rule.answers) rows.push({ label: "Includes answer targets", value: "Yes" });
  return (
    <Section title="Evidence capture rule">
      <FactList rows={rows} />
    </Section>
  );
}

function keyedEntries<T>(items: readonly T[], baseKey: (item: T) => string): Array<{ key: string; item: T }> {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const base = baseKey(item);
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    return { key: seen === 0 ? base : `${base}#${seen}`, item };
  });
}

function DecodedDnsBlock({
  decoded,
  records,
  flagged,
}: Readonly<{
  decoded: DecodedMessage | null | undefined;
  records: readonly string[];
  flagged: ReadonlySet<string>;
}>) {
  const show = (t: string) => displayText(t, flagged);
  if (decoded) {
    const answers = keyedEntries(decoded.answer, (rr) => `${rr.name}|${rr.type}|${rr.ttl}|${rr.data}`);
    return (
      <>
        <FactList
          rows={[
            { label: "Response code", value: escapeControl(decoded.rcode) },
            { label: "Flags", value: decoded.flags.join(", ") || "—" },
            ...(decoded.complete ? [] : [{ label: "Decoded", value: "Incomplete message" }]),
          ]}
        />
        {answers.length > 0 && (
          <div className="dns-records">
            {answers.map(({ key, item: rr }) => (
              <code key={key} className="rule">
                {show(rr.name)} {rr.ttl} {escapeControl(rr.type)} {show(rr.data)}
              </code>
            ))}
          </div>
        )}
      </>
    );
  }
  if (records.length > 0) {
    const lines = keyedEntries(records, (line) => line);
    return (
      <div className="dns-records">
        {lines.map(({ key, item: line }) => (
          <code key={key} className="rule">
            {show(line)}
          </code>
        ))}
      </div>
    );
  }
  return null;
}

function buildReasonFactRows(
  item: EvidenceRecord,
  parsedReason: Reason | null,
  catalog: LiveCheckCatalog,
  flagged: ReadonlySet<string>,
): FactRow[] {
  if (!parsedReason) return [];
  const rows: FactRow[] = [];
  if (parsedReason.bundle) {
    const bundleName = catalog.bundles.find((b) => b.id === parsedReason.bundle)?.name || parsedReason.bundle;
    const head = recordedBundleHead(item.versions, parsedReason.bundle);
    rows.push({
      label: bundleRoleLabel(item.decision, parsedReason),
      value: head
        ? `${escapeControl(bundleName)} · version ${escapeControl(head.slice(0, 12))}`
        : escapeControl(bundleName),
    });
  }
  if (parsedReason.key) {
    rows.push({ label: "Matched key", value: displayText(parsedReason.key, flagged) });
  }
  if (parsedReason.stage && parsedReason.stage !== "query") {
    const stageVal = parsedReason.value ? ` · ${displayText(parsedReason.value, flagged)}` : "";
    rows.push({ label: "Matched stage", value: `${escapeControl(stageText(parsedReason.stage))}${stageVal}` });
  }
  if (parsedReason.provider) {
    const providerName =
      catalog.providers.find((p) => p.id === parsedReason.provider)?.name || parsedReason.provider;
    rows.push({ label: "Deciding lookup provider", value: escapeControl(providerName) });
  }
  return rows;
}

function buildTriggerFeedRows(
  item: EvidenceRecord,
  triggerCtx: TriggerAlertContext,
  feeds: readonly FeedDef[],
  flagged: ReadonlySet<string>,
): FactRow[] {
  const rows: FactRow[] = [];
  if (triggerCtx.feeds.length > 0) {
    rows.push({
      label: triggerCtx.feeds.length === 1 ? "Alerting feed" : "Alerting feeds",
      value: triggerCtx.feeds
        .map((f) => {
          const feedName = feeds.find((def) => def.id === f.feed)?.name || f.feed;
          return f.category
            ? `${escapeControl(feedName)} (${escapeControl(f.category)})`
            : escapeControl(feedName);
        })
        .join(", "),
    });
  }
  if (triggerCtx.retroRule?.feed) {
    const feedName = feeds.find((def) => def.id === triggerCtx.retroRule?.feed)?.name || triggerCtx.retroRule.feed;
    const meta = [
      triggerCtx.retroRule.category ? escapeControl(triggerCtx.retroRule.category) : null,
      triggerCtx.retroRule.run != null ? `run #${fmt(triggerCtx.retroRule.run)}` : null,
    ]
      .filter(Boolean)
      .join(" · ");
    rows.push({
      label: "Matching feed",
      value: meta ? `${escapeControl(feedName)} (${meta})` : escapeControl(feedName),
    });
  }
  if (triggerCtx.retroRule?.value && normDomain(triggerCtx.retroRule.value) !== normDomain(item.qname)) {
    rows.push({ label: "Matched value", value: displayText(triggerCtx.retroRule.value, flagged) });
  }
  return rows;
}

function buildCopyFactRows(params: {
  item: EvidenceRecord;
  alert: Alert;
  catalog: LiveCheckCatalog;
  flagged: ReadonlySet<string>;
  responseBytes: number | null;
}): {
  rows: FactRow[];
  reasonSentence: string;
  retroRule: TriggerAlertContext["retroRule"];
} {
  const { item, alert, catalog, flagged, responseBytes } = params;
  const profilesLoaded = !catalog.profilesPending && !catalog.profilesError;
  const edgeName = catalog.edges.find((e) => e.id === item.edge)?.name || item.edge;
  const parsedReason = asReason(item.reason);
  const words = reasonWords(item.decision, item.reason, item.profile);
  const triggerCtx = extractTriggerAlertContext(alert, item);

  const rows: FactRow[] = [
    { label: "Domain", value: displayText(item.qname, flagged) },
    { label: "Type / Rcode", value: `${escapeControl(item.qtype)} · ${escapeControl(item.rcode)}` },
    {
      label: "Recorded decision",
      value: (
        <State tone={decisionTone(item.decision)}>
          {names[item.decision] ?? escapeControl(item.decision)}
        </State>
      ),
    },
    { label: "Reason", value: displayText(words.short, flagged) },
    { label: "Timestamp", value: timestamp(item.ts) },
    { label: "Gateway", value: escapeControl(edgeName) },
    ...(item.listener || item.proto
      ? [
          {
            label: "Listener / Protocol",
            value: `${escapeControl(item.listener)} · ${escapeControl(item.proto.toUpperCase())}`,
          },
        ]
      : []),
    { label: "Client", value: escapeControl(item.device || item.source_addr) },
    ...(item.device && item.source_addr
      ? [{ label: "Source address", value: escapeControl(item.source_addr) }]
      : []),
    ...(item.device_id ? [{ label: "Controller device ID", value: escapeControl(item.device_id) }] : []),
    { label: "Profile", value: formatProfileLabel(item.profile, catalog.profiles, profilesLoaded) },
    { label: "Assignment", value: formatRetainedAssignment(item.selected, item.refusal) },
    ...(item.assignment ? [{ label: "Assignment ID", value: escapeControl(item.assignment) }] : []),
    ...buildReasonFactRows(item, parsedReason, catalog, flagged),
    ...buildTriggerFeedRows(item, triggerCtx, catalog.feeds, flagged),
    ...(item.cname.length > 0
      ? [{ label: "CNAME chain", value: item.cname.map((c) => displayText(c, flagged)).join(" → ") }]
      : []),
    {
      label: "Captured DNS reply",
      value:
        responseBytes !== null
          ? `Preserved (${fmt(responseBytes)} bytes decoded from base64)`
          : "No DNS wire reply captured",
    },
    ...(item.incomplete ? [{ label: "Completeness", value: "Preview only (incomplete)" }] : []),
  ];

  return { rows, reasonSentence: words.sentence, retroRule: triggerCtx.retroRule };
}

function CopyHeaderActions({
  copyIndex,
  loadedCount,
  onSelectAdjacent,
  onClose,
}: Readonly<{
  copyIndex: number;
  loadedCount: number;
  onSelectAdjacent: (delta: -1 | 1) => void;
  onClose: () => void;
}>) {
  const showPager = copyIndex >= 0 && loadedCount > 1;
  return (
    <div className="live-banner-actions">
      {showPager && (
        <>
          <small>
            Copy {fmt(copyIndex + 1)} of {fmt(loadedCount)}
          </small>
          <button
            type="button"
            className="text-link"
            disabled={copyIndex <= 0}
            onClick={() => onSelectAdjacent(-1)}
          >
            Previous copy
          </button>
          <button
            type="button"
            className="text-link"
            disabled={copyIndex >= loadedCount - 1}
            onClick={() => onSelectAdjacent(1)}
          >
            Next copy
          </button>
        </>
      )}
      <button type="button" className="text-link" onClick={onClose}>
        Close copy
      </button>
    </div>
  );
}

function SelectedEvidenceCopy({
  alert,
  recordId,
  loadedCopy,
  copyIndex,
  loadedCount,
  onSelectAdjacent,
  flagged,
  go,
  onClose,
}: Readonly<{
  alert: Alert;
  recordId: string;
  loadedCopy: EvidenceCopy | undefined;
  copyIndex: number;
  loadedCount: number;
  onSelectAdjacent: (delta: -1 | 1) => void;
  flagged: ReadonlySet<string>;
  go: Go;
  onClose: () => void;
}>) {
  const copyQuery = useQuery({
    queryKey: qk.alertEvidenceCopy(alert.id, recordId),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/alerts/{id}/evidence/{record}", {
          params: { path: { id: alert.id, record: recordId } },
          signal,
        }),
      ),
    retry: false,
  });

  const liveLogQuery = useQuery({
    queryKey: qk.logRecord(recordId),
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/logs/{id}", { params: { path: { id: recordId } }, signal })),
    retry: false,
  });

  const copyGone = copyQuery.error instanceof ApiError && copyQuery.error.status === 404;
  const resolvedCopy = copyGone ? undefined : (copyQuery.data ?? loadedCopy);
  const copyItem = resolvedCopy?.item;
  const copyHasLookups = Boolean(copyItem && (copyItem.lookups.length > 0 || asReason(copyItem.reason)?.provider));
  const catalog = useEvidenceCheckCatalog(copyItem?.profile?.trim() || null, copyHasLookups);
  const logExpired = liveLogQuery.error instanceof ApiError && liveLogQuery.error.status === 404;

  return (
    <>
      <Section
        title={`Evidence copy · ${escapeControl(recordId)}`}
        action={
          <CopyHeaderActions
            copyIndex={copyIndex}
            loadedCount={loadedCount}
            onSelectAdjacent={onSelectAdjacent}
            onClose={onClose}
          />
        }
      >
        {!resolvedCopy && copyQuery.isPending && <p>Loading preserved evidence copy…</p>}
        {copyGone && (
          <Note severity="warning" title="Evidence copy no longer retained">
            <p>This preserved evidence copy is no longer stored for the alert.</p>
          </Note>
        )}
        {!resolvedCopy && copyQuery.error && !copyGone && (
          <Note severity="warning" title="Could not load evidence copy">
            <p>{errorMessage(copyQuery.error)}</p>
          </Note>
        )}
        {!copyGone && resolvedCopy && (
          <EvidenceCopyDetails
            alert={alert}
            copy={resolvedCopy}
            catalog={catalog}
            flagged={flagged}
            logExpired={logExpired}
            hasLiveLog={Boolean(liveLogQuery.data)}
            go={go}
          />
        )}
      </Section>

      {!copyGone && resolvedCopy && (
        <EvidenceCurrentFeedCheck
          key={`copy:${resolvedCopy.item.id}`}
          spec={resolveCopyCheckSpec(alert, resolvedCopy.item)}
          catalog={catalog}
          flagged={flagged}
        />
      )}
    </>
  );
}

function EvidenceCopyDetails({
  alert,
  copy,
  catalog,
  flagged,
  logExpired,
  hasLiveLog,
  go,
}: Readonly<{
  alert: Alert;
  copy: EvidenceCopy;
  catalog: LiveCheckCatalog;
  flagged: ReadonlySet<string>;
  logExpired: boolean;
  hasLiveLog: boolean;
  go: Go;
}>) {
  const { item, answers } = copy;
  const responseBytes = item.response ? decodedBytesSize(item.response) : null;
  const { rows, reasonSentence, retroRule } = buildCopyFactRows({
    item,
    alert,
    catalog,
    flagged,
    responseBytes,
  });

  return (
    <>
      {logExpired && (
        <Note title="Original query expired from query log">
          <p>
            {responseBytes !== null
              ? "The original query record has aged out of the query log, but this evidence copy and its captured DNS bytes remain preserved with the alert."
              : "The original query record has aged out of the query log, but this evidence copy remains preserved with the alert."}
          </p>
        </Note>
      )}
      {hasLiveLog && (
        <p>
          <a className="text-link" {...go.link("queries", item.id)}>
            Open original query record <ArrowUpRight size={14} />
          </a>
        </p>
      )}
      <p>{displayText(reasonSentence, flagged)}</p>
      <FactList rows={rows} />
      {retroRule?.rule && (
        <div>
          <small>
            Recorded alert rule
            {retroRule.line != null ? ` · line ${fmt(retroRule.line)}` : ""}
          </small>
          {/* Never defang recorded rules: preserve exact text with control escaping only. */}
          <code className="rule">{escapeControl(retroRule.rule)}</code>
        </div>
      )}
      <DecodedDnsBlock decoded={item.response_decoded} records={item.answers} flagged={flagged} />
      {item.lookups.length > 0 && (
        <details>
          <summary>Lookup verdicts ({fmt(item.lookups.length)})</summary>
          {item.lookups.map((l, i) => {
            const providerLabel = catalog.providers.find((p) => p.id === l.provider)?.name || l.provider;
            return (
              <p key={`${l.provider}:${i}`}>
                <strong>{escapeControl(providerLabel)}</strong> · {escapeControl(l.verdict)} ({fmt(l.ms)} ms)
                {l.reason ? ` · ${escapeControl(l.reason)}` : ""}
              </p>
            );
          })}
        </details>
      )}
      {answers.length > 0 && (
        <details open>
          <summary>Referenced upstream answers ({fmt(answers.length)})</summary>
          {answers.map((ans) => (
            <div key={`${ans.source}:${ans.answer_id}`}>
              <small>
                {escapeControl(ans.source)} · {escapeControl(ans.answer_id)} ({fmt(decodedBytesSize(ans.wire))} bytes)
              </small>
              <DecodedDnsBlock decoded={ans.decoded} records={ans.records} flagged={flagged} />
            </div>
          ))}
        </details>
      )}
    </>
  );
}

function WireExamplesSection({ examples }: Readonly<{ examples: readonly WireExample[] }>) {
  const [decodeError, setDecodeError] = useState("");
  if (examples.length === 0) return null;

  function downloadFuzzCase(ex: WireExample, index: number) {
    if (!ex.wire) return;
    setDecodeError("");
    try {
      const raw = atob(ex.wire);
      const bytes = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
      saveBlob(new Blob([bytes], { type: "application/octet-stream" }), `picket-wire-mismatch-${index + 1}.bin`);
    } catch {
      setDecodeError("Could not decode stored base64 wire payload.");
    }
  }

  return (
    <Section title={`Wire mismatch examples (${fmt(examples.length)})`}>
      {decodeError && (
        <Note severity="warning" title="Wire download failed">
          <p>{decodeError}</p>
        </Note>
      )}
      {examples.map((ex, i) => (
        <div key={`${ex.kind}:${ex.at}:${i}`}>
          <FactList
            rows={[
              { label: "Kind", value: escapeControl(ex.kind) },
              { label: "Captured", value: timestamp(ex.at) },
              {
                label: "Wire payload",
                value: ex.wire ? `${fmt(decodedBytesSize(ex.wire))} bytes (base64 preserved)` : "Unavailable",
              },
            ]}
          />
          {ex.decoded != null && <code className="rule">{displayValue(ex.decoded)}</code>}
          {ex.wire && (
            <button type="button" className="text-link" onClick={() => downloadFuzzCase(ex, i)}>
              <Download size={14} /> Download wire bytes
            </button>
          )}
        </div>
      ))}
    </Section>
  );
}

function EvidenceBreakdownSection({
  counts,
  incomplete,
  flagged,
}: Readonly<{
  counts: EvidenceView["counts"];
  incomplete: boolean;
  flagged: ReadonlySet<string>;
}>) {
  const byName = Object.entries(counts.name ?? {}).sort((a, b) => b[1] - a[1]);
  const byClient = Object.entries(counts.client ?? {}).sort((a, b) => b[1] - a[1]);
  if (byName.length === 0 && byClient.length === 0 && !incomplete) return null;

  return (
    <Section title="Evidence breakdown">
      {incomplete && (
        <Note severity="warning" title="Breakdown incomplete">
          <p>More than 1,000 distinct clients or names matched this alert; counts beyond the cap are grouped.</p>
        </Note>
      )}
      {byName.length > 0 && (
        <FactList
          rows={byName.slice(0, 10).map(([name, n]) => ({
            label: displayText(name, flagged),
            value: fmt(n),
          }))}
        />
      )}
      {byClient.length > 0 && (
        <details>
          <summary>By client ({fmt(byClient.length)})</summary>
          <FactList
            rows={byClient.slice(0, 10).map(([clientKey, n]) => ({
              label: escapeControl(clientKey),
              value: fmt(n),
            }))}
          />
        </details>
      )}
    </Section>
  );
}

function useEvidenceCheckCatalog(activeProfileId: string | null, hasCopyLookups: boolean): LiveCheckCatalog {
  const edgesQuery = useEdges();
  const profilesQuery = useEntities("profiles");
  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");

  const activeProfile = activeProfileId
    ? profilesQuery.data?.find((p) => p.id === activeProfileId)
    : undefined;
  const needsZones = Boolean(activeProfile?.forward_zones?.length);
  const needsProviders = Boolean(activeProfile?.lookup_providers?.length || hasCopyLookups);

  const zonesQuery = useEntities("forward-zones", { enabled: needsZones });
  const groupsQuery = useEntities("upstream-groups", { enabled: needsZones });
  const providersQuery = useEntities("lookup-providers", { enabled: needsProviders });

  const refetchProfiles = profilesQuery.refetch;
  const refetchZones = zonesQuery.refetch;
  const refetchGroups = groupsQuery.refetch;
  const refetchProviders = providersQuery.refetch;

  return useMemo(
    () => ({
      edges: edgesQuery.data ?? [],
      profiles: profilesQuery.data ?? [],
      profilesPending: profilesQuery.isPending,
      profilesError: profilesQuery.error,
      retryProfiles: () => void refetchProfiles(),
      bundles: bundlesQuery.data ?? [],
      feeds: feedsQuery.data ?? [],
      zones: zonesQuery.data ?? [],
      zonesPending: needsZones && zonesQuery.isPending,
      zonesError: needsZones ? zonesQuery.error : null,
      groups: groupsQuery.data ?? [],
      providers: providersQuery.data ?? [],
      providersPending: needsProviders && providersQuery.isPending,
      providersError: needsProviders ? providersQuery.error : null,
      retryPrereqs: () => {
        if (zonesQuery.error) void refetchZones();
        if (groupsQuery.error) void refetchGroups();
        if (providersQuery.error) void refetchProviders();
      },
    }),
    [
      edgesQuery.data,
      profilesQuery.data,
      profilesQuery.isPending,
      profilesQuery.error,
      refetchProfiles,
      bundlesQuery.data,
      feedsQuery.data,
      zonesQuery.data,
      zonesQuery.isPending,
      zonesQuery.error,
      needsZones,
      refetchZones,
      groupsQuery.data,
      groupsQuery.error,
      refetchGroups,
      providersQuery.data,
      providersQuery.isPending,
      providersQuery.error,
      needsProviders,
      refetchProviders,
    ],
  );
}

export function LiveAlertEvidence({
  alert,
  keepsEvidence,
  flagged,
  selectedRecordId,
  onSelectRecord,
  go,
}: Readonly<{
  alert: Alert;
  keepsEvidence: boolean | undefined;
  flagged: ReadonlySet<string>;
  selectedRecordId: string | null;
  onSelectRecord: (recordId: string | null) => void;
  go: Go;
}>) {
  const qc = useQueryClient();
  const [deleted, setDeleted] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  const [dismissedDefault, setDismissedDefault] = useState(false);

  const fetchPage = useCallback(
    (cursor: string | undefined, signal: AbortSignal) =>
      unwrap(
        client.GET("/api/ui/v1/alerts/{id}/evidence", {
          params: { path: { id: alert.id }, query: { ...(cursor ? { cursor } : {}), limit: 50 } },
          signal,
        }),
      ),
    [alert.id],
  );

  // Use usePagedList so concurrent inserts only fetch the newest page and join via withNewest,
  // avoiding N-page refetch storms while preserving older loaded pages.
  const evidenceQuery = usePagedList<EvidenceView>({
    queryKey: qk.alertEvidence(alert.id),
    fetchPage,
    rowKey: (row) => row.id,
  });

  const pages = useMemo(() => evidenceQuery.data?.pages ?? [], [evidenceQuery.data?.pages]);
  const firstPage = pages[0];
  const items: EvidenceRecord[] = useMemo(() => pages.flatMap((p) => p.items), [pages]);
  const answers: EvidenceAnswer[] = useMemo(() => {
    const seen = new Set<string>();
    const out: EvidenceAnswer[] = [];
    for (const p of pages) {
      for (const a of p.answers) {
        const key = `${a.source}:${a.answer_id}`;
        if (!seen.has(key)) {
          seen.add(key);
          out.push(a);
        }
      }
    }
    return out;
  }, [pages]);
  const retainedTotal = firstPage?.total ?? 0;
  const examples = firstPage?.examples ?? [];
  const rule = firstPage?.rule ?? null;
  const unreferencedAnswers = useMemo(() => {
    const refIds = new Set(items.map((it) => it.answer_id).filter((id): id is string => Boolean(id)));
    return answers.filter((a) => a.source !== "log" || !refIds.has(a.answer_id));
  }, [items, answers]);

  const activeRecordId = selectedRecordId ?? (!dismissedDefault ? (items[0]?.id ?? null) : null);
  const activeCopyIndex = activeRecordId ? items.findIndex((it) => it.id === activeRecordId) : -1;
  const activeLoadedItem = activeCopyIndex >= 0 ? items[activeCopyIndex] : undefined;
  const loadedCopy: EvidenceCopy | undefined = useMemo(() => {
    if (!activeLoadedItem) return undefined;
    const refAnswers = activeLoadedItem.answer_id
      ? answers.filter((a) => a.source === "log" && a.answer_id === activeLoadedItem.answer_id)
      : [];
    return { item: activeLoadedItem, answers: refAnswers };
  }, [activeLoadedItem, answers]);

  useUiEvent((ev) => {
    if (ev.type === "resync") {
      invalidateFresh(qc, { queryKey: qk.alertEvidence(alert.id), exact: true });
      if (activeRecordId) {
        invalidateFresh(qc, { queryKey: qk.alertEvidenceCopy(alert.id, activeRecordId), exact: true });
      }
      return;
    }
    if (ev.type !== "alert") return;
    const { alerts, truncated } = alertsOf(ev.data);
    const mine = alerts.find((item) => item.id === alert.id);
    if (mine?.deleted) {
      setDeleted(true);
      invalidateFresh(qc, { queryKey: qk.alert(alert.id), exact: true });
      return;
    }
    if (truncated || mine) {
      refreshPagedLists(qc, { queryKey: qk.alertEvidence(alert.id), exact: true });
      if (activeRecordId) {
        invalidateFresh(qc, { queryKey: qk.alertEvidenceCopy(alert.id, activeRecordId), exact: true });
      }
    }
  });

  function selectCopy(recordId: string) {
    setDismissedDefault(false);
    onSelectRecord(recordId);
  }

  function closeCopy() {
    setDismissedDefault(true);
    onSelectRecord(null);
  }

  function selectAdjacent(delta: -1 | 1) {
    if (activeCopyIndex < 0) return;
    const next = items[activeCopyIndex + delta];
    if (next) selectCopy(next.id);
  }

  async function handleExportSnapshot() {
    setExportError("");
    setExporting(true);
    try {
      // Always export the server's atomic point-in-time snapshot; never synthesize partial loaded pages.
      await download(`/alerts/${alert.id}/evidence/export`, undefined, `picket-alert-${alert.id}-evidence.json`);
    } catch (e) {
      setExportError(errorMessage(e));
    } finally {
      setExporting(false);
    }
  }

  if (deleted) {
    return (
      <Note severity="warning" title="Alert deleted">
        <p>This alert and its retained evidence were deleted on Core.</p>
      </Note>
    );
  }

  if (evidenceQuery.isFetching && !firstPage) {
    return <p>Loading alert evidence…</p>;
  }

  if (evidenceQuery.error && !firstPage) {
    return (
      <Note severity="critical" title="Could not load alert evidence">
        <p>{errorMessage(evidenceQuery.error)}</p>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" onClick={() => void evidenceQuery.refetch()}>
            Retry
          </button>
        </div>
      </Note>
    );
  }

  const hasAnyEvidence = retainedTotal > 0 || items.length > 0 || answers.length > 0 || examples.length > 0;
  const showNoCopyCheckNotice =
    items.length === 0 && !activeRecordId && alert.kind !== "wire_mismatch" && keepsEvidence !== false;

  return (
    <>
      {evidenceQuery.error && firstPage && (
        <div role="alert">
          <Note
            severity="warning"
            title="Could not refresh or load more evidence"
            action={
              <button
                type="button"
                className="text-link"
                disabled={evidenceQuery.isFetching}
                onClick={() => {
                  if (evidenceQuery.isFetchNextPageError) {
                    void evidenceQuery.fetchNextPage();
                  } else {
                    void evidenceQuery.refetch();
                  }
                }}
              >
                Retry
              </button>
            }
          >
            <p>{errorMessage(evidenceQuery.error)}</p>
          </Note>
        </div>
      )}

      <Section title="Evidence summary">
        <FactList
          rows={[
            { label: "Total occurrences", value: fmt(alert.count) },
            { label: "Retained copies", value: fmt(retainedTotal) },
            { label: "Loaded copies", value: `${fmt(items.length)} of ${fmt(retainedTotal)}` },
            ...(answers.length > 0 ? [{ label: "Preserved upstream answers", value: fmt(answers.length) }] : []),
          ]}
        />
        {alert.count > retainedTotal && (
          <p>
            Total occurrences ({fmt(alert.count)}) is tracked separately from retained evidence copies (
            {fmt(retainedTotal)}).
          </p>
        )}
        {!hasAnyEvidence && (
          <p>
            {keepsEvidence === false
              ? "This alert kind does not retain query evidence copies."
              : "No evidence copies are retained for this alert."}
          </p>
        )}
        {showNoCopyCheckNotice && (
          <Note title="Current feed check unavailable">
            <p>No retained query copy is available to check against current feeds for this alert.</p>
          </Note>
        )}
      </Section>

      {exportError && (
        <div role="alert">
          <Note severity="warning" title="Could not export evidence snapshot">
            <p>{exportError}</p>
          </Note>
        </div>
      )}

      <QuickActions>
        <ActionHint hint="Download a consistent Core snapshot of all retained evidence pages and preserved DNS wire bytes as JSON.">
          <button
            type="button"
            className="action secondary"
            disabled={exporting}
            onClick={() => void handleExportSnapshot()}
          >
            <Download /> {exporting ? "Exporting…" : "Export evidence"}
          </button>
        </ActionHint>
      </QuickActions>

      {activeRecordId && (
        <SelectedEvidenceCopy
          alert={alert}
          recordId={activeRecordId}
          loadedCopy={loadedCopy}
          copyIndex={activeCopyIndex}
          loadedCount={items.length}
          onSelectAdjacent={selectAdjacent}
          flagged={flagged}
          go={go}
          onClose={closeCopy}
        />
      )}

      {items.length > 0 && (
        <Section title={`Retained copies (loaded ${fmt(items.length)} of ${fmt(retainedTotal)})`}>
          <div className="check-history">
            <ol>
              {items.map((item) => {
                const isSelected = item.id === activeRecordId;
                return (
                  <li key={item.id} className="row">
                    <div>
                      <button
                        type="button"
                        className="text-link"
                        aria-current={isSelected ? "true" : undefined}
                        onClick={() => selectCopy(item.id)}
                      >
                        <FileText size={14} /> {displayText(item.qname, flagged)}
                      </button>{" "}
                      <State tone={decisionTone(item.decision)}>
                        {names[item.decision] ?? escapeControl(item.decision)}
                      </State>
                      <small>
                        {" "}
                        · {escapeControl(item.qtype)} · {escapeControl(item.device || item.source_addr)}
                        {item.profile ? ` · ${escapeControl(item.profile)}` : ""}
                        {item.response ? " · DNS wire preserved" : ""}
                      </small>
                    </div>
                    <span>{relativeTime(item.ts)}</span>
                  </li>
                );
              })}
            </ol>
          </div>
          {evidenceQuery.hasNextPage && (
            <div className="live-banner-actions">
              <button
                type="button"
                className="action secondary"
                disabled={evidenceQuery.isFetching}
                onClick={() => void evidenceQuery.fetchNextPage()}
              >
                {evidenceQuery.isFetching ? "Loading…" : "Load more copies"}
              </button>
            </div>
          )}
        </Section>
      )}

      {unreferencedAnswers.length > 0 && (
        <Section title={`Validation and cross-check answers (${fmt(unreferencedAnswers.length)})`}>
          {unreferencedAnswers.map((ans) => (
            <div key={`${ans.source}:${ans.answer_id}`}>
              <small>
                {escapeControl(ans.source)} · {escapeControl(ans.answer_id)} ({fmt(decodedBytesSize(ans.wire))} bytes)
              </small>
              <DecodedDnsBlock decoded={ans.decoded} records={ans.records} flagged={flagged} />
            </div>
          ))}
        </Section>
      )}

      <WireExamplesSection examples={examples} />

      {firstPage && (
        <EvidenceBreakdownSection
          counts={firstPage.counts}
          incomplete={firstPage.incomplete}
          flagged={flagged}
        />
      )}

      {rule && <CaptureRuleSection rule={rule} />}
    </>
  );
}
