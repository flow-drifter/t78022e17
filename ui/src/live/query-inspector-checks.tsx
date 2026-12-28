import { useMemo, useState } from "react";
import { SearchCheck } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useUiEvent } from "@/api/events";
import type {
  BundleDef,
  FeedDef,
  ForwardZoneDef,
  LogDetail,
  LookupProviderDef,
  ProfileDef,
  UpstreamGroupDef,
} from "@/api/types";
import { validateRecordedName } from "@/features/check/preview";
import { asReason } from "@/features/queries/reason";
import { assignmentReason } from "@/features/unifi/reasons";
import { displayText } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { ActionHint, Note, Section, State } from "../../console/primitives";
import {
  asResponseStage,
  checkProfileName,
  prerequisiteError,
  ProfileBundleStepList,
  profileCheckEventAffectsScope,
  profileCheckScope,
  profileCheckSnapshot,
  responseCheckSkipReason,
  stageQtype,
  stageValueType,
  useAsyncCheckRunner,
  validateStageValue,
  type ProfileCheckResult,
  type ResponseStage,
} from "./profile-check";

interface QueryAnswerTarget {
  stage: ResponseStage;
  value: string;
  qtype: string;
}

interface QueryProfileCheckOutcome extends ProfileCheckResult {
  snapshot: string;
  answerTargets: readonly QueryAnswerTarget[];
  answersSkippedReason: string | null;
}

export interface QueryCheckCatalog {
  profiles: readonly ProfileDef[] | undefined;
  profilesPending: boolean;
  profilesError: unknown;
  retryProfiles: () => void;
  bundles: readonly BundleDef[] | undefined;
  bundlesPending: boolean;
  bundlesError: unknown;
  feeds: readonly FeedDef[] | undefined;
  feedsPending: boolean;
  feedsError: unknown;
  zones: readonly ForwardZoneDef[] | undefined;
  zonesPending: boolean;
  zonesError: unknown;
  groups: readonly UpstreamGroupDef[] | undefined;
  providers: readonly LookupProviderDef[] | undefined;
  providersPending: boolean;
  providersError: unknown;
  retryPrereqs: () => void;
}

type CheckAvailability =
  | { available: true; qname: string; profile: ProfileDef }
  | { available: false; severity: "info" | "warning"; reason: string; retry?: () => void; loading?: boolean };

function stageNoun(target: QueryAnswerTarget): string {
  if (target.stage === "cname") return "CNAME target";
  if (target.stage === "answer_ip") return "answer IP";
  if (target.stage === "svcb_hint") return "SVCB/HTTPS address hint";
  return "SVCB/HTTPS target";
}

function pushUniqueTarget(
  out: QueryAnswerTarget[],
  seen: Set<string>,
  stage: ResponseStage,
  raw: string,
  detail: LogDetail,
) {
  const normalized = validateStageValue(stage, raw);
  if (!normalized) return;
  const key = `${stage}:${normalized.toLowerCase()}`;
  if (seen.has(key)) return;
  seen.add(key);
  const recorded = stage === "answer_ip" ? recordedAddressType(detail, normalized) : undefined;
  out.push({ stage, value: normalized, qtype: stageQtype(stage, normalized, recorded ?? detail.qtype) });
}

/**
 * The type of the retained answer's record that holds `address`, as the log writes it: an IPv4-mapped
 * AAAA address in dotted form. Only another question than A or AAAA (`ANY`) needs it.
 */
function recordedAddressType(detail: LogDetail, address: string): string | undefined {
  const message = detail.answer?.decoded ?? detail.response.decoded;
  return message?.answer.find(
    (r) => (r.type === "A" && r.data === address) || (r.type === "AAAA" && r.data === `::ffff:${address}`),
  )?.type;
}

function collectQueryAnswerTargets(detail: LogDetail): QueryAnswerTarget[] {
  const out: QueryAnswerTarget[] = [];
  const seen = new Set<string>();
  const upperQtype = detail.qtype.trim().toUpperCase();
  // An HTTPS/SVCB answer's addresses are its hints.
  const addressStage = upperQtype === "HTTPS" || upperQtype === "SVCB" ? "svcb_hint" : "answer_ip";
  const parsedReason = asReason(detail.reason);
  const reasonStage = asResponseStage(parsedReason?.stage);
  if (reasonStage && parsedReason?.value) {
    pushUniqueTarget(out, seen, reasonStage, parsedReason.value, detail);
  }
  for (const cname of detail.cname) {
    pushUniqueTarget(out, seen, "cname", cname, detail);
  }
  for (const ans of detail.answers) {
    pushUniqueTarget(out, seen, addressStage, ans, detail);
  }
  for (const target of detail.targets) {
    pushUniqueTarget(out, seen, "svcb", target, detail);
  }
  return out;
}

function incompleteContextWarnings(detail: LogDetail): string[] {
  const notes: string[] = [];
  if (detail.incomplete || detail.answer_missing || detail.truncated) {
    notes.push(
      "Only partial or preview response data was retained for this query; current response-stage checks cannot inspect omitted records.",
    );
  }
  if (!detail.device && !detail.source_addr) {
    notes.push("Client identity was not retained on this query; client-scoped rules cannot be verified.");
  }
  return notes;
}

function resolveCatalogReadError(catalog: QueryCheckCatalog): { reason: string; retry: () => void } | null {
  if (!catalog.profiles && catalog.profilesError) {
    return {
      reason: `Could not load current profiles: ${errorMessage(catalog.profilesError)}`,
      retry: catalog.retryProfiles,
    };
  }
  if (!catalog.bundles && catalog.bundlesError) {
    return {
      reason: `Could not load current bundles: ${errorMessage(catalog.bundlesError)}`,
      retry: catalog.retryPrereqs,
    };
  }
  if (!catalog.feeds && catalog.feedsError) {
    return {
      reason: `Could not load current feeds: ${errorMessage(catalog.feedsError)}`,
      retry: catalog.retryPrereqs,
    };
  }
  return null;
}

function backgroundRefreshError(catalog: QueryCheckCatalog): { reason: string; retry: () => void } | null {
  if (catalog.profilesError) {
    return {
      reason: `Could not refresh profiles: ${errorMessage(catalog.profilesError)}`,
      retry: catalog.retryProfiles,
    };
  }
  const err = catalog.bundlesError || catalog.feedsError || catalog.zonesError || catalog.providersError;
  if (err) {
    return {
      reason: `Could not refresh current list metadata: ${errorMessage(err)}`,
      retry: catalog.retryPrereqs,
    };
  }
  return null;
}

function resolveCatalogAvailability(
  profileId: string,
  normalizedQname: string,
  catalog: QueryCheckCatalog,
): CheckAvailability {
  const loadErr = resolveCatalogReadError(catalog);
  if (loadErr) return { available: false, severity: "warning", ...loadErr };
  if (
    (!catalog.profiles && catalog.profilesPending) ||
    (!catalog.bundles && catalog.bundlesPending) ||
    (!catalog.feeds && catalog.feedsPending)
  ) {
    return { available: false, severity: "info", reason: "Loading current profile configuration from Core…", loading: true };
  }
  const profile = (catalog.profiles ?? []).find((p) => p.id === profileId);
  if (!profile) {
    return {
      available: false,
      severity: "warning",
      reason: `Profile ${escapeControl(profileId)} no longer exists on Core. Current profile lists cannot be checked for a removed profile.`,
    };
  }
  const missingZonesErr = !catalog.zones ? catalog.zonesError : null;
  const missingProvidersErr = !catalog.providers ? catalog.providersError : null;
  const prereq = prerequisiteError({
    profile,
    zonesPending: !catalog.zones && catalog.zonesPending,
    zonesError: missingZonesErr,
    providersPending: !catalog.providers && catalog.providersPending,
    providersError: missingProvidersErr,
  });
  if (prereq) {
    const isErr = Boolean(missingZonesErr || missingProvidersErr);
    return {
      available: false,
      severity: isErr ? "warning" : "info",
      reason: prereq,
      retry: isErr ? catalog.retryPrereqs : undefined,
      loading: !isErr && ((!catalog.zones && catalog.zonesPending) || (!catalog.providers && catalog.providersPending)),
    };
  }
  return { available: true, qname: normalizedQname, profile };
}

function resolveCheckAvailability(detail: LogDetail, catalog: QueryCheckCatalog): CheckAvailability {
  const rawName = detail.qname.trim();
  if (!rawName) {
    return {
      available: false,
      severity: "info",
      reason: "This query record does not retain a domain name to check.",
    };
  }
  const normalizedQname = validateRecordedName(rawName);
  if (!normalizedQname) {
    return {
      available: false,
      severity: "warning",
      reason: `The recorded name (${escapeControl(rawName)}) cannot be checked against current profile lists.`,
    };
  }
  const profileId = detail.profile?.trim() || null;
  if (!profileId) {
    const reason = detail.refusal
      ? `No profile was applied to this query (${escapeControl(assignmentReason(detail.refusal))}), so current profile lists cannot be checked.`
      : "No profile was recorded for this query, so current profile lists cannot be checked.";
    return { available: false, severity: "info", reason };
  }
  return resolveCatalogAvailability(profileId, normalizedQname, catalog);
}

async function runQueryProfileCheck(params: {
  detail: LogDetail;
  qname: string;
  profile: ProfileDef;
  answerTargets: readonly QueryAnswerTarget[];
  catalog: QueryCheckCatalog;
  snapshot: string;
  signal: AbortSignal;
}): Promise<QueryProfileCheckOutcome> {
  const { detail, qname, profile, answerTargets, catalog, snapshot, signal } = params;
  const result = await checkProfileName({
    profile: profile.id ?? "",
    name: qname,
    qtype: detail.qtype.trim() || "A",
    client: detail.device?.trim(),
    source_addr: detail.source_addr.trim(),
    answers: answerTargets.map((t) => ({ value: t.value, value_type: stageValueType(t.stage), qtype: t.qtype })),
    names: {
      zones: catalog.zones ?? [],
      groups: catalog.groups ?? [],
      bundles: catalog.bundles ?? [],
      feeds: catalog.feeds ?? [],
      providers: catalog.providers ?? [],
    },
    signal,
  });
  const skipped = answerTargets.length > 0 && !result.check.checks_answer;
  return {
    ...result,
    snapshot,
    answerTargets,
    answersSkippedReason: skipped ? responseCheckSkipReason(profile, result.check.decision.kind) : null,
  };
}

function collectIncompleteWarnings(outcome: QueryProfileCheckOutcome): string[] {
  const warnings: string[] = [];
  const missing = outcome.check.steps.filter((s) => s.step !== "lookup" && s.reason === "missing").map((s) => s.id);
  if (missing.length > 0) {
    warnings.push(`Profile references missing bundle(s): ${missing.map((id) => escapeControl(id)).join(", ")}.`);
  }
  const failedBundles = new Set<string>(outcome.check.unread);
  for (const entry of outcome.answers) {
    // A bundle that comes after the deciding one has no part in the result, read or not.
    for (const step of entry.check.steps) if (step.result === "unknown") failedBundles.add(step.id);
  }
  if (failedBundles.size > 0) {
    warnings.push(
      `Check incomplete: could not evaluate ${Array.from(failedBundles).map((id) => escapeControl(id)).join(", ")}. Result cannot be treated as clean.`,
    );
  }
  return warnings;
}

function QueryProfileCheckResultView({
  outcome,
  bundles,
  feeds,
  flagged,
  contextWarnings,
}: Readonly<{
  outcome: QueryProfileCheckOutcome;
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  flagged: ReadonlySet<string>;
  contextWarnings: readonly string[];
}>) {
  const incompleteWarnings = collectIncompleteWarnings(outcome);
  const queryIncomplete = outcome.check.decision.kind === "unknown";

  return (
    <>
      {incompleteWarnings.map((msg) => (
        <Note key={msg} severity="warning" title="Incomplete current-profile check">
          <p>{msg}</p>
        </Note>
      ))}
      {contextWarnings.map((msg) => (
        <Note key={msg} severity="warning" title="Recorded context incomplete">
          <p>{msg}</p>
        </Note>
      ))}
      <output className="check-result">
        <State tone={outcome.formatted.tone}>{outcome.formatted.label}</State>{" "}
        {outcome.formatted.reason}
        {outcome.formatted.notes.map((note) => (
          <p key={note}>{note}</p>
        ))}
      </output>
      <ProfileBundleStepList
        check={outcome.check}
        bundles={bundles}
        feeds={feeds}
        emptyMessage={
          !queryIncomplete && outcome.check.decision.kind === "none"
            ? "No allow, block, or trial bundles are assigned to this profile."
            : undefined
        }
      />
      {outcome.answersSkippedReason && (
        <p>
          Recorded response targets ({outcome.answerTargets.map((t) => displayText(t.value, flagged)).join(", ")}):{" "}
          {outcome.answersSkippedReason}
        </p>
      )}
      {outcome.answers.map(({ check, formatted }, i) => {
        const target = outcome.answerTargets[i];
        return target && (
        <div key={`${target.stage}:${target.value}`}>
          <h4>
            Response check · {stageNoun(target)} {displayText(target.value, flagged)} ({escapeControl(check.qtype)})
          </h4>
          <output className="check-result">
            <State tone={formatted.tone}>{formatted.label}</State> {formatted.reason}
            {formatted.notes.map((note) => (
              <p key={note}>{note}</p>
            ))}
          </output>
          <ProfileBundleStepList
            check={check}
            bundles={bundles}
            feeds={feeds}
          />
        </div>
        );
      })}
    </>
  );
}

function AvailableQueryProfileCheck({
  detail,
  qname,
  profile,
  catalog,
  flagged,
}: Readonly<{
  detail: LogDetail;
  qname: string;
  profile: ProfileDef;
  catalog: QueryCheckCatalog;
  flagged: ReadonlySet<string>;
}>) {
  const [open, setOpen] = useState(false);
  const [listRevision, setListRevision] = useState(0);
  const runner = useAsyncCheckRunner<QueryProfileCheckOutcome>();

  const answerTargets = useMemo(() => collectQueryAnswerTargets(detail), [detail]);
  const contextWarnings = useMemo(() => incompleteContextWarnings(detail), [detail]);
  const bundles = useMemo(() => catalog.bundles ?? [], [catalog.bundles]);
  const feeds = useMemo(() => catalog.feeds ?? [], [catalog.feeds]);
  const zones = useMemo(() => catalog.zones ?? [], [catalog.zones]);
  const groups = useMemo(() => catalog.groups ?? [], [catalog.groups]);
  const providers = useMemo(() => catalog.providers ?? [], [catalog.providers]);
  const scope = useMemo(
    () => profileCheckScope(profile, zones, bundles, providers),
    [profile, zones, bundles, providers],
  );

  useUiEvent((ev) => {
    if (profileCheckEventAffectsScope(ev, scope, { bundlesUnavailable: Boolean(catalog.bundlesError) })) {
      setListRevision((n) => n + 1);
    }
  });

  const currentSnapshot = useMemo(
    () =>
      JSON.stringify({
        record: detail.id,
        qname,
        qtype: detail.qtype,
        client: detail.device ?? null,
        sourceAddr: detail.source_addr,
        tags: detail.ctag ?? null,
        answerTargets,
        listRevision,
        profile: profileCheckSnapshot(profile, zones, groups, providers, { bundles, feeds }),
      }),
    [
      detail.id,
      detail.qtype,
      detail.device,
      detail.source_addr,
      detail.ctag,
      qname,
      answerTargets,
      listRevision,
      profile,
      zones,
      groups,
      providers,
      bundles,
      feeds,
    ],
  );

  function executeCheck() {
    setOpen(true);
    void runner.run((signal) =>
      runQueryProfileCheck({
        detail,
        qname,
        profile,
        answerTargets,
        catalog,
        snapshot: currentSnapshot,
        signal,
      }),
    );
  }

  function handleHide() {
    runner.reset();
    setOpen(false);
  }

  const profileLabel = escapeControl(profile.name || profile.id || detail.profile || "");
  const outcome = runner.data;
  const isStale = Boolean(outcome && outcome.snapshot !== currentSnapshot);
  const refreshErr = backgroundRefreshError(catalog);

  return (
    <Section
      title="Current profile lists"
      action={
        open ? (
          <button type="button" className="text-link" onClick={handleHide}>
            Hide
          </button>
        ) : undefined
      }
    >
      <div className="live-banner-actions">
        <ActionHint hint="Check how this profile's current forward zones, allow lists, block lists, and trial bundles would decide this query now. The recorded decision stays unchanged.">
          <button type="button" className="action secondary" disabled={runner.busy} onClick={executeCheck}>
            <SearchCheck size={15} /> {runner.busy ? "Checking current profile lists…" : "Check current profile lists"}
          </button>
        </ActionHint>
      </div>
      {open && (
        <>
          <p>
            Evaluated against current lists for profile <strong>{profileLabel}</strong> (
            {displayText(qname, flagged)} · {escapeControl(detail.qtype)}). The recorded decision stays unchanged.
          </p>
          {refreshErr && (
            <Note
              severity="warning"
              title="Showing cached list metadata"
              action={
                <button type="button" className="text-link" onClick={refreshErr.retry}>
                  Retry
                </button>
              }
            >
              <p>{refreshErr.reason}</p>
            </Note>
          )}
          {runner.busy && <p>Checking current profile lists for {profileLabel}…</p>}
          {runner.error && (
            <Note severity="warning" title="Could not check current profile lists">
              <p>{runner.error}</p>
            </Note>
          )}
          {isStale && (
            <Note severity="warning" title="Profile or list contents changed since this check">
              <p>
                This profile&apos;s configuration or underlying feed/bundle contents changed after the check ran. Run
                Check current profile lists again to refresh.
              </p>
            </Note>
          )}
          {outcome && (
            <QueryProfileCheckResultView
              outcome={outcome}
              bundles={bundles}
              feeds={feeds}
              flagged={flagged}
              contextWarnings={contextWarnings}
            />
          )}
        </>
      )}
    </Section>
  );
}

export function QueryCurrentProfileCheck({
  detail,
  catalog,
  flagged,
}: Readonly<{
  detail: LogDetail;
  catalog: QueryCheckCatalog;
  flagged: ReadonlySet<string>;
}>) {
  const availability = resolveCheckAvailability(detail, catalog);
  if (!availability.available && availability.loading) {
    return (
      <Section title="Current profile lists">
        <output className="sr">{availability.reason}</output>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" disabled>
            <SearchCheck size={15} /> Check current profile lists
          </button>
        </div>
      </Section>
    );
  }
  if (!availability.available) {
    return (
      <Section title="Current profile lists">
        <Note
          severity={availability.severity === "warning" ? "warning" : undefined}
          title="Current profile check unavailable"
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
    <AvailableQueryProfileCheck
      key={`${detail.id}:${availability.profile.id ?? ""}`}
      detail={detail}
      qname={availability.qname}
      profile={availability.profile}
      catalog={catalog}
      flagged={flagged}
    />
  );
}
