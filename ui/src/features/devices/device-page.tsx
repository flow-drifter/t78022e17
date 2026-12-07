import { QueryPreview, QueryPreviewTrigger } from "@/features/preview/query-preview";
import * as React from "react";
import { Link, useParams } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { UserPlusIcon } from "lucide-react";
import { Field } from "@/components/patterns/field";
import { ImpactNote } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { IdSelect } from "@/components/patterns/select";
import { LoadingState, RefetchError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { ModeBadge } from "@/components/patterns/status";
import { Button } from "@/components/ui/button";
import { listEntities, type SaveFlags } from "@/api/entities";
import { ApiError } from "@/api/errors";
import { useEntities, useModifyEntity, useSettings } from "@/api/queries";
import { client, unwrap } from "@/api/http";
import type { ClientDef, ProfileDef, SeenDevice } from "@/api/types";
import { formatNumber, formatRelative, formatSeconds } from "@/lib/format";
import { formatIp, parseIp, parseIpExact } from "@/lib/net";
import { LOOKUP_TIMING, PROFILE_REASON, QUERY_LOG, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import type { components } from "@/api/schema";
import { startFollow } from "@/features/rollout/follow";
import { ConfigRollout, configBaseline, useEdgeStatuses } from "@/features/rollout/rollout";
import { Activity } from "./activity";
import { isDeviceListPartial, useSeenDevices } from "./devices-page";
import { DeviceMacs, MacBadges, deviceLabel, normalizeMac, normalizeMacKey } from "./mac";
import {
  CompiledAdmissions,
  compileClients,
  computeProtectionVariation,
  deviceEvalSlots,
  deviceMac,
  evaluateAt,
  evaluateEntryChangeWithSubject,
  lastIpOf,
  mayCarryUnconfiguredMac,
  namingForCompiled,
  outcomeChanged,
  protectionOf,
  rangeMatchesForIp,
  resolveDeviceIdentityNaming,
  retainedLoggedClient,
  type ConfiguredSlotInputs,
  type DeviceIdentityNaming,
  type Protection,
  type ProtectionVariation,
  type SelectionOutcome,
} from "./protection";

/**
 * What a profile does, in the terms an operator chose it for. `device`: the device whose page
 * shows it, carried into a trial's link so the trial's page can mark that device and say that a
 * trial covers the whole profile.
 */
export function ProfileSummary({ profile, device }: { profile: ProfileDef; device?: string }) {
  const lookups = profile.lookup_providers ?? [];
  return (
    <div className="space-y-2" data-slot="profile-summary">
      <PairBadges label="What this profile does">
        {(profile.block ?? []).map((b) => (
          <PairBadge key={`b-${b}`} k="Blocks" to="/bundles/$bundleId" params={{ bundleId: b }} mono>
            {b}
          </PairBadge>
        ))}
        {(profile.allow ?? []).map((b) => (
          <PairBadge key={`a-${b}`} k="Allows" to="/bundles/$bundleId" params={{ bundleId: b }} mono>
            {b}
          </PairBadge>
        ))}
        {lookups.map((l) => (
          <PairBadge key={`l-${l.provider}`} k={`Lookup ${label(LOOKUP_TIMING, l.timing).toLowerCase()}`} to="/lookup-providers/$providerId" params={{ providerId: l.provider ?? "" }} mono>
            {l.provider}
          </PairBadge>
        ))}
        <PairBadge k="Query log">{label(QUERY_LOG, profile.query_log ?? "all")}</PairBadge>
        <PairBadge k="Temporary allows">{profile.temporary_allows?.self_service ? "Self-service" : "Off"}</PairBadge>
      </PairBadges>
      {(profile.block ?? []).length === 0 && lookups.every((l) => l.timing !== "before_answer") && (
        <p className="text-small text-attention-foreground">This profile has no block bundle and no lookup that runs before answering, so it blocks nothing.</p>
      )}
      {(profile.trial_bundles ?? []).length > 0 && (
        <PairBadges label="On trial">
          <ModeBadge mode="observing" />
          {(profile.trial_bundles ?? []).map((b) => (
            <PairBadge key={`t-${b}`} k="Trial" to="/profiles/$profileId/trials/$bundleId" params={{ profileId: profile.id ?? "", bundleId: b }} search={device ? { device } : undefined} mono>
              {b}
            </PairBadge>
          ))}
        </PairBadges>
      )}
    </div>
  );
}

function ProfileLink({ id }: { id: string }) {
  return (
    <Link to="/profiles/$profileId" params={{ profileId: id }} className="font-semibold underline underline-offset-2">
      <SafeText mono>{id}</SafeText>
    </Link>
  );
}

function ClientLink({ name }: { name: string }) {
  return (
    <Link to="/clients/$clientName" params={{ clientName: name }} className="font-semibold underline underline-offset-2">
      <SafeText>{name}</SafeText>
    </Link>
  );
}

const MATCHED_BY = { mac: "which lists its MAC address", source_range: "whose source range contains its address" } as const;

function formatIdentityLabels(labels: readonly string[]): string {
  const shown = labels.slice(0, 3);
  const hidden = labels.length - shown.length;
  return hidden > 0 ? `${shown.join(", ")} and ${hidden} more` : shown.join(", ");
}

function variationAxisPhrase(by: "mac" | "address" | "mac_and_address"): string {
  if (by === "mac") return "MAC address";
  if (by === "address") return "source address";
  return "MAC and source address";
}

function IdentityClientEntry({
  naming,
  loading,
  error,
}: {
  naming: DeviceIdentityNaming | null;
  loading: boolean;
  error: boolean;
}) {
  if (error) return <>Could not be read</>;
  if (loading || !naming) return <>Reading…</>;
  if (naming.kind === "none") return <>None</>;
  if (naming.kind === "single") return <ClientLink name={naming.entry.name ?? ""} />;
  return (
    <span>
      {`Depends on ${variationAxisPhrase(naming.by)}: `}
      {naming.entries.map((item, idx) => (
        <React.Fragment key={item.entry ? `c:${item.entry.name ?? idx}` : "none"}>
          {idx > 0 && "; "}
          {item.entry ? <ClientLink name={item.entry.name ?? ""} /> : "none"} (
          <SafeText mono>{formatIdentityLabels(item.labels)}</SafeText>)
        </React.Fragment>
      ))}
    </span>
  );
}

function describeVariationSlotOutcome(o: SelectionOutcome): React.ReactNode {
  if (o.source === "client" && o.profileId) {
    return (
      <>
        profile <ProfileLink id={o.profileId} />
        {o.profileClient && (
          <>
            {" "}(from <ClientLink name={o.profileClient.entry.name ?? ""} />)
          </>
        )}
      </>
    );
  }
  if (o.source === "default" && o.profileId) {
    return (
      <>
        the default profile (<ProfileLink id={o.profileId} />)
      </>
    );
  }
  if (o.source === "unknown") {
    if (o.unknownCause === "profiles") return <>not known yet (profiles unread)</>;
    if (o.unknownCause === "networks") return <>not known yet (networks unread)</>;
    if (o.unknownCause === "address") return <>depends on source address</>;
    if (o.unknownCause === "mac") return <>depends on MAC address</>;
    return <>not known yet</>;
  }
  return <>no profile (refused)</>;
}

function DescribeVariationClause({ variation }: { variation: ProtectionVariation }) {
  const groups = new Map<string, { key: string; outcome: SelectionOutcome; labels: string[] }>();
  for (const item of variation.outcomes) {
    const k = `${item.outcome.source}\0${item.outcome.profileId ?? ""}\0${item.outcome.profileClient?.entry.name ?? ""}\0${item.outcome.unknownCause ?? ""}\0${item.outcome.unknownProfile ?? ""}`;
    const existing = groups.get(k);
    const lbl = item.label ?? "default";
    if (existing) existing.labels.push(lbl);
    else groups.set(k, { key: k, outcome: item.outcome, labels: [lbl] });
  }
  const list = [...groups.values()];
  return (
    <>
      {list.map((g, idx) => (
        <React.Fragment key={g.key}>
          {idx > 0 && "; "}
          <SafeText mono>{formatIdentityLabels(g.labels)}</SafeText>{" "}
          {g.labels.length === 1 ? "gets" : "get"} {describeVariationSlotOutcome(g.outcome)}
        </React.Fragment>
      ))}
    </>
  );
}

type NonUseReason =
  | "missing"
  | "denied"
  | "mismatch"
  | "unknown_address"
  | "unknown_profiles"
  | "unknown_networks"
  | "unknown_mac"
  | "unknown";

interface NonUseContext {
  profileIds: ReadonlySet<string> | null;
  admissions: CompiledAdmissions | null;
  primaryMac: string | null;
  lastIp: ReturnType<typeof lastIpOf>;
  allowUnconfiguredMac: boolean;
  profilesFailed: boolean;
  networksFailed: boolean;
}

function checkNonUse(profileId: string, ctx: NonUseContext): NonUseReason {
  if (ctx.profileIds === null) return "unknown_profiles";
  if (!ctx.profileIds.has(profileId)) return "missing";
  if (!ctx.admissions) return "denied";
  const res = ctx.admissions.check(profileId, ctx.primaryMac, ctx.lastIp, { allowUnconfiguredMac: ctx.allowUnconfiguredMac });
  if (res.status === "denied") return "denied";
  if (res.status === "unknown") {
    if (res.cause === "profiles") return "unknown_profiles";
    if (res.cause === "networks") return "unknown_networks";
    if (res.cause === "address") return "unknown_address";
    if (res.cause === "mac") return "unknown_mac";
    return "unknown";
  }
  return "mismatch";
}

function isConditionalReason(reason: NonUseReason): boolean {
  return reason !== "missing" && reason !== "denied";
}

function renderReasonText(reason: NonUseReason, networksFailed: boolean, profilesFailed: boolean): string {
  if (reason === "missing") return "does not exist";
  if (reason === "denied") return "does not admit this device";
  if (reason === "mismatch") return "admits this device by the current configuration preview, which differs from core's last protection snapshot";
  if (reason === "unknown_address") return "depends on the device's source address (not yet seen)";
  if (reason === "unknown_profiles") {
    return profilesFailed
      ? "is not known yet because profiles could not be read"
      : "is not known yet while profiles are loading";
  }
  if (reason === "unknown_networks") {
    return networksFailed
      ? "is not known yet because network definitions could not be read"
      : "is not known yet while network definitions are loading";
  }
  if (reason === "unknown_mac") return "depends on the device's MAC address (not recorded)";
  return "is not known yet";
}

function describeAssignedReason(entry: ClientDef, ctx: NonUseContext) {
  const assigned = entry.profile ?? null;
  if (!assigned) return { conditional: false, reason: null as NonUseReason | null, node: <>names this device but assigns no profile</> };
  const reason = checkNonUse(assigned, ctx);
  if (reason === "missing") {
    return {
      conditional: false,
      reason,
      node: (
        <>
          names this device and assigns the profile <SafeText mono>{assigned}</SafeText>, which does not exist
        </>
      ),
    };
  }
  if (reason === "denied") {
    return {
      conditional: false,
      reason,
      node: (
        <>
          names this device and assigns the profile <ProfileLink id={assigned} />, which does not admit this device
        </>
      ),
    };
  }
  if (reason === "mismatch") {
    return {
      conditional: true,
      reason,
      node: (
        <>
          names this device and assigns the profile <ProfileLink id={assigned} />, which {renderReasonText(reason, ctx.networksFailed, ctx.profilesFailed)}
        </>
      ),
    };
  }
  return {
    conditional: true,
    reason,
    node: (
      <>
        names this device and assigns the profile <ProfileLink id={assigned} />, whose admission {renderReasonText(reason, ctx.networksFailed, ctx.profilesFailed)}
      </>
    ),
  };
}

function describePassedRange(entry: ClientDef, ctx: NonUseContext): React.ReactNode {
  const assigned = entry.profile ?? "";
  const reason = checkNonUse(assigned, ctx);
  if (reason === "missing") {
    return (
      <>
        <ClientLink name={entry.name ?? ""} /> assigns <SafeText mono>{assigned}</SafeText>, which does not exist
      </>
    );
  }
  if (reason === "denied") {
    return (
      <>
        <ClientLink name={entry.name ?? ""} /> assigns <ProfileLink id={assigned} />, which does not admit this device
      </>
    );
  }
  if (reason === "mismatch") {
    return (
      <>
        <ClientLink name={entry.name ?? ""} /> assigns <ProfileLink id={assigned} />, which {renderReasonText(reason, ctx.networksFailed, ctx.profilesFailed)}
      </>
    );
  }
  return (
    <>
      <ClientLink name={entry.name ?? ""} /> assigns <ProfileLink id={assigned} />, whose admission {renderReasonText(reason, ctx.networksFailed, ctx.profilesFailed)}
    </>
  );
}

function PassedRangesClause({ entries, ctx }: { entries: readonly ClientDef[]; ctx: NonUseContext }) {
  if (entries.length === 0) return null;
  const shown = entries.slice(0, 3);
  const hidden = entries.length - shown.length;
  return (
    <>
      , and matching source {entries.length === 1 ? "range" : "ranges"}{" "}
      {shown.map((entry, idx) => (
        <React.Fragment key={entry.name ?? idx}>
          {idx > 0 && "; "}
          {describePassedRange(entry, ctx)}
        </React.Fragment>
      ))}
      {hidden > 0 && ` (and ${hidden} more)`}
    </>
  );
}

function formatRangeFallbackClause(
  rangeFallback: ReturnType<CompiledAdmissions["checkMissingAddressRangeFallback"]>,
  networksFailed: boolean,
): string | null {
  if (rangeFallback === null) return null;
  if (rangeFallback.kind === "possible") {
    return "; once it sends queries from an IP address, a matching source range may supply another profile";
  }
  if (rangeFallback.cause === "networks") {
    const why = networksFailed ? "because network definitions could not be read" : "while network definitions are loading";
    return `; once it sends queries from an IP address, whether a matching source range supplies another profile is not known yet (${why})`;
  }
  return "; once it sends queries from an IP address, whether a matching source range supplies another profile is not known yet";
}

function DefaultFallbackLead({
  profileId,
  conditional,
  isAddressConditional,
}: {
  profileId: string;
  conditional: boolean;
  isAddressConditional: boolean;
}) {
  if (!conditional) {
    return (
      <>
        By the current configuration it gets the profile <ProfileLink id={profileId} /> because it is the default profile
      </>
    );
  }
  if (isAddressConditional) {
    return (
      <>
        Without a seen source address, this device currently falls back to the default profile <ProfileLink id={profileId} />
      </>
    );
  }
  return (
    <>
      By the current configuration preview it falls back to the default profile <ProfileLink id={profileId} />, though whether that applies is not fully known yet
    </>
  );
}

function WhyDefaultFallback({
  p,
  ctx,
  noAddress,
  passedOverRangeEntries,
}: {
  p: Protection;
  ctx: NonUseContext;
  noAddress: boolean;
  passedOverRangeEntries: readonly ClientDef[];
}) {
  const profileId = p.profileId ?? "";
  const entryInfo = p.entry ? describeAssignedReason(p.entry, ctx) : null;
  const anyPassedRangeConditional = passedOverRangeEntries.some((e) => e.profile != null && isConditionalReason(checkNonUse(e.profile, ctx)));
  const anyPassedRangeUnknownAddress = passedOverRangeEntries.some((e) => e.profile != null && checkNonUse(e.profile, ctx) === "unknown_address");
  const rangeFallback =
    noAddress && ctx.admissions
      ? ctx.admissions.checkMissingAddressRangeFallback(ctx.primaryMac, ctx.allowUnconfiguredMac, profileId, undefined)
      : null;
  const conditional = (entryInfo?.conditional ?? false) || anyPassedRangeConditional || rangeFallback !== null;
  const isAddressConditional =
    entryInfo?.reason === "unknown_address" ||
    (!entryInfo?.conditional && anyPassedRangeUnknownAddress) ||
    (!entryInfo?.conditional && !anyPassedRangeConditional && rangeFallback !== null);
  const rangeFallbackClause = formatRangeFallbackClause(rangeFallback, ctx.networksFailed);
  return (
    <p className="text-body">
      <DefaultFallbackLead profileId={profileId} conditional={conditional} isAddressConditional={isAddressConditional} />
      {p.entry && entryInfo ? (
        <>
          : the client entry <ClientLink name={p.entry.name ?? ""} /> {entryInfo.node}
          <PassedRangesClause entries={passedOverRangeEntries} ctx={ctx} />
          {rangeFallbackClause}.
        </>
      ) : (
        <>
          : no client entry names this device{rangeFallbackClause}.
        </>
      )}
    </p>
  );
}

function DefaultNonUseClause({
  defaultProfile,
  defaultReason,
  networksFailed,
  profilesFailed,
}: {
  defaultProfile: string | null | undefined;
  defaultReason: NonUseReason | null;
  networksFailed: boolean;
  profilesFailed: boolean;
}) {
  if (!defaultProfile) return <>and no default profile is set</>;
  if (defaultReason === "missing") {
    return (
      <>
        and the default profile <SafeText mono>{defaultProfile}</SafeText> does not exist
      </>
    );
  }
  if (defaultReason === "denied") {
    return (
      <>
        and the default profile <ProfileLink id={defaultProfile} /> does not admit this device
      </>
    );
  }
  if (defaultReason === "mismatch") {
    return (
      <>
        and the default profile <ProfileLink id={defaultProfile} /> {renderReasonText(defaultReason, networksFailed, profilesFailed)}
      </>
    );
  }
  return (
    <>
      and admission for the default profile <ProfileLink id={defaultProfile} /> {renderReasonText(defaultReason ?? "unknown", networksFailed, profilesFailed)}
    </>
  );
}

function noProfileLead(anyConditional: boolean, noAddress: boolean, hasOtherSlots: boolean, readFailed: boolean): string {
  if (!anyConditional) return "No profile applies by the current configuration: ";
  if (noAddress) return "Whether a profile applies is not fully known yet: ";
  if (hasOtherSlots) {
    return "No profile applies to the evaluated request (its queries are refused); whether other MACs or addresses get a profile is not known yet: ";
  }
  return readFailed
    ? "No profile applies to the evaluated request (its queries are refused); admission details could not be read: "
    : "No profile applies to the evaluated request (its queries are refused); admission details are not loaded yet: ";
}

function WhyNoProfileWithCandidate({
  p,
  ctx,
  defaultProfile,
  noAddress,
  hasOtherSlots,
  passedOverRangeEntries,
}: {
  readonly p: Protection;
  readonly ctx: NonUseContext;
  readonly defaultProfile: string | null | undefined;
  readonly noAddress: boolean;
  readonly hasOtherSlots: boolean;
  readonly passedOverRangeEntries: readonly ClientDef[];
}) {
  const entryInfo = p.entry ? describeAssignedReason(p.entry, ctx) : null;
  const defaultReason = defaultProfile ? checkNonUse(defaultProfile, ctx) : null;
  const anyPassedConditional = passedOverRangeEntries.some((e) => e.profile != null && isConditionalReason(checkNonUse(e.profile, ctx)));
  const anyConditional = Boolean(entryInfo?.conditional) || (defaultReason !== null && isConditionalReason(defaultReason)) || anyPassedConditional;
  const readFailed = ctx.profilesFailed || ctx.networksFailed;
  const toneClass = anyConditional && noAddress ? "text-body text-muted-foreground" : "text-body text-critical-foreground";
  return (
    <p className={toneClass}>
      {noProfileLead(anyConditional, noAddress, hasOtherSlots, readFailed)}
      {p.entry && entryInfo ? (
        <>
          the client entry <ClientLink name={p.entry.name ?? ""} /> {entryInfo.node}
          <PassedRangesClause entries={passedOverRangeEntries} ctx={ctx} />
        </>
      ) : (
        <>no client entry names this device</>
      )}
      , <DefaultNonUseClause defaultProfile={defaultProfile} defaultReason={defaultReason} networksFailed={ctx.networksFailed} profilesFailed={ctx.profilesFailed} />.
      {!anyConditional && " Its queries are refused."}
    </p>
  );
}

function noAddressUnconfirmedCopy(unknownCause: SelectionOutcome["unknownCause"]): string {
  return unknownCause === "mac"
    ? "No profile is confirmed by the current configuration without a seen source address or MAC. Once this device sends queries, the edge matches its client entry, source ranges, or the default profile."
    : "No profile is confirmed by the current configuration without a seen source address. Once this device sends queries from an IP address, the edge matches its client entry, source ranges, or the default profile.";
}

function whyClientProtectionLine(p: Protection, variation: ProtectionVariation | undefined) {
  const supplierName = p.entry?.name ?? p.configuredClientName ?? "";
  return (
    <p className="text-body">
      By the current configuration it gets the profile <ProfileLink id={p.profileId ?? ""} /> because the client entry{" "}
      {p.entry ? <ClientLink name={supplierName} /> : <SafeText mono>{supplierName}</SafeText>}
      {!p.entry && " (not in the loaded client list)"}, {MATCHED_BY[p.matchedBy ?? "mac"]}, assigns it.
      {variation && (
        <>
          {" "}Selection varies by {variationAxisPhrase(variation.by)}: <DescribeVariationClause variation={variation} />.
        </>
      )}
    </p>
  );
}

function hasConfiguredClientProfile(p: Protection): boolean {
  return p.source === "client" && Boolean(p.profileId) && Boolean(p.entry ?? p.configuredClientName);
}

function formatNoMacVerifiedNote(
  p: Protection,
  allowUnconfiguredMac: boolean,
  hasReportedMac: boolean,
  evaluatedIp: string | null,
): string | null {
  if (!allowUnconfiguredMac || hasReportedMac || !evaluatedIp) return null;
  const parsed = parseIp(evaluatedIp);
  if (!parsed) return null;
  const ip = formatIp(parsed);
  if (p.source === "default" && p.profileId) {
    return `Without a MAC at ${ip}, it gets the default profile (${p.profileId}).`;
  }
  if (p.source === "none") {
    return `Without a MAC at ${ip}, no profile applies (refused).`;
  }
  return null;
}

function whyVariationLine(
  variation: ProtectionVariation,
  p: Protection,
  allowUnconfiguredMac: boolean,
  hasReportedMac: boolean,
  evaluatedIp: string | null,
) {
  const hasUnknown = variation.outcomes.some((o) => o.outcome.source === "unknown");
  const noMacNote = hasUnknown ? formatNoMacVerifiedNote(p, allowUnconfiguredMac, hasReportedMac, evaluatedIp) : null;
  return (
    <p className="text-body">
      Protection depends on the device&apos;s {variationAxisPhrase(variation.by)}: <DescribeVariationClause variation={variation} />.
      {noMacNote && ` ${noMacNote}`}
    </p>
  );
}

function whyUnknownMacLine(
  p: Protection,
  allowUnconfiguredMac: boolean,
  hasReportedMac: boolean,
  evaluatedIp: string | null,
) {
  const noMacNote = formatNoMacVerifiedNote(p, allowUnconfiguredMac, hasReportedMac, evaluatedIp);
  return (
    <p className="text-body text-muted-foreground">
      The profile for this address depends on the device&apos;s MAC address, which was not recorded.
      {noMacNote && ` ${noMacNote}`}
    </p>
  );
}

/** Which profile, and why (DESIGN §4), by the configuration as it is now. */
function Why({
  p,
  profiles,
  admissions,
  primaryMac,
  lastIp,
  allowUnconfiguredMac,
  hasReportedMac,
  evaluatedIp,
  profilesFailed,
  networksFailed,
  defaultProfile,
  noAddress,
  hasOtherSlots,
  prediction,
  variation,
  passedOverRangeEntries,
}: {
  p: Protection;
  profiles: readonly ProfileDef[] | undefined;
  admissions: CompiledAdmissions | null;
  primaryMac: string | null;
  lastIp: ReturnType<typeof lastIpOf>;
  allowUnconfiguredMac: boolean;
  hasReportedMac: boolean;
  evaluatedIp: string | null;
  profilesFailed: boolean;
  networksFailed: boolean;
  defaultProfile: string | null | undefined;
  noAddress: boolean;
  hasOtherSlots: boolean;
  prediction: SelectionOutcome | null;
  variation: ProtectionVariation | undefined;
  passedOverRangeEntries: readonly ClientDef[];
}) {
  const profileIds = React.useMemo(
    () => (profiles ? new Set(profiles.map((x) => x.id ?? "")) : null),
    [profiles],
  );
  const ctx: NonUseContext = { profileIds, admissions, primaryMac, lastIp, allowUnconfiguredMac, profilesFailed, networksFailed };

  if (hasConfiguredClientProfile(p)) {
    return whyClientProtectionLine(p, variation);
  }
  if (variation) {
    return whyVariationLine(variation, p, allowUnconfiguredMac, hasReportedMac, evaluatedIp);
  }
  if (p.source === "default" && p.profileId) {
    return <WhyDefaultFallback p={p} ctx={ctx} noAddress={noAddress} passedOverRangeEntries={passedOverRangeEntries} />;
  }
  if (!noAddress && prediction?.unknownCause === "mac") {
    return whyUnknownMacLine(p, allowUnconfiguredMac, hasReportedMac, evaluatedIp);
  }
  // Use the shared future-query prediction (`evaluateAt`) rather than a per-view heuristic:
  // when core returned `configured: none` without a seen IP, do not promise future refusal if the
  // device's entry, any matching source range, or the default could still supply a profile.
  if (noAddress && prediction !== null && prediction.source !== "none") {
    return <p className="text-body text-muted-foreground">{noAddressUnconfirmedCopy(prediction.unknownCause)}</p>;
  }
  if (p.entry?.profile || defaultProfile || passedOverRangeEntries.length > 0) {
    return (
      <WhyNoProfileWithCandidate
        p={p}
        ctx={ctx}
        defaultProfile={defaultProfile}
        noAddress={noAddress}
        hasOtherSlots={hasOtherSlots}
        passedOverRangeEntries={passedOverRangeEntries}
      />
    );
  }
  return (
    <p className="text-body text-critical-foreground">
      No profile applies: {p.entry ? "its client entry assigns none" : "no client entry names this device"} and no default profile is set. Its queries are refused.
    </p>
  );
}

type ProtectionAnswer = components["schemas"]["Protection"];

/** What core says of a device (`GET /devices/{key}/protection`, API-NEEDS A-4): by the configuration now, and by its records. */
function useProtection(key: string) {
  return useQuery({
    queryKey: ["devices", key, "protection"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices/{key}/protection", { params: { path: { key } }, signal })),
  });
}

/**
 * The profiles the device's logged queries got, and how the edge chose each (DESIGN §4), beside
 * what the configuration gives a plain request. A difference is stated with its cause where the
 * record says it (a listener endpoint). Other comparisons do not establish that configuration
 * changed, since a device can send from more than one address.
 */
function Observed({ answer, p }: { answer: ProtectionAnswer; p: Protection }) {
  if (answer.observed.length === 0) return <Explain>No logged query from this device is retained in the last {formatSeconds((Date.parse(answer.range.to) - Date.parse(answer.range.from)) / 1000)}, so there is nothing to compare the configuration with.</Explain>;
  return (
    <div data-slot="observed" className="space-y-1">
      <h3 className="text-body font-semibold">What its queries got</h3>
      <ul className="space-y-1 text-body">
        {answer.observed.map((o, i) => {
          const way = o.selected ?? "not_recorded";
          const differs = (o.profile ?? null) !== p.profileId;
          return (
            <li key={i} className={differs ? "rounded-md border border-attention/50 bg-attention-surface p-2" : undefined}>
              <SafeText mono>{o.profile ?? "no profile"}</SafeText>: {formatNumber(o.queries)} {o.queries === 1 ? "query" : "queries"}, last {formatRelative(o.last_seen)}, on <SafeText>{o.edge}</SafeText> through <SafeText mono>{o.listener}</SafeText>. How: {label(PROFILE_REASON, way).toLowerCase()}.
              {differs && (
                <span className="block text-small">
                  {way === "listener_endpoint"
                    ? "That differs from the configuration because the device sent these queries to a listener endpoint that names its own profile."
                    : way === "not_recorded"
                      ? "That differs from the configuration; the records do not say how the profile was chosen."
                      : "These queries used a different profile from the current preview. Selection can vary by source address or MAC."}
                </span>
              )}
            </li>
          );
        })}
      </ul>
      {!answer.complete && <p className="text-small text-muted-foreground">Only the newest 1,000 groups of records were read; older ones are left out.</p>}
    </div>
  );
}

/** The key a device's profile change is followed under: its client entry's (features/devices/client-page.tsx). */
const followKey = (entry: string) => `client:${entry}`;

function describeUnknownDeviceOutcome(cause: SelectionOutcome["unknownCause"], unknownProfile: string | undefined): string {
  if (cause === "address") {
    return unknownProfile
      ? `an unknown outcome (whether ${unknownProfile} admits this device depends on its source address, which is not known yet)`
      : "an unknown fallback profile (the device's source address is not known yet, so a matching source range may apply)";
  }
  if (cause === "mac") {
    return unknownProfile
      ? `an unknown outcome (whether ${unknownProfile} admits this device depends on its MAC address, which is not known yet)`
      : "an unknown fallback profile (the device's MAC address is not known yet)";
  }
  return unknownProfile
    ? `an unknown outcome (whether ${unknownProfile} admits this device is not known yet)`
    : "an unknown fallback profile (not known yet)";
}

function describeDeviceOutcome(o: SelectionOutcome, entryName: string | undefined, isBefore: boolean): string {
  if (o.source === "client" && o.profileClient) {
    const ownerName = o.profileClient.entry.name ?? "";
    return ownerName !== entryName ? `profile ${o.profileId} (from ${escapeControl(ownerName)})` : `profile ${o.profileId}`;
  }
  if (o.source === "default" && o.profileId) return `the default profile (${o.profileId})`;
  if (o.source === "unknown") return describeUnknownDeviceOutcome(o.unknownCause, o.unknownProfile);
  return isBefore ? "no profile (its queries are refused)" : "no profile: its queries will be refused";
}

function formatOwnSlots(slots: readonly { address: string | null; text: string }[]): string {
  const distinct = new Set(slots.map((x) => x.text));
  if (distinct.size <= 1) return slots[0]?.text ?? "no profile: its queries will be refused";
  return slots.map((x) => (x.address ? `${x.address} → ${x.text}` : x.text)).join("; ");
}

function isUnknownSlotTransition(before: SelectionOutcome, after: SelectionOutcome): boolean {
  return before.source === "unknown" || after.source === "unknown";
}

function buildOwnChangeLine(
  ownSlots: ReturnType<typeof evaluateEntryChangeWithSubject>["subject"],
  next: string | null,
  entryName: string | undefined,
  subjectAffectedCount: number,
  subjectAffected?: ReturnType<typeof evaluateEntryChangeWithSubject>["subjectAffected"],
): string {
  if (!ownSlots || ownSlots.length === 0) return "";
  const changedSlots = ownSlots.filter((s) => outcomeChanged(s.before, s.after));
  const anyChanged = changedSlots.length > 0;
  const afterSummary = formatOwnSlots(ownSlots.map((s) => ({ address: s.address, text: describeDeviceOutcome(s.after, entryName, !anyChanged) })));
  if (!anyChanged) {
    if (subjectAffectedCount > 0) {
      return `This may change this device's protection if an earlier entry's unread profile does not admit it: currently ${afterSummary}.`;
    }
    const nextUnused =
      next !== null &&
      ownSlots.every(
        (s) => s.after.profileClient?.entry.name !== entryName && !(s.after.source === "unknown" && s.after.unknownProfile === next),
      );
    if (nextUnused) {
      return `Profile ${next} does not apply to this device, so its protection does not change: it stays on ${afterSummary}.`;
    }
    return `This device's protection does not change: it stays on ${afterSummary}.`;
  }
  const beforeSummary = formatOwnSlots(ownSlots.map((s) => ({ address: s.address, text: describeDeviceOutcome(s.before, entryName, true) })));
  const affectedSlots = subjectAffected ?? changedSlots;
  const hasConfirmedChange = changedSlots.some((s) => !isUnknownSlotTransition(s.before, s.after));
  const hasPossibleChange = affectedSlots.some((s) => isUnknownSlotTransition(s.before, s.after));
  if (!hasConfirmedChange) {
    return `This device may change from ${beforeSummary} to ${afterSummary}.`;
  }
  if (hasPossibleChange) {
    return `This device goes from ${beforeSummary} to ${afterSummary} (changes on slots with unknown admission are not confirmed yet).`;
  }
  return `This device goes from ${beforeSummary} to ${afterSummary}.`;
}

function formatOtherChangeLabel(
  c: ReturnType<typeof evaluateEntryChangeWithSubject>["changes"][number],
  compiledClientsForSlots: ReturnType<typeof compileClients>,
): string {
  const safeLabel = escapeControl(deviceLabel(c.device));
  const totalSlots = deviceEvalSlots(c.device, compiledClientsForSlots).slots.length;
  if (totalSlots > 1 && c.addresses.length < totalSlots) {
    const addrs = c.addresses.map((a) => a.address).filter((a): a is string => a !== null);
    if (addrs.length > 0) return `${safeLabel} (${addrs.join(", ")})`;
  }
  return safeLabel;
}

function selectNoneProfileLabel(defaultProfile: string | null | undefined): string {
  if (defaultProfile === undefined) return "None: use the default profile";
  if (defaultProfile) return `None: use the default profile (${defaultProfile})`;
  return "None: only names its devices (no default profile is set)";
}

function formatOtherDeviceList(labels: readonly string[]): string {
  const head = labels.slice(0, 5).join(", ");
  return labels.length > 5 ? `${head} and ${labels.length - 5} more` : head;
}

function buildNoOtherChangesLine(entryName: string | undefined, otherNamedCount: number, devicesCount: number, partial: boolean): string {
  const safeEntry = entryName ? escapeControl(entryName) : "";
  if (otherNamedCount > 0) {
    const noun = otherNamedCount === 1 ? "device" : "devices";
    if (partial) {
      return `No other loaded device changes protection (the entry ${safeEntry} also names at least ${otherNamedCount} other seen ${noun} among the first ${devicesCount} loaded; more exist in the retained log).`;
    }
    return `No other seen device changes protection (the entry ${safeEntry} also names ${otherNamedCount} other seen ${noun}, whose protection stays the same).`;
  }
  if (partial) {
    return `The entry ${safeEntry} names no other device among the first ${devicesCount} seen devices loaded (more exist in the retained log).`;
  }
  return `The entry ${safeEntry} names no other seen device.`;
}

function impactVerbForGroup(
  group: readonly ReturnType<typeof evaluateEntryChangeWithSubject>["changes"][number][],
  entryName: string | undefined,
  infinitive: boolean,
): string {
  const allNamed = group.every((c) => c.addresses.every((a) => a.before.naming?.entry.name === entryName));
  if (infinitive) return allNamed ? "name" : "affect";
  return allNamed ? "names" : "affects";
}

function partitionOtherChanges(
  otherChanges: ReturnType<typeof evaluateEntryChangeWithSubject>["changes"],
  otherLabels: readonly string[],
) {
  const confirmed: typeof otherChanges = [];
  const confirmedLabels: string[] = [];
  const possible: typeof otherChanges = [];
  const possibleLabels: string[] = [];
  let confirmedHasUnknownSlots = false;

  otherChanges.forEach((change, idx) => {
    const label = otherLabels[idx] ?? escapeControl(deviceLabel(change.device));
    const hasConfirmed = change.addresses.some((a) => !isUnknownSlotTransition(a.before, a.after));
    const hasUnknown = change.addresses.some((a) => isUnknownSlotTransition(a.before, a.after));
    if (hasConfirmed) {
      confirmed.push(change);
      confirmedLabels.push(label);
      if (hasUnknown) confirmedHasUnknownSlots = true;
    } else {
      possible.push(change);
      possibleLabels.push(label);
    }
  });
  return { confirmed, confirmedLabels, possible, possibleLabels, confirmedHasUnknownSlots };
}

function deviceNoun(count: number): string {
  return count === 1 ? "device" : "devices";
}

function buildOtherDevicesImpactLine(
  entryName: string | undefined,
  otherChanges: ReturnType<typeof evaluateEntryChangeWithSubject>["changes"],
  otherNamedCount: number,
  devicesCount: number,
  partial: boolean,
  otherLabels: readonly string[],
): string {
  if (otherChanges.length === 0) {
    return buildNoOtherChangesLine(entryName, otherNamedCount, devicesCount, partial);
  }
  const safeEntry = entryName ? escapeControl(entryName) : "";
  const atLeast = partial ? "at least " : "";
  const { confirmed, confirmedLabels, possible, possibleLabels, confirmedHasUnknownSlots } =
    partitionOtherChanges(otherChanges, otherLabels);

  if (confirmed.length === 0) {
    const verb = impactVerbForGroup(possible, entryName, true);
    return `The entry ${safeEntry} may also ${verb} ${atLeast}${possible.length} other seen ${deviceNoun(possible.length)} (admission is not fully known yet): ${formatOtherDeviceList(possibleLabels)}.`;
  }

  const cVerb = impactVerbForGroup(confirmed, entryName, false);
  const cQual = confirmedHasUnknownSlots
    ? ", which change with it (admission on some other slots is not fully known yet)"
    : ", which change with it";
  const confirmedPart = `The entry ${safeEntry} also ${cVerb} ${atLeast}${confirmed.length} other seen ${deviceNoun(confirmed.length)}${cQual}: ${formatOtherDeviceList(confirmedLabels)}`;

  if (possible.length === 0) {
    return `${confirmedPart}.`;
  }
  const pVerb = impactVerbForGroup(possible, entryName, true);
  return `${confirmedPart}; and may also ${pVerb} ${atLeast}${possible.length} other seen ${deviceNoun(possible.length)} (admission is not fully known yet): ${formatOtherDeviceList(possibleLabels)}.`;
}

function toProfileSelectOptions(profiles: readonly ProfileDef[]) {
  return profiles.map((x) => ({ value: x.id ?? "", label: x.name ? `${x.name} (${x.id})` : x.id }));
}

function MissingEntryNotice({ p, deviceKey }: { readonly p: Protection; readonly deviceKey: string }) {
  if (p.source === "client" && p.configuredClientName) {
    return (
      <Explain>
        The client entry <SafeText mono>{p.configuredClientName}</SafeText> that assigns this device&apos;s profile is not in the loaded client list, so its profile cannot be edited here. Reload or inspect{" "}
        <Link to="/devices" search={{ tab: "clients" }} className="underline underline-offset-2">
          Clients
        </Link>
        .
      </Explain>
    );
  }
  return <NoClientEntryNotice deviceKey={deviceKey} />;
}

function NoClientEntryNotice({ deviceKey }: { deviceKey: string }) {
  return (
    <div className="space-y-2">
      <Explain>
        No client entry names this device, so it falls back to the default profile (when its admitted sources allow it). To give it its own profile, add a client entry for it; changing the default profile instead affects other devices without an entry whose source it admits (
        <Link to="/devices" search={{ tab: "clients" }} className="underline underline-offset-2">
          Clients
        </Link>
        ).
      </Explain>
      <Button asChild variant="outline">
        <Link to="/new/client" search={{ device: deviceKey }}>
          <UserPlusIcon /> Add a client entry for this device
        </Link>
      </Button>
    </div>
  );
}

function ChangeProfileImpactSection({
  device,
  entry,
  next,
  evaluation,
  compiledClientsForSlots,
  devicesCount,
  partial,
  busy,
  onSubmit,
  onCancel,
}: {
  device: SeenDevice;
  entry: ClientDef;
  next: string | null;
  evaluation: ReturnType<typeof evaluateEntryChangeWithSubject> | null;
  compiledClientsForSlots: ReturnType<typeof compileClients>;
  devicesCount: number;
  partial: boolean;
  busy: boolean;
  onSubmit: () => void;
  onCancel: () => void;
}) {
  const otherChanges = (evaluation?.changes ?? []).filter((c) => c.device.key !== device.key);
  const subjectAffectedCount = evaluation?.subjectAffectedCount ?? 0;
  const otherNamedCount = evaluation?.otherNamedCount ?? 0;
  const ownLine = buildOwnChangeLine(
    evaluation?.subject ?? [],
    next,
    entry.name,
    subjectAffectedCount,
    evaluation?.subjectAffected,
  );
  const otherLabels = otherChanges.map((c) => formatOtherChangeLabel(c, compiledClientsForSlots));
  const otherLine = buildOtherDevicesImpactLine(entry.name, otherChanges, otherNamedCount, devicesCount, partial, otherLabels);
  return (
    <>
      <ImpactNote
        title="What this change does"
        lines={[
          ownLine,
          otherLine,
          partial && `Only the first ${devicesCount} seen devices were loaded from core, so more devices in the retained log may also change.`,
          "Preview reflects the client selectors loaded here; saving preserves concurrent selector edits on this entry and applies the new profile to every device it matches at save time.",
          "Edges use the new profile once they apply the change; an offline edge keeps the old one until it reconnects. Answers already cached on devices are not recalled.",
        ]}
        action={<QueryPreviewTrigger key={device.key} device={device.key} edge={device.edge ?? undefined} proposedChange={{ kind: "client", op: "put", id: entry.name ?? "", body: { ...entry, profile: next } }} />}
      />
      <div className="flex flex-wrap gap-2">
        <Button disabled={busy} onClick={onSubmit}>
          {busy ? "Saving…" : "Save change"}
        </Button>
        <Button variant="ghost" onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
      </div>
    </>
  );
}

function buildUnseenDeviceIdentity(
  deviceKey: string,
  clients: readonly ClientDef[] | undefined,
  configured: SeenDevice["configured"] | undefined,
  evaluatedIp?: string | null,
): SeenDevice {
  const keyMac = normalizeMacKey(deviceKey);
  const keyIp = parseIpExact(deviceKey);
  const namedClient = !keyMac && clients ? clients.find((x) => x.name === deviceKey) : undefined;
  const namedMacs: string[] = [];
  for (const raw of namedClient?.macs ?? []) {
    const m = normalizeMac(raw);
    if (m && !namedMacs.includes(m)) namedMacs.push(m);
  }
  const macs = keyMac ? [keyMac] : namedMacs;
  const mac = macs[0] ?? null;
  const parsedEvalIp = keyIp === null && evaluatedIp ? parseIp(evaluatedIp) : null;
  const addresses = parsedEvalIp ? [formatIp(parsedEvalIp)] : [];
  return {
    key: deviceKey,
    addresses,
    macs,
    queries: 0,
    blocked: 0,
    mac,
    configured: configured ?? { reason: "none" },
  };
}

function buildProfileSaveMessages(entryName: string, next: string | null) {
  const safeName = escapeControl(entryName);
  return {
    followMessage: next ? `Profile ${next} assigned` : "Profile assignment removed",
    doneMessage: next
      ? `Profile ${next} assigned to the client entry ${safeName}`
      : `The client entry ${safeName} assigns no profile now`,
  };
}

function resolvedSaveIp(device: SeenDevice, evaluatedIp: string | null): string | null {
  const keyIp = parseIpExact(device.key);
  const resolved = keyIp ?? (evaluatedIp ? parseIp(evaluatedIp) : null) ?? lastIpOf(device);
  return resolved ? formatIp(resolved) : null;
}

function clientOwnerSaveFlags(
  device: SeenDevice,
  isSeen: boolean,
  evaluatedIp: string | null,
): SaveFlags {
  const keyMac = normalizeMacKey(device.key);
  const keyIp = parseIpExact(device.key);
  const ip = resolvedSaveIp(device, evaluatedIp);
  const flags: SaveFlags = { profile_only: true };
  if (!isSeen || (keyMac === null && keyIp === null)) {
    flags.for_device = device.key;
    if (keyIp === null && ip !== null) flags.for_ip = ip;
    return flags;
  }
  const mac = deviceMac(device);
  if (mac !== null) flags.for_mac = mac;
  if (ip !== null) flags.for_ip = ip;
  if (mac === null && ip === null) flags.for_device = device.key;
  return flags;
}

function deviceWithEvaluatedIp(device: SeenDevice, evaluatedIp: string | null): SeenDevice {
  if (parseIpExact(device.key) !== null || !evaluatedIp) return device;
  const parsed = parseIp(evaluatedIp);
  if (!parsed) return device;
  const canonical = formatIp(parsed);
  const first = device.addresses[0] ? parseIp(device.addresses[0]) : null;
  if (first && formatIp(first) === canonical) return device;
  const rest = device.addresses.filter((addr) => {
    const p = parseIp(addr);
    return !p || formatIp(p) !== canonical;
  });
  return { ...device, addresses: [canonical, ...rest] };
}

function matchedRangeAddress(p: Protection, device: SeenDevice, evaluatedIp: string | null): string | null {
  if (p.source === "client") {
    const evalParsed = evaluatedIp ? parseIp(evaluatedIp) : null;
    if (evalParsed) return formatIp(evalParsed);
    const inv = lastIpOf(device);
    return inv && device.addresses.length < 32 ? formatIp(inv) : null;
  }
  const inv = lastIpOf(device);
  return inv ? formatIp(inv) : null;
}

function changeProfileHelp(p: Protection, device: SeenDevice, evaluatedIp: string | null): string | undefined {
  if (p.matchedBy === "source_range" && parseIpExact(device.key) === null) {
    const addr = matchedRangeAddress(p, device, evaluatedIp);
    return addr !== null
      ? `Matched via this device's previously observed address ${addr}. Saves on this client entry, which applies to every device it matches.`
      : "Matched via a previously observed address. Saves on this client entry, which applies to every device it matches.";
  }
  return p.source === "client" ? undefined : "Saves on this client entry, which applies to every device it matches.";
}

async function verifyNamesOnlyOwnerBeforeSave(
  source: Protection["source"],
  device: SeenDevice,
  isSeen: boolean,
  evaluatedIp: string | null,
  entryName: string,
  qc: ReturnType<typeof useQueryClient>,
): Promise<void> {
  if (source === "client") return;
  const fresh = await listEntities("clients");
  const keyMac = normalizeMacKey(device.key);
  const keyIp = parseIpExact(device.key);
  const saveIp = resolvedSaveIp(device, evaluatedIp);
  const candidate =
    !isSeen || (keyMac === null && keyIp === null)
      ? buildUnseenDeviceIdentity(device.key, fresh, device.configured, saveIp)
      : deviceWithEvaluatedIp(device, saveIp);
  const currentOwner = namingForCompiled(candidate, compileClients(fresh))?.entry.name ?? null;
  if (currentOwner !== entryName) {
    void qc.invalidateQueries({ queryKey: ["config", "clients"] });
    void qc.invalidateQueries({ queryKey: ["devices", device.key, "protection"] });
    throw new Error(
      `This device is no longer matched by the client entry ${escapeControl(entryName)}; review the updated client list before saving.`,
    );
  }
}

async function saveDeviceProfileChange({
  source,
  device,
  isSeen,
  evaluatedIp,
  entryName,
  next,
  ownerFlags,
  followMessage,
  statuses,
  qc,
  mutateAsync,
}: {
  source: Protection["source"];
  device: SeenDevice;
  isSeen: boolean;
  evaluatedIp: string | null;
  entryName: string;
  next: string | null;
  ownerFlags: SaveFlags;
  followMessage: string;
  statuses: ReturnType<typeof useEdgeStatuses>;
  qc: ReturnType<typeof useQueryClient>;
  mutateAsync: ReturnType<typeof useModifyEntity<"clients">>["mutateAsync"];
}) {
  await verifyNamesOnlyOwnerBeforeSave(source, device, isSeen, evaluatedIp, entryName, qc);
  const baseline = configBaseline(statuses);
  const since = Date.now();
  try {
    const outcome = await mutateAsync({
      id: entryName,
      change: (c) => ({ ...c, profile: next }),
      flags: ownerFlags,
    });
    if (outcome !== null) {
      startFollow(followKey(entryName), {
        what: followMessage,
        since,
        baseline,
        ...(outcome.effects ? { effects: outcome.effects } : {}),
      });
    }
    return outcome;
  } catch (err) {
    if (err instanceof ApiError && err.code === "owner_changed") {
      throw new Error(escapeControl(err.message), { cause: err });
    }
    throw err;
  }
}

function ChangeProfile({
  device,
  isSeen,
  evaluatedIp,
  p,
  clients,
  profiles,
  devices,
  partial,
}: {
  device: SeenDevice;
  isSeen: boolean;
  evaluatedIp: string | null;
  p: Protection;
  clients: ClientDef[];
  profiles: ProfileDef[];
  devices: SeenDevice[];
  partial: boolean;
}) {
  const [draft, setDraft] = React.useState<{ entryKey: string; value: string | null } | null>(null);
  const qc = useQueryClient();
  const save = useModifyEntity("clients");
  const statuses = useEdgeStatuses();
  const action = useOutcome();
  const settings = useSettings();
  const networks = useEntities("networks");
  const defaultProfile = settings.data !== undefined ? (settings.data.settings.default_profile ?? null) : undefined;
  const options = toProfileSelectOptions(profiles);
  const entry = p.entry;
  const entryScopeKey = entry ? `${device.key}\0${entry.name ?? ""}` : "";
  const choice = draft !== null && draft.entryKey === entryScopeKey ? draft.value : undefined;
  const current = entry?.profile ?? null;
  const next = choice === undefined ? current : choice;
  const changed = entry !== null && choice !== undefined && choice !== current;
  const previewDevice = React.useMemo(() => deviceWithEvaluatedIp(device, evaluatedIp), [device, evaluatedIp]);
  const evaluation = React.useMemo(
    () =>
      changed
        ? evaluateEntryChangeWithSubject(
            entry,
            { ...entry, profile: next },
            clients,
            devices,
            defaultProfile,
            { profiles, networks: networks.data },
            previewDevice,
          )
        : null,
    [changed, entry, next, clients, devices, defaultProfile, profiles, networks.data, previewDevice],
  );
  const compiledClientsForSlots = React.useMemo(() => compileClients(clients), [clients]);

  if (!entry) {
    return (
      <div className="space-y-3">
        <MissingEntryNotice p={p} deviceKey={device.key} />
        <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
      </div>
    );
  }

  const entryName = entry.name ?? "";
  const { followMessage, doneMessage } = buildProfileSaveMessages(entryName, next);
  const ownerFlags = clientOwnerSaveFlags(device, isSeen, evaluatedIp);
  const submit = () => {
    void action
      .run({ doing: "Saving the profile…", done: doneMessage, failed: "The profile was not changed" }, () =>
        saveDeviceProfileChange({
          source: p.source,
          device,
          isSeen,
          evaluatedIp,
          entryName,
          next,
          ownerFlags,
          followMessage,
          statuses,
          qc,
          mutateAsync: save.mutateAsync,
        }),
      )
      .then((ok) => {
        if (ok !== undefined) setDraft(null);
      });
  };
  return (
    <div className="space-y-3">
      <Field
        label={
          <>
            Profile assigned by the client entry <SafeText>{entryName}</SafeText>
          </>
        }
        help={changeProfileHelp(p, device, evaluatedIp)}
        id="device-profile"
        className="max-w-xl"
      >
        {(control) => (
          <IdSelect
            {...control}
            value={next}
            nullable
            noneLabel={selectNoneProfileLabel(defaultProfile)}
            options={options}
            onChange={(v) => {
              setDraft({ entryKey: entryScopeKey, value: v });
              action.clear();
            }}
            disabled={action.busy}
          />
        )}
      </Field>
      {changed && (
        <ChangeProfileImpactSection
          device={device}
          entry={entry}
          next={next}
          evaluation={evaluation}
          compiledClientsForSlots={compiledClientsForSlots}
          devicesCount={devices.length}
          partial={partial}
          busy={action.busy}
          onSubmit={submit}
          onCancel={() => setDraft(null)}
        />
      )}
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
      {!changed && <ConfigRollout followKey={followKey(entryName)} title="The change's way to the edges" />}
    </div>
  );
}

function resolveReportedVariationOverride(
  protData: components["schemas"]["Protection"],
  deviceKey: string,
): { configured: SeenDevice["configured"] | undefined; inputs: ConfiguredSlotInputs | null } {
  const keyMac = normalizeMacKey(deviceKey);
  const evalMac = keyMac ?? (protData.last_mac ? normalizeMac(protData.last_mac) : null);
  if (evalMac === null) {
    return { configured: undefined, inputs: null };
  }
  const evalIp = protData.last_ip ? parseIp(protData.last_ip) : null;
  return {
    configured: protData.configured,
    inputs: { mac: evalMac, ip: evalIp },
  };
}

function resolveVariationOverride(
  protData: components["schemas"]["Protection"] | undefined,
  compiledClients: ReturnType<typeof compileClients> | null,
  deviceKey: string,
  seen: SeenDevice | undefined,
): { configured: SeenDevice["configured"] | undefined; inputs: ConfiguredSlotInputs | null } {
  if (!protData || !compiledClients) return { configured: undefined, inputs: null };
  const keyIp = parseIpExact(deviceKey);
  if (keyIp !== null) return { configured: protData.configured, inputs: { mac: null, ip: keyIp } };
  if (protData.last_ip || protData.last_mac || (!seen && protData.observed.length === 0)) {
    return resolveReportedVariationOverride(protData, deviceKey);
  }
  if (
    seen?.configured &&
    seen.addresses.length < 32 &&
    (seen.configured.profile ?? null) === (protData.configured.profile ?? null) &&
    seen.configured.reason === protData.configured.reason &&
    (seen.configured.client ?? null) === (protData.configured.client ?? null)
  ) {
    return { configured: seen.configured, inputs: { mac: deviceMac(seen), ip: lastIpOf(seen) } };
  }
  return { configured: undefined, inputs: null };
}

export function DevicePage() {
  const { deviceKey = "" } = useParams({ strict: false });
  const devices = useSeenDevices();
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const settings = useSettings();
  const seen = devices.data?.items.find((d) => d.key === deviceKey);
  const prot = useProtection(deviceKey);
  const evaluatedIp = prot.data?.last_ip ?? null;
  // A device not in the retained log mirrors core's `identity`: a MAC key is its MAC, and a client
  // name carries every configured MAC of that entry so owner resolution, Why, and ChangeProfile see all of them.
  const device: SeenDevice = React.useMemo(
    () => seen ?? buildUnseenDeviceIdentity(deviceKey, clients.data, prot.data?.configured, evaluatedIp),
    [seen, deviceKey, clients.data, prot.data?.configured, evaluatedIp],
  );
  const coreReady = clients.data !== undefined && settings.data !== undefined && devices.data !== undefined;
  const coreFailed = clients.error ?? settings.error ?? devices.error ?? prot.error;
  const profilesLoaded = profiles.data !== undefined;
  const compiledClients = React.useMemo(() => (clients.data ? compileClients(clients.data) : null), [clients.data]);
  const namingEntry = React.useMemo((): { entry: ClientDef; matchedBy: "mac" | "source_range" } | null => {
    if (!compiledClients) return null;
    // Resolve the actual current owner by MAC / observed IP rather than trusting a retained
    // Protection.client name whose original source range may have moved away.
    return namingForCompiled(device, compiledClients);
  }, [compiledClients, device]);
  const p = coreReady && prot.data ? protectionOf(prot.data.configured, retainedLoggedClient(device.key), clients.data, profiles.data ?? [], namingEntry) : null;
  const identityNaming = React.useMemo((): DeviceIdentityNaming | null => {
    if (!seen || !compiledClients) return null;
    const configuredClient = p?.source === "client" && p.entry && p.matchedBy ? { entry: p.entry, matchedBy: p.matchedBy } : null;
    return resolveDeviceIdentityNaming(seen, compiledClients, configuredClient);
  }, [seen, compiledClients, p]);
  const passedOverRangeEntries = React.useMemo((): ClientDef[] => {
    if (!compiledClients || !p || p.source === "client") return [];
    const ip = lastIpOf(device);
    if (!ip) return [];
    const out: ClientDef[] = [];
    const seenNames = new Set<string>();
    if (p.entry?.name) seenNames.add(p.entry.name);
    for (const match of rangeMatchesForIp(compiledClients, ip)) {
      const entry = compiledClients.clients[match.index];
      if (!entry?.profile) continue;
      const key = entry.name ?? "";
      if (seenNames.has(key)) continue;
      seenNames.add(key);
      out.push(entry);
    }
    return out;
  }, [compiledClients, p, device]);
  const partial = isDeviceListPartial(devices.data);
  const noAddress = device.addresses.length === 0 && parseIpExact(device.key) === null;
  const hasOtherSlots = React.useMemo(
    () => (compiledClients ? deviceEvalSlots(device, compiledClients).slots.length > 1 : false),
    [device, compiledClients],
  );
  const defaultProfile = settings.data !== undefined ? (settings.data.settings.default_profile ?? null) : undefined;
  const compiledAdmissions = React.useMemo(
    () =>
      compiledClients && coreReady
        ? new CompiledAdmissions(compiledClients, {
            profiles: profiles.data,
            networks: networks.data,
          })
        : null,
    [compiledClients, coreReady, profiles.data, networks.data],
  );
  const primaryMac = deviceMac(device);
  const lastIp = lastIpOf(device);
  const allowUnconfiguredMac = mayCarryUnconfiguredMac(device);
  const prediction = React.useMemo(() => {
    if (!compiledClients || !compiledAdmissions) return null;
    return evaluateAt(compiledClients, compiledAdmissions, primaryMac, lastIp, defaultProfile, {
      allowUnconfiguredMac,
    });
  }, [compiledClients, compiledAdmissions, primaryMac, lastIp, defaultProfile, allowUnconfiguredMac]);
  const variationOverride = React.useMemo(
    () => resolveVariationOverride(prot.data, compiledClients, device.key, seen),
    [prot.data, compiledClients, device.key, seen],
  );
  const variation = React.useMemo(
    () =>
      compiledClients && compiledAdmissions
        ? computeProtectionVariation(
            device,
            compiledClients,
            compiledAdmissions,
            defaultProfile,
            variationOverride.configured,
            variationOverride.inputs,
          )
        : undefined,
    [device, compiledClients, compiledAdmissions, defaultProfile, variationOverride],
  );
  const name = deviceLabel(device);
  return (
    <div className="space-y-4">
      <PageHeader
        title={<SafeText>{name}</SafeText>}
        crumbs={[{ label: "Devices", to: "/devices" }, { label: <SafeText>{name}</SafeText> }]}
        badges={
          <PairBadges label="Device">
            <PairBadge k="Key" mono>
              {device.key}
            </PairBadge>
            {device.edge && (
              <PairBadge k="Edge" to="/edges/$edgeId" params={{ edgeId: device.edge }}>
                {device.edge}
              </PairBadge>
            )}
            {seen?.last_seen && <PairBadge k="Last seen">{formatRelative(seen.last_seen)}</PairBadge>}
            {normalizeMacKey(device.key) && <MacBadges mac={device.key} />}
          </PairBadges>
        }
      />
      {devices.data && !seen && (
        <AttentionCallout
          item={{
            tone: "info",
            title: partial ? "Not in the loaded seen-device list" : "Not in the retained query log",
            effect: partial
              ? `Only the first ${devices.data.items.length} seen devices were loaded from core, so this device may still have retained activity that was not loaded. Its protection below follows from the client list as it is now.`
              : "No logged query from this device is retained, so its addresses and last activity are not known. Its protection below follows from the client list as it is now.",
          }}
        />
      )}
      <Panel title="Protection" description="Which profile this device's queries get, and why.">
        {coreFailed ? (
          <RefetchError error={coreFailed} onRetry={() => void Promise.all([clients.refetch(), profiles.refetch(), settings.refetch(), devices.refetch(), prot.refetch()])} />
        ) : !p ? (
          <LoadingState rows={3} />
        ) : (
          <div className="space-y-4">
            <div className="space-y-2">
              <Why
                p={p}
                profiles={profiles.data}
                admissions={compiledAdmissions}
                primaryMac={primaryMac}
                lastIp={lastIp}
                allowUnconfiguredMac={allowUnconfiguredMac}
                hasReportedMac={Boolean(prot.data?.last_mac)}
                evaluatedIp={evaluatedIp}
                profilesFailed={Boolean(profiles.error)}
                networksFailed={Boolean(networks.error)}
                defaultProfile={defaultProfile}
                noAddress={noAddress}
                hasOtherSlots={hasOtherSlots}
                prediction={prediction}
                variation={variation}
                passedOverRangeEntries={passedOverRangeEntries}
              />
              {prot.data && <Observed answer={prot.data} p={p} />}
              {p.profile && <ProfileSummary profile={p.profile} device={device.key} />}
              {!p.profile && p.profileId && profilesLoaded && (
                <p className="text-small text-critical-foreground">The profile {p.profileId} does not exist.</p>
              )}
              {!p.profile && p.profileId && !profilesLoaded && Boolean(profiles.error) && (
                <p className="text-small text-muted-foreground">Profile details could not be read.</p>
              )}
              <Explain>A listener endpoint that names a profile (a DNS-over-HTTPS path or a DNS-over-TLS name) takes precedence for queries sent to it; what its queries got says where that happened.</Explain>
            </div>
            <div className="border-t pt-3">
              <h3 className="mb-2 text-body font-semibold">Change the profile</h3>
              {profiles.error && !profilesLoaded && (
                <RefetchError error={profiles.error} onRetry={() => void profiles.refetch()} />
              )}
              {!profiles.error && !profilesLoaded && <LoadingState rows={2} />}
              {profiles.data !== undefined && (
                <ChangeProfile
                  key={device.key}
                  device={device}
                  isSeen={Boolean(seen)}
                  evaluatedIp={evaluatedIp}
                  p={p}
                  clients={clients.data ?? []}
                  profiles={profiles.data}
                  devices={devices.data?.items ?? []}
                  partial={partial}
                />
              )}
            </div>
          </div>
        )}
      </Panel>
      {seen && (
        <Panel title="Identity" description="How the edges tell this device from others.">
          <Facts
            items={[
              ["MAC addresses", <DeviceMacs key="macs" device={seen} />],
              ["Source addresses", seen.addresses.length ? <SafeText key="addresses" mono>{seen.addresses.join(", ")}</SafeText> : "—"],
              ["Client entry", <IdentityClientEntry key="client" naming={identityNaming} loading={clients.isPending} error={Boolean(clients.error)} />],
              ["Seen by", seen.edge ? <SafeText key="edge">{seen.edge}</SafeText> : "—"],
            ]}
          />
        </Panel>
      )}
      <QueryPreview key={device.key} device={device.key} edge={device.edge ?? ""} />
      <section aria-label="Activity" className="space-y-3">
        <h2 className="text-section font-semibold">Activity</h2>
        <Activity subject={{ device: deviceKey }} what="The device's activity" />
      </section>
    </div>
  );
}
