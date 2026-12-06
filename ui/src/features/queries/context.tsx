// A query record against today's configuration (DESIGN §6.11): which profile the client list
// gives the source now, and what is known to have changed since the request. Core does not serve
// this yet (API-NEEDS A-17), so both panels say what they compare with and how far they can see;
// neither says the outcome would differ. "With today's lists" answers that for the deciding bundle.
import type * as React from "react";
import { Link } from "@tanstack/react-router";
import { Explain, Facts, Panel } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { useBundleStatuses, useEntities, useSettings } from "@/api/queries";
import type { BundleStatus, ClientDef, ConfigChange, LookupProviderDef, ProfileDef } from "@/api/types";
import { useNewestChanges } from "@/features/profiles/data";
import { effectiveScope } from "@/features/profiles/model";
import { formatTime } from "@/lib/format";
import { normalizeMacKey } from "@/lib/net";
import { chooseProfile, type PassedOver, type PathOutcome, type SingleThrough } from "./chooser";
import type { LogDetail } from "./evidence";

const link = "underline underline-offset-2";

/**
 * How a record's bundle version relates to core's built head. The record carries the first 16
 * hex digits of the head the edge had (picket-api `ids.rs`), or an object of parts while an
 * activation was under way; the status carries the whole head and when it was built.
 *
 * A different head is "built again since" only when core built it after the request (`at`). Built
 * before the request, the edge was behind: a rollout under way, or an edge that was offline.
 */
export function versionAgainstHead(
  recorded: unknown,
  status: Pick<BundleStatus, "head" | "built_at"> | undefined,
  at?: string,
): "same" | "built_again" | "edge_behind" | "differs" | "mid_activation" | "unknown" {
  if (recorded && typeof recorded === "object") return "mid_activation";
  if (typeof recorded !== "string" || !recorded || !status?.head) return "unknown";
  if (status.head.toLowerCase().startsWith(recorded.toLowerCase())) return "same";
  const built = status.built_at ? Date.parse(status.built_at) : NaN;
  const asked = at ? Date.parse(at) : NaN;
  if (Number.isNaN(built) || Number.isNaN(asked)) return "differs";
  return built > asked ? "built_again" : "edge_behind";
}

/**
 * The bundles a profile uses: its allow, block and trial bundles, and the bundles its lookups'
 * scopes name. An edge holds every bundle of its configuration, and a record lists them all.
 */
export function bundlesOfProfile(profile: ProfileDef, providers: LookupProviderDef[]): Set<string> {
  const scopes = (profile.lookup_providers ?? []).flatMap((a) => {
    const s = effectiveScope({ provider: a.provider ?? "", timing: a.timing ?? "before_answer", include_bundles: a.include_bundles ?? [], exclude_bundles: a.exclude_bundles ?? [] }, providers.find((x) => x.id === a.provider));
    return s ? [...s.skips, ...s.onlyIn.flat()] : [...(a.include_bundles ?? []), ...(a.exclude_bundles ?? [])];
  });
  return new Set([...(profile.allow ?? []), ...(profile.block ?? []), ...(profile.trial_bundles ?? []), ...scopes]);
}

/** The profile's journal rows newer than the record, and how far back the rows read reach. */
export function profileChangesSince(changes: ConfigChange[], profile: string, ts: string): { rows: ConfigChange[]; reachesBack: string | null; covers: boolean } {
  const oldest = changes.at(-1)?.at ?? null;
  return {
    rows: changes.filter((c) => c.entity === "profile" && c.entity_id === profile && c.at > ts),
    reachesBack: oldest,
    // Only when the rows read go back past the record is "no change among them" the whole answer.
    covers: oldest !== null && oldest <= ts,
  };
}

/** Why a matching entry was passed over during profile selection. */
function passedWords(x: PassedOver): React.ReactNode {
  if (x.conditionalReason === "mac_entry_only") {
    if (x.why === "no_profile") return "sets no profile.";
    return (
      <>
        sets the profile <SafeText mono>{x.profile ?? ""}</SafeText>, which{" "}
        {x.why === "profile_missing" ? "does not exist." : "does not admit it."}
      </>
    );
  }
  if (x.why === "no_profile") {
    return x.conditionalOnMac ? "sets no profile (reached unless an earlier MAC match supplies the profile)." : "sets no profile.";
  }
  return (
    <>
      sets the profile <SafeText mono>{x.profile ?? ""}</SafeText>, which{" "}
      {x.why === "profile_missing"
        ? x.conditionalOnMac
          ? "does not exist (reached unless an earlier MAC match supplies the profile)."
          : "does not exist."
        : x.conditionalOnMac
          ? x.conditionalReason === "bypassed_by_mac"
            ? "does not admit this address (reached unless an earlier MAC match supplies the profile)."
            : "does not admit this address without a matching MAC."
          : "does not admit it."}
    </>
  );
}

function DescribeSingleThrough({ through }: { through: SingleThrough }) {
  if (through.kind === "mac_entry") {
    return (
      <>
        client entry <SafeText mono>{through.entry}</SafeText> (by MAC)
      </>
    );
  }
  if (through.kind === "range_entry") {
    return (
      <>
        client entry <SafeText mono>{through.entry}</SafeText> (its source range <SafeText mono>{through.range}</SafeText> holds the address)
      </>
    );
  }
  if (through.kind === "mac_or_range_entry") {
    return (
      <>
        client entry <SafeText mono>{through.entry}</SafeText> (MAC or source range <SafeText mono>{through.range}</SafeText>)
      </>
    );
  }
  if (through.kind === "default") return <>the default profile</>;
  return <>no profile</>;
}

const MAX_SHOWN_ALTERNATIVES = 4;

type MacOverride = { profile: string; entry: string; macClient: string };

function samePathOutcome(a: PathOutcome, b: PathOutcome): boolean {
  if (a.profile !== b.profile || Boolean(a.byUnconfiguredMac) !== Boolean(b.byUnconfiguredMac)) return false;
  if (a.through.kind !== b.through.kind) return false;
  if (a.through.kind === "mac_entry" && b.through.kind === "mac_entry") return a.through.entry === b.through.entry;
  if (a.through.kind === "range_entry" && b.through.kind === "range_entry") {
    return a.through.entry === b.through.entry && a.through.range === b.through.range;
  }
  if (a.through.kind === "mac_or_range_entry" && b.through.kind === "mac_or_range_entry") {
    return a.through.entry === b.through.entry && a.through.range === b.through.range;
  }
  return true;
}

function samePathOutcomeList(a: readonly PathOutcome[], b: readonly PathOutcome[]): boolean {
  return a.length === b.length && a.every((x, i) => b[i] !== undefined && samePathOutcome(x, b[i]));
}

function joinOrNodes(nodes: React.ReactNode[], overflowLabel?: string): React.ReactNode {
  if (nodes.length === 0) return null;
  if (nodes.length === 1 && !overflowLabel) return nodes[0];
  if (nodes.length === 2 && !overflowLabel) {
    return (
      <>
        {nodes[0]} or {nodes[1]}
      </>
    );
  }
  return (
    <>
      {nodes.map((node, i) => (
        <span key={i}>
          {i > 0 && (i === nodes.length - 1 && !overflowLabel ? ", or " : ", ")}
          {node}
        </span>
      ))}
      {overflowLabel && `, or ${overflowLabel}`}
    </>
  );
}

function DescribePathOutcome({ outcome }: { outcome: PathOutcome }) {
  if (outcome.profile === null) return <>no profile (refused)</>;
  if (outcome.through.kind === "default") {
    return (
      <>
        the default profile (<SafeText mono>{outcome.profile}</SafeText>)
      </>
    );
  }
  if (outcome.through.kind === "mac_entry" || outcome.through.kind === "range_entry" || outcome.through.kind === "mac_or_range_entry") {
    return (
      <>
        profile <SafeText mono>{outcome.profile}</SafeText> through <DescribeSingleThrough through={outcome.through} />
      </>
    );
  }
  return (
    <>
      profile <SafeText mono>{outcome.profile}</SafeText>
    </>
  );
}

function DescribePathOutcomeList({
  outcomes,
  appliedProfile,
  maxShown = MAX_SHOWN_ALTERNATIVES,
}: {
  outcomes: readonly PathOutcome[];
  appliedProfile?: string | null;
  maxShown?: number;
}) {
  if (outcomes.length <= maxShown) {
    return joinOrNodes(outcomes.map((o, idx) => <DescribePathOutcome key={idx} outcome={o} />));
  }
  const refusals = outcomes.filter((o) => o.profile === null);
  const nonRefusals = outcomes.filter((o) => o.profile !== null);
  const nonRefusalBudget = Math.max(0, maxShown - refusals.length);
  let orderedNonRefusals = nonRefusals;
  if (appliedProfile) {
    const firstMatchIdx = nonRefusals.findIndex((o) => o.profile === appliedProfile);
    if (firstMatchIdx >= nonRefusalBudget) {
      orderedNonRefusals = [
        ...nonRefusals.filter((o) => o.profile === appliedProfile),
        ...nonRefusals.filter((o) => o.profile !== appliedProfile),
      ];
    }
  }
  const shownNonRefusals = orderedNonRefusals.slice(0, nonRefusalBudget);
  const hidden = nonRefusals.length - shownNonRefusals.length;
  if (refusals.length > 0) {
    const nodes: React.ReactNode[] = shownNonRefusals.map((o, idx) => <DescribePathOutcome key={`p-${idx}`} outcome={o} />);
    if (hidden > 0) {
      nodes.push(`${hidden} more ${hidden === 1 ? "alternative" : "alternatives"}`);
    }
    for (let i = 0; i < refusals.length; i++) {
      const r = refusals[i];
      if (r) nodes.push(<DescribePathOutcome key={`r-${i}`} outcome={r} />);
    }
    return joinOrNodes(nodes);
  }
  return joinOrNodes(
    shownNonRefusals.map((o, idx) => <DescribePathOutcome key={idx} outcome={o} />),
    hidden > 0 ? `${hidden} more` : undefined,
  );
}

function DescribeRangeOutcomesClause({
  outcomes,
  appliedProfile,
  prefix,
}: {
  outcomes: readonly PathOutcome[];
  appliedProfile?: string | null;
  prefix: string;
}) {
  if (outcomes.length === 0) return null;
  const unconf = outcomes.filter((o) => o.byUnconfiguredMac);
  const nonUnconf = outcomes.filter((o) => !o.byUnconfiguredMac);
  if (unconf.length === 0) {
    return (
      <>
        {prefix} it gets <DescribePathOutcomeList outcomes={nonUnconf} appliedProfile={appliedProfile} />.
      </>
    );
  }
  return (
    <>
      {prefix} an admitted unconfigured MAC gets <DescribePathOutcomeList outcomes={unconf} appliedProfile={appliedProfile} />
      {nonUnconf.length > 0 && (
        <>
          ; otherwise it gets <DescribePathOutcomeList outcomes={nonUnconf} appliedProfile={appliedProfile} />
        </>
      )}
      .
    </>
  );
}

function DescribePossibleRangeFallbackDependsOnMac({
  fallback,
  appliedProfile,
}: {
  fallback: NonNullable<ReturnType<typeof chooseProfile>["possibleRangeFallback"]>;
  appliedProfile?: string | null;
}) {
  const outcomes = fallback.outcomes ?? [];
  const unconf = outcomes.filter((o) => o.byUnconfiguredMac);
  const nonUnconf = outcomes.filter((o) => !o.byUnconfiguredMac);
  if (unconf.length === 0) {
    return (
      <>
        it depends on the device&apos;s MAC (profile <SafeText mono>{fallback.dependsOnMac?.profile ?? ""}</SafeText> admits an unconfigured MAC
        {nonUnconf.length > 0 && (
          <>
            ; otherwise <DescribePathOutcomeList outcomes={nonUnconf} appliedProfile={appliedProfile} />
          </>
        )}
        )
      </>
    );
  }
  if (unconf.length === 1 && unconf[0]) {
    return (
      <>
        it depends on the device&apos;s MAC (<DescribePathOutcome outcome={unconf[0]} /> admits an unconfigured MAC
        {nonUnconf.length > 0 && (
          <>
            ; otherwise <DescribePathOutcomeList outcomes={nonUnconf} appliedProfile={appliedProfile} />
          </>
        )}
        )
      </>
    );
  }
  return (
    <>
      it depends on the device&apos;s MAC (an admitted unconfigured MAC gets{" "}
      <DescribePathOutcomeList outcomes={unconf} appliedProfile={appliedProfile} />
      {nonUnconf.length > 0 && (
        <>
          ; otherwise <DescribePathOutcomeList outcomes={nonUnconf} appliedProfile={appliedProfile} />
        </>
      )}
      )
    </>
  );
}

function DescribeMacOverride({ override }: { override: MacOverride }) {
  if (override.entry && override.entry === override.macClient) {
    return (
      <>
        listed on another client entry such as <SafeText mono>{override.entry}</SafeText> (profile <SafeText mono>{override.profile}</SafeText>)
      </>
    );
  }
  if (override.entry) {
    return (
      <>
        listed on another client entry such as <SafeText mono>{override.macClient}</SafeText>, giving profile <SafeText mono>{override.profile}</SafeText> through <SafeText mono>{override.entry}</SafeText>
      </>
    );
  }
  return (
    <>
      listed on another client entry such as <SafeText mono>{override.macClient}</SafeText> and admitted by profile <SafeText mono>{override.profile}</SafeText>
    </>
  );
}

function DescribeMacOverrides({
  overrides,
  appliedProfile,
  maxShown = MAX_SHOWN_ALTERNATIVES,
}: {
  overrides: readonly MacOverride[];
  appliedProfile?: string | null;
  maxShown?: number;
}) {
  if (overrides.length === 0) return null;
  const ordered = appliedProfile
    ? [...overrides.filter((o) => o.profile === appliedProfile), ...overrides.filter((o) => o.profile !== appliedProfile)]
    : overrides;
  if (ordered.length === 1 && ordered[0]) {
    return <DescribeMacOverride override={ordered[0]} />;
  }
  const shown = ordered.slice(0, maxShown);
  const hidden = ordered.length - shown.length;
  return (
    <>
      listed on another client entry such as{" "}
      {joinOrNodes(
        shown.map((o, idx) =>
          o.entry && o.entry === o.macClient ? (
            <span key={idx}>
              <SafeText mono>{o.entry}</SafeText> (profile <SafeText mono>{o.profile}</SafeText>)
            </span>
          ) : o.entry ? (
            <span key={idx}>
              <SafeText mono>{o.macClient}</SafeText> (giving profile <SafeText mono>{o.profile}</SafeText> through{" "}
              <SafeText mono>{o.entry}</SafeText>)
            </span>
          ) : (
            <span key={idx}>
              <SafeText mono>{o.macClient}</SafeText> (admitted by profile <SafeText mono>{o.profile}</SafeText>)
            </span>
          ),
        ),
        hidden > 0 ? `${hidden} more configured MAC alternatives` : undefined,
      )}
    </>
  );
}

/** Which profile the client list as it is now gives the record's source, beside the profile the edge applied then. */
export function WhyProfile({ r }: { r: LogDetail }) {
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const settings = useSettings();
  if (!r.profile) return null;
  const ready = clients.data && profiles.data && networks.data && settings.data;
  const failed = clients.error || profiles.error || networks.error || settings.error;
  const notReadyText = failed ? "could not be read" : "reading…";
  const entryByName: ClientDef | undefined = r.device ? clients.data?.find((c) => c.name === r.device) : undefined;
  // From the record's own source address and the name the edge logged, in the edge's order.
  const now = ready ? chooseProfile({ device: r.device, address: r.source_addr }, clients.data, profiles.data, settings.data.settings.default_profile ?? null, networks.data) : null;
  const same = now?.profileId === r.profile;
  const allMacOverrides: readonly MacOverride[] =
    now?.possibleMacOverrides && now.possibleMacOverrides.length > 0
      ? now.possibleMacOverrides
      : now?.possibleMacOverride
        ? [now.possibleMacOverride]
        : [];
  const extraDependsMacOverrides: readonly MacOverride[] = now?.dependsOnMac
    ? allMacOverrides.filter(
        (o) =>
          !(
            now.dependsOnMac?.reason === "hidden_mac" &&
            o.profile === now.dependsOnMac.profile &&
            o.entry === now.dependsOnMac.entry &&
            o.macClient === (now.dependsOnMac.macClient ?? "")
          ),
      )
    : [];
  const admittedNonMacOwnedOutcomes: readonly PathOutcome[] =
    now?.dependsOnMac && now.ownedMacOutcomes
      ? now.ownedMacOutcomes.filter(
          (o) =>
            o.profile === now.dependsOnMac?.profile &&
            !(o.through.kind === "mac_entry" && o.through.entry === now.dependsOnMac.entry),
        )
      : [];
  const otherOwnedMacOutcomes: readonly PathOutcome[] =
    now?.dependsOnMac && now.ownedMacOutcomes
      ? now.ownedMacOutcomes.filter((o) => o.profile !== now.dependsOnMac?.profile)
      : [];
  const feasiblePathMatchesApplied =
    same ||
    Boolean(now?.hasUnknownFeasibleProfile) ||
    (now?.feasibleProfiles !== undefined
      ? now.feasibleProfiles.includes(r.profile)
      : Boolean(now?.dependsOnMac) ||
        now?.possibleRangeFallback?.profile === r.profile ||
        Boolean(now?.possibleRangeFallback?.dependsOnMac) ||
        (now?.possibleMacOverrides?.some((o) => o.profile === r.profile) ?? false) ||
        now?.possibleMacOverride?.profile === r.profile);
  const encrypted = r.proto === "doh" || r.proto === "dot";
  return (
    <Panel title="Why this profile" description="The edge chose the profile when it answered, from the device and the client list it had then. It does not report which entry it used; this compares with the client list as it is now, in the order the edge uses: the entry that lists the device's MAC, then the entries whose source ranges hold the address (the most specific first), then the default profile.">
      <Facts
        items={[
          [
            "Applied then",
            <Link to="/profiles/$profileId" params={{ profileId: r.profile }} className={link}>
              <SafeText>{r.profile}</SafeText>
            </Link>,
          ],
          [
            "Device as the edge named it",
            r.device ? (
              <span>
                <SafeText>{r.device}</SafeText>
                {entryByName ? " (a client entry of that name exists now)" : ready ? " (no client entry has that name now: it is a MAC, or the entry was renamed or removed)" : ""}
              </span>
            ) : (
              "Not identified: only the source address is known"
            ),
          ],
          [
            "By the client list now",
            !ready ? (
              notReadyText
            ) : now?.dependsOnMac ? (
              <span>
                {now.dependsOnMac.reason === "mac_or_range" ? (
                  <>
                    Depends on the device&apos;s MAC, which the record does not hold: <SafeText mono>{now.dependsOnMac.entry}</SafeText> matches both by MAC and by source range, and the profile{" "}
                    <SafeText mono>{now.dependsOnMac.profile}</SafeText> admits by MAC.
                    {otherOwnedMacOutcomes.length > 0 && now.rangeOutcomes && samePathOutcomeList(otherOwnedMacOutcomes, now.rangeOutcomes) ? (
                      <>
                        {" "}Without an admitted MAC of <SafeText mono>{now.dependsOnMac.entry}</SafeText>, it gets{" "}
                        <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={r.profile} />.
                      </>
                    ) : (
                      <>
                        {otherOwnedMacOutcomes.length > 0 && (
                          <>
                            {" "}Another MAC of <SafeText mono>{now.dependsOnMac.entry}</SafeText> gets{" "}
                            <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={r.profile} />.
                          </>
                        )}
                        {now.rangeOutcomes && now.rangeOutcomes.length > 0 && (
                          <DescribeRangeOutcomesClause
                            outcomes={now.rangeOutcomes}
                            appliedProfile={r.profile}
                            prefix=" Without a MAC match,"
                          />
                        )}
                      </>
                    )}
                  </>
                ) : now.dependsOnMac.reason === "mac_or_shadowed_range" ? (
                  <>
                    Depends on the device&apos;s MAC, which the record does not hold: <SafeText mono>{now.dependsOnMac.entry}</SafeText> lists both MACs and a source range covering this address, so a MAC match would{" "}
                    {now.dependsOnMac.profile ? (
                      <>
                        give profile <SafeText mono>{now.dependsOnMac.profile}</SafeText>
                      </>
                    ) : (
                      "refuse queries"
                    )}{" "}
                    while a range match would now{" "}
                    {now.dependsOnMac.altProfile ? (
                      now.dependsOnMac.altEntry ? (
                        <>
                          give profile <SafeText mono>{now.dependsOnMac.altProfile}</SafeText> (through <SafeText mono>{now.dependsOnMac.altEntry}</SafeText>).
                        </>
                      ) : (
                        <>
                          give the default profile (<SafeText mono>{now.dependsOnMac.altProfile}</SafeText>).
                        </>
                      )
                    ) : (
                      "refuse queries."
                    )}
                  </>
                ) : now.dependsOnMac.reason === "unconfigured_mac" ? (
                  <>
                    Depends on the device&apos;s MAC, which the record does not hold: the profile <SafeText mono>{now.dependsOnMac.profile}</SafeText> admits a MAC address that is not listed on another client entry.
                    {now.rangeOutcomes && now.rangeOutcomes.length > 0 && (
                      <DescribeRangeOutcomesClause
                        outcomes={now.rangeOutcomes}
                        appliedProfile={r.profile}
                        prefix=" On the source-range path,"
                      />
                    )}
                    {now.ownedMacOutcomes && now.ownedMacOutcomes.length > 0 && (
                      <>
                        {" "}If the device carries <SafeText mono>{now.dependsOnMac.entry}</SafeText>&apos;s MAC, it gets{" "}
                        <DescribePathOutcomeList outcomes={now.ownedMacOutcomes} appliedProfile={r.profile} />.
                      </>
                    )}
                  </>
                ) : now.dependsOnMac.reason === "hidden_mac" ? (
                  <>
                    The record does not include the device&apos;s MAC. Its MAC could{" "}
                    {now.dependsOnMac.macClient && now.dependsOnMac.entry && now.dependsOnMac.macClient !== now.dependsOnMac.entry ? (
                      <>
                        match another client entry such as <SafeText mono>{now.dependsOnMac.macClient}</SafeText>, giving profile <SafeText mono>{now.dependsOnMac.profile}</SafeText> through <SafeText mono>{now.dependsOnMac.entry}</SafeText>.
                      </>
                    ) : now.dependsOnMac.macClient && !now.dependsOnMac.entry ? (
                      <>
                        match another client entry such as <SafeText mono>{now.dependsOnMac.macClient}</SafeText> and be admitted by profile <SafeText mono>{now.dependsOnMac.profile}</SafeText>.
                      </>
                    ) : now.dependsOnMac.entry ? (
                      <>
                        match another client entry such as <SafeText mono>{now.dependsOnMac.entry}</SafeText> (profile <SafeText mono>{now.dependsOnMac.profile}</SafeText>).
                      </>
                    ) : (
                      <>
                        be admitted by profile <SafeText mono>{now.dependsOnMac.profile}</SafeText>.
                      </>
                    )}
                    {now.rangeOutcomes && now.rangeOutcomes.length > 0 && (
                      <DescribeRangeOutcomesClause
                        outcomes={now.rangeOutcomes}
                        appliedProfile={r.profile}
                        prefix=" Without a matching configured MAC,"
                      />
                    )}
                  </>
                ) : (
                  <>
                    Depends on the device&apos;s MAC, which the record does not hold: the profile <SafeText mono>{now.dependsOnMac.profile}</SafeText> admits some of the MACs of the client entry{" "}
                    <SafeText mono>{now.dependsOnMac.entry}</SafeText>, not all.
                    {admittedNonMacOwnedOutcomes.length > 0 && (
                      <>
                        {" "}An admitted MAC of <SafeText mono>{now.dependsOnMac.entry}</SafeText> gets{" "}
                        <DescribePathOutcomeList outcomes={admittedNonMacOwnedOutcomes} appliedProfile={r.profile} />.
                      </>
                    )}
                    {now.rangeOutcomes && now.rangeOutcomes.length > 0 ? (
                      otherOwnedMacOutcomes.length > 0 && samePathOutcomeList(otherOwnedMacOutcomes, now.rangeOutcomes) ? (
                        <>
                          {" "}Another MAC of <SafeText mono>{now.dependsOnMac.entry}</SafeText>, or a source-range match without{" "}
                          <SafeText mono>{now.dependsOnMac.entry}</SafeText>&apos;s MAC, gets{" "}
                          <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={r.profile} />.
                        </>
                      ) : (
                        <>
                          {otherOwnedMacOutcomes.length > 0 && (
                            <>
                              {" "}Another MAC of <SafeText mono>{now.dependsOnMac.entry}</SafeText> gets{" "}
                              <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={r.profile} />.
                            </>
                          )}
                          <DescribeRangeOutcomesClause
                            outcomes={now.rangeOutcomes}
                            appliedProfile={r.profile}
                            prefix={` If the record matched by source range without ${now.dependsOnMac.entry}'s MAC,`}
                          />
                        </>
                      )
                    ) : (
                      otherOwnedMacOutcomes.length > 0 && (
                        <>
                          {" "}Another MAC of <SafeText mono>{now.dependsOnMac.entry}</SafeText> gets{" "}
                          <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={r.profile} />.
                        </>
                      )
                    )}
                  </>
                )}
                {now.possibleRangeFallback && (
                  <>
                    {" "}If the record was historically named by a source range without that MAC,{" "}
                    {now.possibleRangeFallback.dependsOnMac ? (
                      <>
                        <DescribePossibleRangeFallbackDependsOnMac fallback={now.possibleRangeFallback} appliedProfile={r.profile} />.
                      </>
                    ) : now.possibleRangeFallback.profile ? (
                      <>
                        it now gets profile <SafeText mono>{now.possibleRangeFallback.profile}</SafeText> through <DescribeSingleThrough through={now.possibleRangeFallback.through} />.
                      </>
                    ) : (
                      "it now gets no profile (refused)."
                    )}
                  </>
                )}
                {extraDependsMacOverrides.length > 0 && (
                  <>
                    {" "}If the device&apos;s MAC is instead{" "}
                    <DescribeMacOverrides overrides={extraDependsMacOverrides} appliedProfile={r.profile} />.
                  </>
                )}
              </span>
            ) : now?.profileId ? (
              <span>
                <SafeText>{now.profileId}</SafeText>
                {now.through.kind === "mac_entry" ? (
                  <>
                    , through the client entry <SafeText mono>{now.through.entry}</SafeText> (it lists the device&apos;s MAC)
                  </>
                ) : now.through.kind === "range_entry" ? (
                  <>
                    , through the client entry <SafeText mono>{now.through.entry}</SafeText> (its source range <SafeText mono>{now.through.range}</SafeText> holds the address)
                  </>
                ) : now.through.kind === "mac_or_range_entry" ? (
                  <>
                    , through the client entry <SafeText mono>{now.through.entry}</SafeText> (it lists MACs and its source range <SafeText mono>{now.through.range}</SafeText> holds the address)
                  </>
                ) : now.through.kind === "mac_or_shadowed_range_entry" ? (
                  <>
                    , through either <DescribeSingleThrough through={now.through.macThrough} /> or <DescribeSingleThrough through={now.through.rangeThrough} /> (which entry applies depends on the device&apos;s MAC, which the record does not hold)
                  </>
                ) : (
                  ", the default profile, because no matching client entry supplies a profile on this path"
                )}
                {now.possibleRangeFallback && (
                  <>
                    {" "}— or, if the record was historically named by a source range without that MAC,{" "}
                    {now.possibleRangeFallback.dependsOnMac ? (
                      <DescribePossibleRangeFallbackDependsOnMac fallback={now.possibleRangeFallback} appliedProfile={r.profile} />
                    ) : now.possibleRangeFallback.profile ? (
                      <>
                        profile <SafeText mono>{now.possibleRangeFallback.profile}</SafeText> through <DescribeSingleThrough through={now.possibleRangeFallback.through} />
                      </>
                    ) : (
                      "it now gets no profile (refused)"
                    )}
                  </>
                )}
                {allMacOverrides.length > 0 && (
                  <>
                    {now.possibleRangeFallback
                      ? " — or, if the device's MAC (not held by the record) is now "
                      : " — unless the device's MAC (not held by the record) is now "}
                    <DescribeMacOverrides overrides={allMacOverrides} appliedProfile={r.profile} />
                  </>
                )}
                {allMacOverrides.length === 0 && now.alternateMacAttribution && (
                  <>
                    {" "}(or through{" "}
                    {now.alternateMacAttribution.entry && now.alternateMacAttribution.entry === now.alternateMacAttribution.macClient ? (
                      <>
                        client entry <SafeText mono>{now.alternateMacAttribution.entry}</SafeText> if the device&apos;s MAC, not held by the record, is listed there
                      </>
                    ) : now.alternateMacAttribution.entry ? (
                      <>
                        client entry <SafeText mono>{now.alternateMacAttribution.entry}</SafeText> if the device&apos;s MAC, not held by the record, is listed on <SafeText mono>{now.alternateMacAttribution.macClient}</SafeText>
                      </>
                    ) : (
                      <>
                        the default profile if the device&apos;s MAC, not held by the record, is listed on <SafeText mono>{now.alternateMacAttribution.macClient}</SafeText>
                      </>
                    )}
                    )
                  </>
                )}
              </span>
            ) : allMacOverrides.length > 0 ? (
              <span>
                {now?.possibleRangeFallback ? (
                  <>
                    No profile by MAC entry
                    {now.possibleRangeFallback.dependsOnMac ? (
                      <>
                        {" "}— or, if the record was historically named by a source range without that MAC,{" "}
                        <DescribePossibleRangeFallbackDependsOnMac fallback={now.possibleRangeFallback} appliedProfile={r.profile} />
                      </>
                    ) : now.possibleRangeFallback.profile ? (
                      <>
                        {" "}— or, if the record was historically named by a source range without that MAC, profile <SafeText mono>{now.possibleRangeFallback.profile}</SafeText> through <DescribeSingleThrough through={now.possibleRangeFallback.through} />
                      </>
                    ) : (
                      ""
                    )}
                    , unless the device&apos;s MAC (not held by the record) is now <DescribeMacOverrides overrides={allMacOverrides} appliedProfile={r.profile} />.
                  </>
                ) : (
                  <>
                    No profile by source range (
                    {now?.defaultPassedOver === "not_admitted"
                      ? "the default profile does not admit this address without a matching MAC"
                      : now?.defaultPassedOver === "profile_missing"
                        ? "the default profile does not exist"
                        : "no matching client entry supplies a profile on this path, and no default profile is set"}
                    ), unless the device&apos;s MAC (not held by the record) is now <DescribeMacOverrides overrides={allMacOverrides} appliedProfile={r.profile} />.
                  </>
                )}
              </span>
            ) : now?.possibleRangeFallback && (now.possibleRangeFallback.profile || now.possibleRangeFallback.dependsOnMac) ? (
              <span>
                No profile by MAC entry, unless the record was historically named by a source range without that MAC, in which case{" "}
                {now.possibleRangeFallback.dependsOnMac ? (
                  <>
                    <DescribePossibleRangeFallbackDependsOnMac fallback={now.possibleRangeFallback} appliedProfile={r.profile} />.
                  </>
                ) : (
                  <>
                    it now gets profile <SafeText mono>{now.possibleRangeFallback.profile}</SafeText> through <DescribeSingleThrough through={now.possibleRangeFallback.through} />.
                  </>
                )}
              </span>
            ) : (
              <span>
                No profile: the edge refuses queries from this source.{" "}
                {now?.defaultPassedOver === "not_admitted"
                  ? "The default profile does not admit it."
                  : now?.defaultPassedOver === "profile_missing"
                    ? "The default profile does not exist."
                    : "No matching client entry supplies a profile, and no default profile is set."}
              </span>
            ),
          ],
        ]}
      />
      {ready && now && now.passedOver.length > 0 && (
        <ul className="mt-2 space-y-0.5 text-small text-muted-foreground" aria-label="Client entries passed over">
          {now.passedOver.map((x) => (
            <li key={`${x.entry}:${x.why}:${x.conditionalReason ?? ""}`}>
              {x.conditionalReason === "mac_entry_only" ? (
                <>
                  <SafeText mono>{x.entry}</SafeText> matches only if the device carries its MAC, and {passedWords(x)}
                </>
              ) : (
                <>
                  <SafeText mono>{x.entry}</SafeText> {passedWords(x)}
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      {ready && !feasiblePathMatchesApplied && (
        <Explain className="mt-3">
          This differs from the profile applied then. That does not have to be a change. The client list, a profile&apos;s admitted sources or the default profile may have been edited since.
          {r.device && !normalizeMacKey(r.device) && " The record gives the device name. A client entry that lists MACs is matched using the name the edge logged."}
          {encrypted && " A device using DoH or DoT can also reach a profile's own address."} The device&apos;s page under{" "}
          <Link to="/devices/$deviceKey" params={{ deviceKey: r.device ?? r.source_addr }} className={link}>
            Devices
          </Link>{" "}
          shows what applies to it now.
        </Explain>
      )}
    </Panel>
  );
}

/** What is known to have changed since the request: core's built bundle versions, and the profile's journal rows. */
export function SinceThen({ r }: { r: LogDetail }) {
  const statuses = useBundleStatuses();
  const changes = useNewestChanges(r.profile ?? "", !!r.profile);
  const profiles = useEntities("profiles");
  const providers = useEntities("lookup-providers");
  const recorded = (r.versions as { bundles?: Record<string, unknown> } | null | undefined)?.bundles ?? {};
  const held = Object.keys(recorded);
  // The record lists every bundle the edge held; only the profile's can have decided this request.
  const profile = r.profile ? profiles.data?.find((x) => x.id === r.profile) : undefined;
  const used = profile && providers.data ? bundlesOfProfile(profile, providers.data) : null;
  const ids = used ? held.filter((b) => used.has(b)) : held;
  if (held.length === 0 && !r.profile) return null;
  const since = r.profile && changes.data ? profileChangesSince(changes.data.items, r.profile, r.ts) : null;
  const WORDS = {
    same: "Core's built version is still the one this edge used.",
    built_again: "Core has built it again since.",
    edge_behind: "The edge was using an older version than core had built then.",
    differs: "Core's built version is not the one the edge used; when core built it is not known.",
    mid_activation: "The edge was switching versions when it answered.",
    unknown: "Not known: core has no built version to compare with.",
  } as const;
  return (
    <Panel
      title="Since then"
      description="What is known to have changed after this request. It compares with what core has built, which is not necessarily what the edge runs now, and it does not say whether the decision would differ: “With today's lists” asks that."
    >
      <div className="space-y-3">
        {ids.length > 0 && (
          <ul className="space-y-1 text-body" aria-label="Bundle versions since">
            {ids.map((b) => (
              <li key={b} className="flex flex-wrap items-baseline gap-x-2">
                <Link to="/bundles/$bundleId" params={{ bundleId: b }} className={link}>
                  <SafeText>{b}</SafeText>
                </Link>
                <span className="text-muted-foreground">
                  {statuses.data ? WORDS[versionAgainstHead(recorded[b], statuses.data.find((s) => s.bundle === b), r.ts)] : statuses.error ? "Core's built versions could not be read." : "Reading core's built versions…"}
                </span>
              </li>
            ))}
          </ul>
        )}
        {held.length > 0 && (
          <p className="text-small text-muted-foreground">
            {used
              ? ids.length === 0
                ? `None of the ${held.length === 1 ? "one bundle" : `${held.length} bundles`} the edge held is used by this profile as it is now.`
                : held.length > ids.length
                  ? `The bundles this profile uses now, of the ${held.length} the edge held.`
                  : "Every bundle the edge held is used by this profile."
              : r.profile && profiles.data && !profile
                ? "The profile is not among today's profiles: every bundle the edge held is listed."
                : "Which of them this profile uses is not known yet: every bundle the edge held is listed."}
          </p>
        )}
        {r.profile && (
          <p className="text-body">
            {changes.data === undefined ? (
              changes.error ? (
                "The configuration's history could not be read."
              ) : (
                "Reading the configuration's history…"
              )
            ) : since?.rows[0] ? (
              <>
                The profile <SafeText mono>{r.profile}</SafeText> was changed {since.rows.length === 1 ? "once" : `${since.rows.length} times`} since, last {formatTime(since.rows[0].at)}.{" "}
                <Link to="/profiles/$profileId" params={{ profileId: r.profile }} search={{ tab: "history" } as never} className={link}>
                  Its history
                </Link>
              </>
            ) : since?.covers ? (
              <>
                The profile <SafeText mono>{r.profile}</SafeText> itself has not been changed since.
              </>
            ) : (
              <>
                No change to the profile <SafeText mono>{r.profile}</SafeText> is among the changes read{since?.reachesBack ? ` (they reach back to ${formatTime(since.reachesBack)}, after this request)` : ""}: older ones are in{" "}
                <Link to="/history" className={link}>
                  History
                </Link>
                .
              </>
            )}
          </p>
        )}
        <p className="text-small text-muted-foreground">Not covered: the client list, the default profile, which feeds a bundle holds, forward zones and lookup providers. A change to any of them can also change what a device gets.</p>
      </div>
    </Panel>
  );
}
