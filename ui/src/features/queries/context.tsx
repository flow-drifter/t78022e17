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

function passedNotAdmittedText(x: PassedOver): string {
  if (!x.conditionalOnMac) return "does not admit it.";
  if (x.conditionalReason === "bypassed_by_mac") {
    return "does not admit this address (reached unless an earlier MAC match supplies the profile).";
  }
  return "does not admit this address without a matching MAC.";
}

function passedProfileReason(x: PassedOver): string {
  if (x.why === "profile_missing") {
    return x.conditionalOnMac
      ? "does not exist (reached unless an earlier MAC match supplies the profile)."
      : "does not exist.";
  }
  return passedNotAdmittedText(x);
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
      sets the profile <SafeText mono>{x.profile ?? ""}</SafeText>, which {passedProfileReason(x)}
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
  if (
    a.profile !== b.profile ||
    Boolean(a.byUnconfiguredMac) !== Boolean(b.byUnconfiguredMac) ||
    Boolean(a.afterUnknown) !== Boolean(b.afterUnknown)
  ) {
    return false;
  }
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

interface KeyedNode {
  key: string;
  node: React.ReactNode;
}

function singleThroughKey(through: SingleThrough): string {
  if (through.kind === "mac_entry") return `mac:${through.entry}`;
  if (through.kind === "range_entry") return `range:${through.entry}:${through.range}`;
  if (through.kind === "mac_or_range_entry") return `mor:${through.entry}:${through.range}`;
  return through.kind;
}

function pathOutcomeKey(outcome: PathOutcome): string {
  return `${outcome.profile ?? "none"}:${outcome.byUnconfiguredMac ? "u" : "c"}:${outcome.afterUnknown ? "a" : "d"}:${singleThroughKey(outcome.through)}`;
}

function uniqueKeyed<T>(items: readonly T[], baseKey: (item: T) => string, render: (item: T, key: string) => React.ReactNode): KeyedNode[] {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const base = baseKey(item);
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    const key = seen === 0 ? base : `${base}#${seen}`;
    return { key, node: render(item, key) };
  });
}

function joinOrNodes(items: readonly KeyedNode[], overflowLabel?: string): React.ReactNode {
  if (items.length === 0) return null;
  if (items.length === 1 && !overflowLabel) return items[0]?.node ?? null;
  if (items.length === 2 && !overflowLabel) {
    return (
      <>
        {items[0]?.node} or {items[1]?.node}
      </>
    );
  }
  return (
    <>
      {items.map((item, i) => (
        <span key={item.key}>
          {i > 0 && (i === items.length - 1 && !overflowLabel ? ", or " : ", ")}
          {item.node}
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

function prioritizeAppliedProfile(
  nonRefusals: readonly PathOutcome[],
  appliedProfile: string | null | undefined,
  budget: number,
): readonly PathOutcome[] {
  if (!appliedProfile) return nonRefusals;
  const firstMatchIdx = nonRefusals.findIndex((o) => o.profile === appliedProfile);
  if (firstMatchIdx < budget) return nonRefusals;
  return [
    ...nonRefusals.filter((o) => o.profile === appliedProfile),
    ...nonRefusals.filter((o) => o.profile !== appliedProfile),
  ];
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
    return joinOrNodes(uniqueKeyed(outcomes, pathOutcomeKey, (o) => <DescribePathOutcome outcome={o} />));
  }
  const refusals = outcomes.filter((o) => o.profile === null);
  const nonRefusals = outcomes.filter((o) => o.profile !== null);
  const nonRefusalBudget = Math.max(0, maxShown - refusals.length);
  const orderedNonRefusals = prioritizeAppliedProfile(nonRefusals, appliedProfile, nonRefusalBudget);
  const shownNonRefusals = orderedNonRefusals.slice(0, nonRefusalBudget);
  const hidden = nonRefusals.length - shownNonRefusals.length;
  if (refusals.length > 0) {
    const items = uniqueKeyed(shownNonRefusals, (o) => `p:${pathOutcomeKey(o)}`, (o) => <DescribePathOutcome outcome={o} />);
    if (hidden > 0) {
      items.push({ key: `hidden:${hidden}`, node: `${hidden} more ${hidden === 1 ? "alternative" : "alternatives"}` });
    }
    items.push(...uniqueKeyed(refusals, (r) => `r:${pathOutcomeKey(r)}`, (r) => <DescribePathOutcome outcome={r} />));
    return joinOrNodes(items);
  }
  return joinOrNodes(
    uniqueKeyed(shownNonRefusals, pathOutcomeKey, (o) => <DescribePathOutcome outcome={o} />),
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
  prefix: React.ReactNode;
}) {
  if (outcomes.length === 0) return null;
  const unconf = outcomes.filter((o) => o.byUnconfiguredMac);
  const nonUnconf = outcomes.filter((o) => !o.byUnconfiguredMac);
  const nonUnconfFallback = nonUnconf.some((o) => o.afterUnknown);
  const nonUnconfVerb = nonUnconfFallback
    ? "if earlier candidates with unread network admission do not admit it, it falls back to"
    : "it gets";
  if (unconf.length === 0) {
    return (
      <>
        {prefix} {nonUnconfVerb} <DescribePathOutcomeList outcomes={nonUnconf} appliedProfile={appliedProfile} />.
      </>
    );
  }
  const unconfVerb = unconf.some((o) => o.afterUnknown)
    ? "if earlier candidates with unread network admission do not admit it, an admitted unconfigured MAC falls back to"
    : "an admitted unconfigured MAC gets";
  const otherwiseVerb = nonUnconfFallback
    ? "; otherwise, if earlier candidates with unread network admission do not admit it, it falls back to"
    : "; otherwise it gets";
  return (
    <>
      {prefix} {unconfVerb} <DescribePathOutcomeList outcomes={unconf} appliedProfile={appliedProfile} />
      {nonUnconf.length > 0 && (
        <>
          {otherwiseVerb} <DescribePathOutcomeList outcomes={nonUnconf} appliedProfile={appliedProfile} />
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

function DescribeMacOverrideItem({ override }: { override: MacOverride }) {
  if (override.entry && override.entry === override.macClient) {
    return (
      <>
        <SafeText mono>{override.entry}</SafeText> (profile <SafeText mono>{override.profile}</SafeText>)
      </>
    );
  }
  if (override.entry) {
    return (
      <>
        <SafeText mono>{override.macClient}</SafeText> (giving profile <SafeText mono>{override.profile}</SafeText> through{" "}
        <SafeText mono>{override.entry}</SafeText>)
      </>
    );
  }
  return (
    <>
      <SafeText mono>{override.macClient}</SafeText> (admitted by profile <SafeText mono>{override.profile}</SafeText>)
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
        uniqueKeyed(shown, (o) => `${o.macClient}:${o.entry}:${o.profile}`, (o) => <DescribeMacOverrideItem override={o} />),
        hidden > 0 ? `${hidden} more configured MAC alternatives` : undefined,
      )}
    </>
  );
}

type ChosenNow = ReturnType<typeof chooseProfile>;
type PossibleRangeFallback = NonNullable<ChosenNow["possibleRangeFallback"]>;

function resolveMacOverrides(now: ChosenNow | null): readonly MacOverride[] {
  if (!now) return [];
  if (now.possibleMacOverrides && now.possibleMacOverrides.length > 0) return now.possibleMacOverrides;
  return now.possibleMacOverride ? [now.possibleMacOverride] : [];
}

function MacOrRangeDependsClause({
  entry,
  profile,
  otherOwnedMacOutcomes,
  rangeOutcomes,
  appliedProfile,
}: {
  entry: string;
  profile: string;
  otherOwnedMacOutcomes: readonly PathOutcome[];
  rangeOutcomes: readonly PathOutcome[] | undefined;
  appliedProfile: string;
}) {
  const sharedOtherAndRange = otherOwnedMacOutcomes.length > 0 && rangeOutcomes && samePathOutcomeList(otherOwnedMacOutcomes, rangeOutcomes);
  return (
    <>
      Depends on the device&apos;s MAC, which the record does not hold: <SafeText mono>{entry}</SafeText> matches both by MAC and by source range, and the profile{" "}
      <SafeText mono>{profile}</SafeText> admits by MAC.
      {sharedOtherAndRange ? (
        <>
          {" "}Without an admitted MAC of <SafeText mono>{entry}</SafeText>, it gets{" "}
          <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={appliedProfile} />.
        </>
      ) : (
        <>
          {otherOwnedMacOutcomes.length > 0 && (
            <>
              {" "}Another MAC of <SafeText mono>{entry}</SafeText> gets{" "}
              <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={appliedProfile} />.
            </>
          )}
          {rangeOutcomes && rangeOutcomes.length > 0 && (
            <DescribeRangeOutcomesClause outcomes={rangeOutcomes} appliedProfile={appliedProfile} prefix=" Without a MAC match," />
          )}
        </>
      )}
    </>
  );
}

function ShadowedRangeAltClause({
  altProfile,
  altEntry,
  altUnknown,
}: {
  altProfile?: string | null;
  altEntry?: string | null;
  altUnknown?: boolean;
}) {
  if (altUnknown) return <>not be known yet (admission depends on unread network definitions).</>;
  if (!altProfile) return <>refuse queries.</>;
  if (altEntry) {
    return (
      <>
        give profile <SafeText mono>{altProfile}</SafeText> (through <SafeText mono>{altEntry}</SafeText>).
      </>
    );
  }
  return (
    <>
      give the default profile (<SafeText mono>{altProfile}</SafeText>).
    </>
  );
}

function HiddenMacActionClause({ depends }: { depends: NonNullable<ChosenNow["dependsOnMac"]> }) {
  if (depends.macClient && depends.entry && depends.macClient !== depends.entry) {
    return (
      <>
        match another client entry such as <SafeText mono>{depends.macClient}</SafeText>, giving profile <SafeText mono>{depends.profile}</SafeText> through <SafeText mono>{depends.entry}</SafeText>.
      </>
    );
  }
  if (depends.macClient && !depends.entry) {
    return (
      <>
        match another client entry such as <SafeText mono>{depends.macClient}</SafeText> and be admitted by profile <SafeText mono>{depends.profile}</SafeText>.
      </>
    );
  }
  if (depends.entry) {
    return (
      <>
        match another client entry such as <SafeText mono>{depends.entry}</SafeText> (profile <SafeText mono>{depends.profile}</SafeText>).
      </>
    );
  }
  return (
    <>
      be admitted by profile <SafeText mono>{depends.profile}</SafeText>.
    </>
  );
}

function PartialMacOtherOutcomes({
  entry,
  otherOwnedMacOutcomes,
  rangeOutcomes,
  rangeOutcomesUnknown,
  appliedProfile,
}: {
  entry: string;
  otherOwnedMacOutcomes: readonly PathOutcome[];
  rangeOutcomes: readonly PathOutcome[] | undefined;
  rangeOutcomesUnknown?: boolean;
  appliedProfile: string;
}) {
  if (!rangeOutcomes || rangeOutcomes.length === 0) {
    if (otherOwnedMacOutcomes.length === 0 && !rangeOutcomesUnknown) return null;
    return (
      <>
        {otherOwnedMacOutcomes.length > 0 && (
          <>
            {" "}Another MAC of <SafeText mono>{entry}</SafeText> gets{" "}
            <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={appliedProfile} />.
          </>
        )}
        {rangeOutcomesUnknown && (
          <>
            {" "}If the record matched by source range without <SafeText mono>{entry}</SafeText>&apos;s MAC, admission is not known yet (admission depends on unread network definitions).
          </>
        )}
      </>
    );
  }
  if (otherOwnedMacOutcomes.length > 0 && samePathOutcomeList(otherOwnedMacOutcomes, rangeOutcomes)) {
    return (
      <>
        {" "}Another MAC of <SafeText mono>{entry}</SafeText>, or a source-range match without <SafeText mono>{entry}</SafeText>&apos;s MAC, gets{" "}
        <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={appliedProfile} />.
      </>
    );
  }
  return (
    <>
      {otherOwnedMacOutcomes.length > 0 && (
        <>
          {" "}Another MAC of <SafeText mono>{entry}</SafeText> gets{" "}
          <DescribePathOutcomeList outcomes={otherOwnedMacOutcomes} appliedProfile={appliedProfile} />.
        </>
      )}
      <DescribeRangeOutcomesClause
        outcomes={rangeOutcomes}
        appliedProfile={appliedProfile}
        prefix={
          <>
            {" "}If the record matched by source range without <SafeText mono>{entry}</SafeText>&apos;s MAC,
          </>
        }
      />
    </>
  );
}

function PartialMacDependsBody({
  dep,
  now,
  appliedProfile,
  admittedNonMacOwnedOutcomes,
  otherOwnedMacOutcomes,
}: {
  readonly dep: NonNullable<ChosenNow["dependsOnMac"]>;
  readonly now: ChosenNow;
  readonly appliedProfile: string;
  readonly admittedNonMacOwnedOutcomes: readonly PathOutcome[];
  readonly otherOwnedMacOutcomes: readonly PathOutcome[];
}) {
  return (
    <>
      {dep.otherMacsUnknown ? (
        <>
          Depends on the device&apos;s MAC, which the record does not hold: the profile <SafeText mono>{dep.profile}</SafeText> admits at least one MAC of the client entry{" "}
          <SafeText mono>{dep.entry}</SafeText>, while admission for other MACs of <SafeText mono>{dep.entry}</SafeText> is not known yet (admission depends on unread network definitions).
        </>
      ) : (
        <>
          Depends on the device&apos;s MAC, which the record does not hold: the profile <SafeText mono>{dep.profile}</SafeText> admits some of the MACs of the client entry{" "}
          <SafeText mono>{dep.entry}</SafeText>, not all.
        </>
      )}
      {admittedNonMacOwnedOutcomes.length > 0 && (
        <>
          {" "}An admitted MAC of <SafeText mono>{dep.entry}</SafeText> gets{" "}
          <DescribePathOutcomeList outcomes={admittedNonMacOwnedOutcomes} appliedProfile={appliedProfile} />.
        </>
      )}
      <PartialMacOtherOutcomes
        entry={dep.entry}
        otherOwnedMacOutcomes={otherOwnedMacOutcomes}
        rangeOutcomes={now.rangeOutcomes}
        rangeOutcomesUnknown={now.rangeOutcomesUnknown}
        appliedProfile={appliedProfile}
      />
    </>
  );
}

function UnconfiguredMacDependsBody({
  dep,
  now,
  appliedProfile,
}: {
  readonly dep: NonNullable<ChosenNow["dependsOnMac"]>;
  readonly now: ChosenNow;
  readonly appliedProfile: string;
}) {
  const hasRange = Boolean(now.rangeOutcomes && now.rangeOutcomes.length > 0);
  const hasOwned = Boolean(now.ownedMacOutcomes && now.ownedMacOutcomes.length > 0);
  return (
    <>
      Depends on the device&apos;s MAC, which the record does not hold: the profile <SafeText mono>{dep.profile}</SafeText> admits a MAC address that is not listed on another client entry.
      {hasRange && now.rangeOutcomes && (
        <DescribeRangeOutcomesClause outcomes={now.rangeOutcomes} appliedProfile={appliedProfile} prefix=" On the source-range path," />
      )}
      {!hasRange && now.rangeOutcomesUnknown && (
        <> On the source-range path, admission is not known yet (admission depends on unread network definitions).</>
      )}
      {hasOwned && now.ownedMacOutcomes && (
        <>
          {" "}If the device carries <SafeText mono>{dep.entry}</SafeText>&apos;s MAC, it gets{" "}
          <DescribePathOutcomeList outcomes={now.ownedMacOutcomes} appliedProfile={appliedProfile} />.
        </>
      )}
      {!hasOwned && now.ownedMacOutcomesUnknown && (
        <>
          {" "}If the device carries <SafeText mono>{dep.entry}</SafeText>&apos;s MAC, admission is not known yet (admission depends on unread network definitions).
        </>
      )}
    </>
  );
}

function DependsOnMacBody({
  now,
  appliedProfile,
  admittedNonMacOwnedOutcomes,
  otherOwnedMacOutcomes,
}: {
  now: ChosenNow;
  appliedProfile: string;
  admittedNonMacOwnedOutcomes: readonly PathOutcome[];
  otherOwnedMacOutcomes: readonly PathOutcome[];
}) {
  const dep = now.dependsOnMac;
  if (!dep) return null;
  if (dep.reason === "mac_or_range") {
    return (
      <MacOrRangeDependsClause
        entry={dep.entry}
        profile={dep.profile}
        otherOwnedMacOutcomes={otherOwnedMacOutcomes}
        rangeOutcomes={now.rangeOutcomes}
        appliedProfile={appliedProfile}
      />
    );
  }
  if (dep.reason === "mac_or_shadowed_range") {
    let macOutcomeNode: React.ReactNode;
    if (dep.profile) {
      macOutcomeNode = (
        <>
          give profile <SafeText mono>{dep.profile}</SafeText>
        </>
      );
    } else if (dep.macUnknown) {
      macOutcomeNode = "not be known yet (admission depends on unread network definitions)";
    } else {
      macOutcomeNode = "refuse queries";
    }
    return (
      <>
        Depends on the device&apos;s MAC, which the record does not hold: <SafeText mono>{dep.entry}</SafeText> lists both MACs and a source range covering this address, so a MAC match would{" "}
        {macOutcomeNode} while a range match would now{" "}
        <ShadowedRangeAltClause altProfile={dep.altProfile} altEntry={dep.altEntry} altUnknown={dep.altUnknown} />
      </>
    );
  }
  if (dep.reason === "unconfigured_mac") {
    return <UnconfiguredMacDependsBody dep={dep} now={now} appliedProfile={appliedProfile} />;
  }
  if (dep.reason === "hidden_mac") {
    return (
      <>
        The record does not include the device&apos;s MAC. Its MAC could <HiddenMacActionClause depends={dep} />
        {now.rangeOutcomes && now.rangeOutcomes.length > 0 && (
          <DescribeRangeOutcomesClause outcomes={now.rangeOutcomes} appliedProfile={appliedProfile} prefix=" Without a matching configured MAC," />
        )}
      </>
    );
  }
  return (
    <PartialMacDependsBody
      dep={dep}
      now={now}
      appliedProfile={appliedProfile}
      admittedNonMacOwnedOutcomes={admittedNonMacOwnedOutcomes}
      otherOwnedMacOutcomes={otherOwnedMacOutcomes}
    />
  );
}

function PossibleRangeFallbackOutcome({
  fallback,
  appliedProfile,
  withSubject,
}: {
  fallback: PossibleRangeFallback;
  appliedProfile: string;
  withSubject: boolean;
}) {
  if (fallback.dependsOnMac) {
    return <DescribePossibleRangeFallbackDependsOnMac fallback={fallback} appliedProfile={appliedProfile} />;
  }
  if (fallback.profile) {
    return (
      <>
        {withSubject ? "it now gets profile " : "profile "}
        <SafeText mono>{fallback.profile}</SafeText> through <DescribeSingleThrough through={fallback.through} />
      </>
    );
  }
  if (fallback.hasUnknown) {
    return (
      <>
        {withSubject
          ? "whether a profile applies is not known yet (admission depends on unread network definitions)"
          : "not known yet (admission depends on unread network definitions)"}
      </>
    );
  }
  return <>it now gets no profile (refused)</>;
}

function ProfileThroughClause({ through }: { through: ChosenNow["through"] }) {
  if (through.kind === "mac_entry") {
    return (
      <>
        , through the client entry <SafeText mono>{through.entry}</SafeText> (it lists the device&apos;s MAC)
      </>
    );
  }
  if (through.kind === "range_entry") {
    return (
      <>
        , through the client entry <SafeText mono>{through.entry}</SafeText> (its source range <SafeText mono>{through.range}</SafeText> holds the address)
      </>
    );
  }
  if (through.kind === "mac_or_range_entry") {
    return (
      <>
        , through the client entry <SafeText mono>{through.entry}</SafeText> (it lists MACs and its source range <SafeText mono>{through.range}</SafeText> holds the address)
      </>
    );
  }
  if (through.kind === "mac_or_shadowed_range_entry") {
    return (
      <>
        , through either <DescribeSingleThrough through={through.macThrough} /> or <DescribeSingleThrough through={through.rangeThrough} /> (which entry applies depends on the device&apos;s MAC, which the record does not hold)
      </>
    );
  }
  return <>, the default profile, because no matching client entry supplies a profile on this path</>;
}

function AlternateMacAttributionClause({ alt }: { alt: NonNullable<ChosenNow["alternateMacAttribution"]> }) {
  if (alt.entry && alt.entry === alt.macClient) {
    return (
      <>
        client entry <SafeText mono>{alt.entry}</SafeText> if the device&apos;s MAC, not held by the record, is listed there
      </>
    );
  }
  if (alt.entry) {
    return (
      <>
        client entry <SafeText mono>{alt.entry}</SafeText> if the device&apos;s MAC, not held by the record, is listed on <SafeText mono>{alt.macClient}</SafeText>
      </>
    );
  }
  return (
    <>
      the default profile if the device&apos;s MAC, not held by the record, is listed on <SafeText mono>{alt.macClient}</SafeText>
    </>
  );
}

function defaultPassedOverReason(reason: ChosenNow["defaultPassedOver"], inline: boolean): string {
  if (reason === "not_admitted") {
    return inline
      ? "the default profile does not admit this address without a matching MAC"
      : "The default profile does not admit it.";
  }
  if (reason === "profile_missing") {
    return inline ? "the default profile does not exist" : "The default profile does not exist.";
  }
  return inline
    ? "no matching client entry supplies a profile on this path, and no default profile is set"
    : "No matching client entry supplies a profile, and no default profile is set.";
}

function hasDecidedRangeFallback(now: ChosenNow | null): boolean {
  const fb = now?.possibleRangeFallback;
  if (!now || !fb) return false;
  return Boolean(fb.profile || fb.dependsOnMac || (now.macPathUnknown && !fb.hasUnknown));
}

function NoProfileWithOverridesFact({
  now,
  appliedProfile,
  allMacOverrides,
}: {
  now: ChosenNow | null;
  appliedProfile: string;
  allMacOverrides: readonly MacOverride[];
}) {
  if (now?.possibleRangeFallback) {
    const fb = now.possibleRangeFallback;
    const macLead = now.macPathUnknown
      ? "Profile by MAC entry is not known yet (admission depends on unread network definitions)"
      : "No profile by MAC entry";
    const overrideJoin = now.macPathUnknown
      ? ", or if the device's MAC (not held by the record) is now "
      : ", unless the device's MAC (not held by the record) is now ";
    return (
      <span>
        {macLead}
        {hasDecidedRangeFallback(now) && (
          <>
            {" "}— or, if the record was historically named by a source range without that MAC,{" "}
            <PossibleRangeFallbackOutcome fallback={fb} appliedProfile={appliedProfile} withSubject={false} />
          </>
        )}
        {overrideJoin}
        <DescribeMacOverrides overrides={allMacOverrides} appliedProfile={appliedProfile} />.
      </span>
    );
  }
  if (now?.macPathUnknown || now?.rangePathUnknown) {
    const lead = now.macPathUnknown
      ? "Profile by MAC entry or source range is not known yet (admission depends on unread network definitions)"
      : "Profile by source range is not known yet (admission depends on unread network definitions)";
    return (
      <span>
        {lead}, though if the device&apos;s MAC (not held by the record) is now{" "}
        <DescribeMacOverrides overrides={allMacOverrides} appliedProfile={appliedProfile} />.
      </span>
    );
  }
  return (
    <span>
      No profile by source range ({defaultPassedOverReason(now?.defaultPassedOver, true)}), unless the device&apos;s MAC (not held by the record) is now{" "}
      <DescribeMacOverrides overrides={allMacOverrides} appliedProfile={appliedProfile} />.
    </span>
  );
}

function NoProfileClientListFact({
  now,
  notReadyText,
  appliedProfile,
  allMacOverrides,
}: {
  readonly now: ChosenNow | null;
  readonly notReadyText: string;
  readonly appliedProfile: string;
  readonly allMacOverrides: readonly MacOverride[];
}) {
  if (allMacOverrides.length > 0) {
    return <NoProfileWithOverridesFact now={now} appliedProfile={appliedProfile} allMacOverrides={allMacOverrides} />;
  }
  if (now?.possibleRangeFallback && hasDecidedRangeFallback(now)) {
    return (
      <span>
        {now.macPathUnknown
          ? "Profile by MAC entry is not known yet (admission depends on unread network definitions); if the record was historically named by a source range without that MAC, "
          : "No profile by MAC entry, unless the record was historically named by a source range without that MAC, in which case "}
        <PossibleRangeFallbackOutcome fallback={now.possibleRangeFallback} appliedProfile={appliedProfile} withSubject />.
      </span>
    );
  }
  if (now?.hasUnknownFeasibleProfile) {
    return <>{notReadyText}</>;
  }
  return (
    <span>
      No profile: the edge refuses queries from this source. {defaultPassedOverReason(now?.defaultPassedOver, false)}
    </span>
  );
}

function CurrentClientListFact({
  ready,
  notReadyText,
  now,
  appliedProfile,
  allMacOverrides,
  extraDependsMacOverrides,
  admittedNonMacOwnedOutcomes,
  otherOwnedMacOutcomes,
}: {
  ready: boolean;
  notReadyText: string;
  now: ChosenNow | null;
  appliedProfile: string;
  allMacOverrides: readonly MacOverride[];
  extraDependsMacOverrides: readonly MacOverride[];
  admittedNonMacOwnedOutcomes: readonly PathOutcome[];
  otherOwnedMacOutcomes: readonly PathOutcome[];
}) {
  if (!ready) return <>{notReadyText}</>;
  if (now?.dependsOnMac) {
    return (
      <span>
        <DependsOnMacBody
          now={now}
          appliedProfile={appliedProfile}
          admittedNonMacOwnedOutcomes={admittedNonMacOwnedOutcomes}
          otherOwnedMacOutcomes={otherOwnedMacOutcomes}
        />
        {now.possibleRangeFallback && (
          <>
            {" "}If the record was historically named by a source range without that MAC,{" "}
            <PossibleRangeFallbackOutcome fallback={now.possibleRangeFallback} appliedProfile={appliedProfile} withSubject />.
          </>
        )}
        {extraDependsMacOverrides.length > 0 && (
          <>
            {" "}If the device&apos;s MAC is instead <DescribeMacOverrides overrides={extraDependsMacOverrides} appliedProfile={appliedProfile} />.
          </>
        )}
      </span>
    );
  }
  if (now?.profileId) {
    return (
      <span>
        <SafeText>{now.profileId}</SafeText>
        <ProfileThroughClause through={now.through} />
        {now.possibleRangeFallback && (
          <>
            {" "}— or, if the record was historically named by a source range without that MAC,{" "}
            <PossibleRangeFallbackOutcome fallback={now.possibleRangeFallback} appliedProfile={appliedProfile} withSubject={false} />
          </>
        )}
        {allMacOverrides.length > 0 && (
          <>
            {now.possibleRangeFallback
              ? " — or, if the device's MAC (not held by the record) is now "
              : " — unless the device's MAC (not held by the record) is now "}
            <DescribeMacOverrides overrides={allMacOverrides} appliedProfile={appliedProfile} />
          </>
        )}
        {allMacOverrides.length === 0 && now.alternateMacAttribution && (
          <>
            {" "}(or through <AlternateMacAttributionClause alt={now.alternateMacAttribution} />)
          </>
        )}
      </span>
    );
  }
  return (
    <NoProfileClientListFact
      now={now}
      notReadyText={notReadyText}
      appliedProfile={appliedProfile}
      allMacOverrides={allMacOverrides}
    />
  );
}

function computeWhyProfileDerived(now: ChosenNow | null, appliedProfile: string) {
  const allMacOverrides = resolveMacOverrides(now);
  const dep = now?.dependsOnMac;
  const extraDependsMacOverrides: readonly MacOverride[] = dep
    ? allMacOverrides.filter(
        (o) =>
          !(
            dep.reason === "hidden_mac" &&
            o.profile === dep.profile &&
            o.entry === dep.entry &&
            o.macClient === (dep.macClient ?? "")
          ),
      )
    : [];
  const owned = dep && now.ownedMacOutcomes ? now.ownedMacOutcomes : [];
  const admittedNonMacOwnedOutcomes = owned.filter(
    (o) => o.profile === dep?.profile && !(o.through.kind === "mac_entry" && o.through.entry === dep.entry),
  );
  const otherOwnedMacOutcomes = owned.filter((o) => o.profile !== dep?.profile);
  const feasiblePathMatchesApplied = matchesAppliedProfile(now, appliedProfile);
  return {
    allMacOverrides,
    extraDependsMacOverrides,
    admittedNonMacOwnedOutcomes,
    otherOwnedMacOutcomes,
    feasiblePathMatchesApplied,
  };
}

function matchesAppliedProfile(now: ChosenNow | null, appliedProfile: string): boolean {
  if (!now) return false;
  if (now.profileId === appliedProfile || Boolean(now.hasUnknownFeasibleProfile)) return true;
  if (now.feasibleProfiles !== undefined) return now.feasibleProfiles.includes(appliedProfile);
  return (
    Boolean(now.dependsOnMac) ||
    now.possibleRangeFallback?.profile === appliedProfile ||
    Boolean(now.possibleRangeFallback?.dependsOnMac) ||
    (now.possibleMacOverrides?.some((o) => o.profile === appliedProfile) ?? false) ||
    now.possibleMacOverride?.profile === appliedProfile
  );
}

function deviceNameStatusSuffix(entryByName: ClientDef | undefined, ready: boolean): string {
  if (entryByName) return " (a client entry of that name exists now)";
  if (ready) return " (no client entry has that name now: it is a MAC, or the entry was renamed or removed)";
  return "";
}

function resolveWhyProfileState(
  r: LogDetail,
  clientsData: ClientDef[] | undefined,
  profilesData: ReturnType<typeof useEntities<"profiles">>["data"],
  settingsData: ReturnType<typeof useSettings>["data"],
  networksData: ReturnType<typeof useEntities<"networks">>["data"],
  networksError: boolean,
): { now: ChosenNow | null; ready: boolean; canCompareDifference: boolean } {
  if (!clientsData || !profilesData || !settingsData) return { now: null, ready: false, canCompareDifference: false };
  if (networksData === undefined && !networksError) return { now: null, ready: false, canCompareDifference: false };
  // From the record's own source address and the name the edge logged, in the edge's order.
  // When /networks fails, still run the chooser so outcomes decidable without the network catalog
  // (including confirmed refusals and resolved MAC paths whose shadowed range path is unread) stay
  // visible, while keeping the difference notice suppressed whenever any feasible path is unread.
  const now = chooseProfile(
    { device: r.device, address: r.source_addr },
    clientsData,
    profilesData,
    settingsData.settings.default_profile ?? null,
    networksData,
  );
  const fullyDecided = !now.hasUnknownFeasibleProfile;
  const hasKnownPath =
    now.profileId !== null ||
    now.dependsOnMac !== undefined ||
    hasDecidedRangeFallback(now) ||
    resolveMacOverrides(now).length > 0;
  return {
    now,
    ready: networksData !== undefined || fullyDecided || hasKnownPath,
    canCompareDifference: fullyDecided,
  };
}

/** Which profile the client list as it is now gives the record's source, beside the profile the edge applied then. */
export function WhyProfile({ r }: { r: LogDetail }) {
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const settings = useSettings();
  if (!r.profile) return null;
  const failed = Boolean(clients.error || profiles.error || networks.error || settings.error);
  const notReadyText = failed ? "could not be read" : "reading…";
  const entryByName: ClientDef | undefined = r.device ? clients.data?.find((c) => c.name === r.device) : undefined;
  const { now, ready, canCompareDifference } = resolveWhyProfileState(r, clients.data, profiles.data, settings.data, networks.data, Boolean(networks.error));
  const derived = computeWhyProfileDerived(now, r.profile);
  const encrypted = r.proto === "doh" || r.proto === "dot";
  const deviceStatusSuffix = deviceNameStatusSuffix(entryByName, ready);
  return (
    <Panel title="Why this profile" description="The edge chose the profile when it answered, from the device and the client list it had then. It does not report which entry it used; this compares with the client list as it is now, in the order the edge uses: the entry that lists the device's MAC, then the entries whose source ranges hold the address (the most specific first), then the default profile.">
      <Facts
        items={[
          [
            "Applied then",
            <Link key="applied" to="/profiles/$profileId" params={{ profileId: r.profile }} className={link}>
              <SafeText>{r.profile}</SafeText>
            </Link>,
          ],
          [
            "Device as the edge named it",
            r.device ? (
              <span key="device">
                <SafeText>{r.device}</SafeText>
                {deviceStatusSuffix}
              </span>
            ) : (
              "Not identified: only the source address is known"
            ),
          ],
          [
            "By the client list now",
            <CurrentClientListFact
              key="now"
              ready={ready}
              notReadyText={notReadyText}
              now={now}
              appliedProfile={r.profile}
              allMacOverrides={derived.allMacOverrides}
              extraDependsMacOverrides={derived.extraDependsMacOverrides}
              admittedNonMacOwnedOutcomes={derived.admittedNonMacOwnedOutcomes}
              otherOwnedMacOutcomes={derived.otherOwnedMacOutcomes}
            />,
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
      {canCompareDifference && !derived.feasiblePathMatchesApplied && (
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
