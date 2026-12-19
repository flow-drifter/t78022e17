import { useState } from "react";
import { ShieldBan, ShieldCheck } from "lucide-react";
import { useEntities } from "@/api/queries/entities";
import { useAppendFeedLines } from "@/api/queries/lists";
import type { BundleDef, BundleFeed, FeedDef, LogRecord, ProfileDef } from "@/api/types";
import { ruleFor, ruleReach, ruleSafe, type Action, type RuleReach } from "@/features/bundles/rule";
import { escapeControl } from "@/lib/text";
import { Choice, FactList, Note, PanelAction, UnavailableAction } from "../../console/primitives";
import { timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

export type PermanentRuleType = "dns" | "ip";

export interface ManualRuleDestination {
  feed: FeedDef & { id: string };
  reach: RuleReach;
  uncovered: RuleReach["profiles"];
  preferred: number;
  effectiveBundles: string[];
  effectiveProfiles: string[];
}

const IPV4_LITERAL = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function ruleTypeForTarget(target: string): PermanentRuleType {
  if (!IPV4_LITERAL.test(target)) return "dns";
  const octets = target.split(".").map(Number);
  return octets.every((n) => n >= 0 && n <= 255) ? "ip" : "dns";
}

/**
 * Effective rule types a bundle takes from a feed, combining the feed's storage modes with the
 * bundle member's optional `rule_types` restriction (matching Core `compiler/spec.rs`).
 */
export function effectiveMemberRuleTypes(
  feed: FeedDef | undefined,
  member?: Pick<BundleFeed, "rule_types">,
): ("dns" | "ip" | "browser")[] {
  const feedActive: ("dns" | "ip" | "browser")[] = [];
  if (feed?.modes?.dns?.mode !== "drop") feedActive.push("dns");
  if (feed?.modes?.ip?.mode !== "drop") feedActive.push("ip");
  if (feed?.modes?.browser?.mode !== "drop") feedActive.push("browser");
  const allowed = member?.rule_types;
  if (!allowed || allowed.length === 0) return feedActive;
  return feedActive.filter((rt) => allowed.includes(rt));
}

export function bundleTakesFeedRuleType(
  bundle: BundleDef,
  feed: FeedDef | undefined,
  feedId: string,
  ruleType: PermanentRuleType,
): boolean {
  const member = (bundle.feeds ?? []).find((f) => f.feed === feedId);
  if (!member) return false;
  return effectiveMemberRuleTypes(feed, member).includes(ruleType);
}

function preferredFeedRank(feedId: string, action: Action): number {
  if (feedId === `manual-${action}`) return 0;
  if (feedId === "manual-block") return 1;
  return 2;
}

function feedAcceptsRuleType(feed: FeedDef, ruleType: PermanentRuleType): boolean {
  return ruleType === "ip" ? feed.modes?.ip?.mode !== "drop" : feed.modes?.dns?.mode !== "drop";
}

function addAllowElsewhereReach(
  elsewhere: RuleReach["elsewhere"],
  bundles: Set<string>,
  profiles: Set<string>,
) {
  for (const item of elsewhere) {
    if ((item.bundle.purpose ?? "block") !== "block" || !item.bundle.id) continue;
    bundles.add(item.bundle.id);
    for (const p of item.profiles) {
      if (p.id) profiles.add(p.id);
    }
  }
}

function effectiveReachBundleAndProfileIds(action: Action, reach: RuleReach): {
  bundleIds: string[];
  profileIds: string[];
} {
  const bundles = new Set<string>(reach.bundles.map((b) => b.id).filter((id): id is string => Boolean(id)));
  const profiles = new Set<string>(
    reach.profiles.map(({ profile }) => profile.id).filter((id): id is string => Boolean(id)),
  );
  if (action === "allow") {
    addAllowElsewhereReach(reach.elsewhere, bundles, profiles);
  }
  return {
    bundleIds: [...bundles].toSorted((a, b) => a.localeCompare(b)),
    profileIds: [...profiles].toSorted((a, b) => a.localeCompare(b)),
  };
}

function destinationMatchesContext(
  action: Action,
  reach: RuleReach,
  profiles: readonly ProfileDef[],
  log?: Pick<LogRecord, "profile" | "reason">,
  blockingReach?: RuleReach,
): { matches: boolean; uncovered: RuleReach["profiles"] } {
  const direct = new Set(reach.profiles.map(({ profile }) => profile.id));
  const exceptions = new Set(
    reach.elsewhere
      .filter(({ bundle }) => action === "allow" && (bundle.purpose ?? "block") === "block")
      .map(({ bundle }) => bundle.id),
  );
  if (log) {
    const blockedBy = (log.reason as { bundle?: string } | null | undefined)?.bundle;
    const local =
      Boolean(blockedBy) &&
      exceptions.has(blockedBy) &&
      profiles.some((p) => p.id === log.profile && (p.block ?? []).includes(blockedBy ?? ""));
    return { matches: local || direct.has(log.profile ?? ""), uncovered: [] };
  }
  if (blockingReach) {
    const coversProfile = blockingReach.profiles.some(({ profile }) => direct.has(profile.id));
    const coversBundle = blockingReach.bundles.some((b) => exceptions.has(b.id));
    if (!coversProfile && !coversBundle) return { matches: false, uncovered: [] };
    const uncovered = blockingReach.profiles.filter(
      ({ profile }) =>
        !direct.has(profile.id) &&
        blockingReach.bundles.some((b) => (profile.block ?? []).includes(b.id ?? "") && !exceptions.has(b.id)),
    );
    return { matches: true, uncovered };
  }
  return { matches: true, uncovered: [] };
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
  log?: Pick<LogRecord, "profile" | "reason">,
  blockingReach?: RuleReach,
  ruleType: PermanentRuleType = "dns",
): ManualRuleDestination[] {
  const policyBundles = bundles.filter((b) => (b.purpose ?? "block") === "block" || b.purpose === "allow");
  const out: ManualRuleDestination[] = [];

  for (const feed of feeds) {
    const feedId = feed.id;
    if (!feedId || feed.provider || (feed.format ?? "adblock") !== "adblock") continue;
    if (feed.enabled === false || !feedAcceptsRuleType(feed, ruleType)) continue;

    const effectiveBundles = policyBundles.filter((b) => bundleTakesFeedRuleType(b, feed, feedId, ruleType));
    const reach = ruleReach(action, feedId, effectiveBundles, [...profiles]);
    const check = destinationMatchesContext(action, reach, profiles, log, blockingReach);
    if (!check.matches) continue;

    const ids = effectiveReachBundleAndProfileIds(action, reach);
    out.push({
      feed: feed as FeedDef & { id: string },
      reach,
      uncovered: check.uncovered,
      preferred: preferredFeedRank(feedId, action),
      effectiveBundles: ids.bundleIds,
      effectiveProfiles: ids.profileIds,
    });
  }

  return out.toSorted((a, b) => a.uncovered.length - b.uncovered.length || a.preferred - b.preferred);
}

function profileListText(profiles: readonly ProfileDef[]): string {
  return profiles.map((p) => escapeControl(p.name || p.id || "")).join(", ");
}

function sameStringList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function RuleReachSummary({
  action,
  reach,
  uncovered,
}: {
  action: Action;
  reach: RuleReach;
  uncovered: RuleReach["profiles"];
}) {
  const block = action === "block";
  return (
    <>
      {reach.bundles.map((bundle) => {
        const users = reach.profiles
          .filter(({ profile }) => ((block ? profile.block : profile.allow) ?? []).includes(bundle.id ?? ""))
          .map(({ profile }) => profile);
        if (users.length === 0) return null;
        return (
          <FactList
            key={bundle.id}
            rows={[
              { label: block ? "Block bundle" : "Allow bundle", value: escapeControl(bundle.name || bundle.id || "") },
              { label: "Used by", value: profileListText(users) },
            ]}
          />
        );
      })}
      {reach.elsewhere.map(({ bundle, what, profiles }) =>
        !block && (bundle.purpose ?? "block") === "block" ? (
          <FactList
            key={bundle.id}
            rows={[
              { label: "Exception in", value: `${escapeControl(bundle.name || bundle.id || "")} only` },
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
  bundleIds: string[];
  profileIds: string[];
  openedAtMs: number;
}

function makeReviewedSnapshot(choice: ManualRuleDestination): ReviewedSnapshot {
  return {
    feedId: choice.feed.id,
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

function permanentRuleLabel(block: boolean, hasLog: boolean): string {
  if (!hasLog) return "Allow permanently…";
  return block ? "Block" : "Allow permanently";
}

function unavailableRuleReason(safe: boolean, loading: boolean): string {
  if (!safe) return "This name cannot be added as a rule.";
  if (loading) return "Loading manual feeds…";
  return "No compatible enabled manual Adblock feed covers this profile.";
}

function aggregateExpireAfter(choice: ManualRuleDestination | undefined, ruleType: PermanentRuleType): string | undefined {
  if (!choice) return undefined;
  const spec = ruleType === "ip" ? choice.feed.modes?.ip : choice.feed.modes?.dns;
  return spec?.mode === "aggregate" ? (spec.expire_after ?? undefined) : undefined;
}

function ReachChangedNotice({
  activeChoice,
  fallbackChoice,
  onPin,
}: {
  activeChoice: ManualRuleDestination | undefined;
  fallbackChoice: ManualRuleDestination | undefined;
  onPin: (choice: ManualRuleDestination) => void;
}) {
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
  return (
    <Note severity="warning" title="Destination reach changed" action={actionControl}>
      <p>
        {activeChoice
          ? "The bundles or profiles reached by this feed changed since you opened this dialog."
          : "The selected manual feed is no longer eligible for this rule."}
      </p>
    </Note>
  );
}

function DestinationPicker({
  activeChoice,
  choices,
  choosing,
  onStartChoosing,
  onSelect,
}: {
  activeChoice: ManualRuleDestination;
  choices: readonly ManualRuleDestination[];
  choosing: boolean;
  onStartChoosing: () => void;
  onSelect: (choice: ManualRuleDestination) => void;
}) {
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

async function submitPermanentRule(opts: {
  safe: boolean;
  expiresAt: string | null | undefined;
  reviewed: ReviewedSnapshot | null;
  activeChoice: ManualRuleDestination | undefined;
  reachChanged: boolean;
  action: Action;
  ruleType: PermanentRuleType;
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
  if (!opts.reviewed || !opts.activeChoice || opts.reachChanged) {
    throw new Error(
      "Destination eligibility or bundle reach changed while this panel was open. Review the updated reach before saving.",
    );
  }
  try {
    await opts.appendLines.mutateAsync({
      id: opts.activeChoice.feed.id,
      lines: [opts.line],
      query: {
        expect_action: opts.action,
        expect_rule_type: opts.ruleType,
        expect_bundles: opts.reviewed.bundleIds.join(","),
        expect_profiles: opts.reviewed.profileIds.join(","),
      },
    });
    opts.notify(`Rule added to ${opts.activeChoice.feed.name || opts.activeChoice.feed.id}`);
  } catch (e) {
    throw new Error(mapWriteError(e).message, { cause: e });
  }
}

function PermanentRuleDialogBody({
  cleanName,
  ruleType,
  line,
  action,
  expiresAt,
  sourceExpired,
  feedExpire,
  reachChanged,
  activeChoice,
  choices,
  choosing,
  onStartChoosing,
  onPin,
}: {
  cleanName: string;
  ruleType: PermanentRuleType;
  line: string;
  action: Action;
  expiresAt: string | null | undefined;
  sourceExpired: boolean;
  feedExpire: string | undefined;
  reachChanged: boolean;
  activeChoice: ManualRuleDestination | undefined;
  choices: readonly ManualRuleDestination[];
  choosing: boolean;
  onStartChoosing: () => void;
  onPin: (choice: ManualRuleDestination) => void;
}) {
  return (
    <>
      <div className="rule-summary">
        <strong>{escapeControl(cleanName)}</strong>
        <small>{ruleType === "ip" ? "IPv4 address" : "Includes subdomains"} · Permanent (no expiry)</small>
        <code className="rule">{escapeControl(line)}</code>
      </div>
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
      {reachChanged && (
        <ReachChangedNotice activeChoice={activeChoice} fallbackChoice={choices[0]} onPin={onPin} />
      )}
      {activeChoice && (
        <>
          <DestinationPicker
            activeChoice={activeChoice}
            choices={choices}
            choosing={choosing}
            onStartChoosing={onStartChoosing}
            onSelect={onPin}
          />
          <RuleReachSummary action={action} reach={activeChoice.reach} uncovered={activeChoice.uncovered} />
        </>
      )}
    </>
  );
}

export function LivePermanentRule({
  action,
  name,
  literalRule,
  log,
  blockingReach,
  expiresAt,
}: {
  action: Action;
  name: string;
  literalRule?: string;
  log?: Pick<LogRecord, "profile" | "reason">;
  blockingReach?: RuleReach;
  /** Optional expiry timestamp of a temporary allow being promoted, revalidated before write. */
  expiresAt?: string | null;
}) {
  const { notify } = useLiveSession();
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const profilesQuery = useEntities("profiles");
  const appendLines = useAppendFeedLines();

  const [choosing, setChoosing] = useState(false);
  const [reviewed, setReviewed] = useState<ReviewedSnapshot | null>(null);

  const cleanName = name.replace(/\.$/, "");
  const safe = ruleSafe(cleanName);
  const ruleType = ruleTypeForTarget(cleanName);
  const line = literalRule || ruleFor(action, cleanName);
  const block = action === "block";
  const actionCopy = block
    ? { icon: <ShieldBan />, title: "New block rule", submit: "Add block rule" }
    : { icon: <ShieldCheck />, title: "New allow rule", submit: "Add allow rule" };
  const label = permanentRuleLabel(block, Boolean(log));

  const choices = eligibleLiveManualFeeds(
    feedsQuery.data ?? [],
    bundlesQuery.data ?? [],
    profilesQuery.data ?? [],
    action,
    log,
    blockingReach,
    ruleType,
  );

  // When a confirmation panel is open, pin the reviewed destination rather than silently switching
  // to another feed if background refreshes invalidate the chosen one.
  const activeChoice = reviewed ? choices.find((c) => c.feed.id === reviewed.feedId) : choices[0];
  const reachChanged = hasReachChanged(reviewed, activeChoice);
  const loading = feedsQuery.isPending || bundlesQuery.isPending || profilesQuery.isPending;

  if (!safe || (!reviewed && !activeChoice)) {
    if (!log) return null;
    return (
      <UnavailableAction reason={unavailableRuleReason(safe, loading)}>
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
  const submitDisabled = !activeChoice || reachChanged || sourceExpired || appendLines.isPending;

  return (
    <PanelAction
      label={label}
      hint={`Review a rule to ${action} this ${targetDesc} and see which profiles it affects.`}
      compact={!log}
      icon={log ? actionCopy.icon : undefined}
      title={actionCopy.title}
      submit={actionCopy.submit}
      submitDisabled={submitDisabled}
      onOpen={() => {
        setChoosing(false);
        pinChoice(choices[0]);
      }}
      apply={() =>
        submitPermanentRule({
          safe,
          expiresAt,
          reviewed,
          activeChoice,
          reachChanged,
          action,
          ruleType,
          line,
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
        expiresAt={expiresAt}
        sourceExpired={sourceExpired}
        feedExpire={feedExpire}
        reachChanged={reachChanged}
        activeChoice={activeChoice}
        choices={choices}
        choosing={choosing}
        onStartChoosing={() => setChoosing(true)}
        onPin={pinChoice}
      />
    </PanelAction>
  );
}
