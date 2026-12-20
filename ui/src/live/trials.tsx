import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, FlaskConical } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import {
  useKeepProfileTrial,
  usePromoteProfileTrial,
  useStartProfileTrial,
  useStopProfileTrial,
  useTrialResults,
} from "@/api/queries/lists";
import type { BundleDef, FeedDef, ProfileDef, TrialOutcome, TrialResults } from "@/api/types";
import { QUERY_LOG } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Action, Choice, FactList, Note, PanelAction, Section, State } from "../../console/primitives";
import { fmt, type Go, type LiveFilters } from "../../console/routes";
import { timestamp } from "../../console/time";
import { bundleAcceptsFormat } from "./download-url";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

export const TRIAL_BUNDLE_LIMIT = 64;

function useProfileResolvedRevision(profileId: string | undefined, enabled = true) {
  return useQuery({
    queryKey: [...qk.entity("profiles", profileId ?? ""), "resolved"] as const,
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/profiles/{id}/resolved", { params: { path: { id: profileId ?? "" } }, signal })),
    enabled: Boolean(profileId) && enabled,
  });
}

function trialWriteError(e: unknown): Error {
  if (e instanceof ApiError && e.status === 409 && (e.code === "intent_changed" || e.code === "bundle_changed")) {
    return new Error("This profile or bundle changed since you opened it. Reload the latest state and try again.", {
      cause: e,
    });
  }
  return new Error(mapWriteError(e).message, { cause: e });
}

function trialUnavailableReason(
  profile: ProfileDef,
  feedId: string,
  bundles: readonly BundleDef[],
): string | undefined {
  const trialIds = profile.trial_bundles ?? [];
  if (trialIds.length >= TRIAL_BUNDLE_LIMIT) return `Trial limit reached (${TRIAL_BUNDLE_LIMIT})`;
  const alreadyTrialing = bundles.some(
    (b) =>
      b.id &&
      trialIds.includes(b.id) &&
      (b.feeds?.length ?? 0) === 1 &&
      b.feeds?.[0]?.feed === feedId,
  );
  if (alreadyTrialing) return "Already on trial";
  return undefined;
}

export function LiveStartTrial({
  feed,
  go,
}: Readonly<{
  feed: FeedDef & { id: string };
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const profilesQuery = useEntities("profiles");
  const bundlesQuery = useEntities("bundles");
  const startTrial = useStartProfileTrial();
  const [profileId, setProfileId] = useState("");
  const [pinnedRevision, setPinnedRevision] = useState<string | undefined>(undefined);
  const [pinnedProfile, setPinnedProfile] = useState<string>("");

  const resolvedQuery = useProfileResolvedRevision(profileId || undefined, Boolean(profileId));
  // Pin the revision that was loaded for the selected profile when the operator reviewed it,
  // waiting for any in-flight refetch to settle so 409 reloads never re-pin stale cached data.
  if (profileId && !resolvedQuery.isFetching && resolvedQuery.data && pinnedProfile !== profileId) {
    setPinnedProfile(profileId);
    setPinnedRevision(resolvedQuery.data.revision ?? undefined);
  }

  const profiles = profilesQuery.data ?? [];
  const bundles = bundlesQuery.data ?? [];
  const canTrial = feed.enabled !== false && bundleAcceptsFormat("block", feed.format ?? "adblock");
  if (!canTrial) return null;

  const selected = profiles.find((p) => p.id === profileId);
  const unavailable = (id: string) => {
    const p = profiles.find((item) => item.id === id);
    return p ? trialUnavailableReason(p, feed.id, bundles) : undefined;
  };
  const logMode = selected?.query_log ?? "all";
  const logHelp = QUERY_LOG[logMode]?.help;
  const revisionReady = !profileId || (pinnedProfile === profileId && Boolean(pinnedRevision));

  async function handleStart() {
    if (!selected?.id) throw new Error("Choose a profile.");
    if (resolvedQuery.isError) {
      throw new Error("Could not load profile revision. Reload and try again.");
    }
    if (pinnedProfile !== selected.id || !pinnedRevision) {
      throw new Error("Profile revision is still loading. Try again in a moment.");
    }
    try {
      const outcome = await startTrial.mutateAsync({
        profileId: selected.id,
        feedId: feed.id,
        baseRevision: pinnedRevision,
      });
      notify(`Trial started on ${selected.name || selected.id}`);
      go("bundles", outcome.bundle);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setPinnedProfile("");
        setPinnedRevision(undefined);
        void resolvedQuery.refetch();
      }
      throw trialWriteError(e);
    }
  }

  return (
    <PanelAction
      label="Start trial"
      icon={<FlaskConical />}
      title="Start trial"
      submit="Start trial"
      hint="See what this feed would block without changing DNS replies."
      onOpen={() => {
        setProfileId("");
        setPinnedProfile("");
        setPinnedRevision(undefined);
      }}
      submitDisabled={
        !selected ||
        Boolean(unavailable(profileId)) ||
        !revisionReady ||
        resolvedQuery.isError ||
        startTrial.isPending
      }
      apply={handleStart}
    >
      <div className="section-title">
        <h3>{escapeControl(feed.name || feed.id)}</h3>
      </div>
      <div className="field">
        <span>Profile</span>
        <Choice
          label="Profile"
          value={profileId}
          inherited="Select a profile"
          options={profiles.map((p) => ({ value: p.id ?? "", label: escapeControl(p.name || p.id || "") }))}
          unavailable={unavailable}
          onChange={(next) => {
            setProfileId(next);
            setPinnedProfile("");
            setPinnedRevision(undefined);
          }}
        />
      </div>
      {resolvedQuery.error && (
        <Note severity="warning" title="Could not read profile revision">
          <p>{errorMessage(resolvedQuery.error)}</p>
        </Note>
      )}
      <p>
        Picket records what this feed would block from the moment the trial starts, even when query logging is
        restricted or off. Blocking stays the same, earlier queries are never matched retroactively, and extra
        collection stops as soon as the trial ends (records expire under normal short retention).
      </p>
      {selected && logHelp && <p>{logHelp}</p>}
    </PanelAction>
  );
}

function TrialActionControls({
  profile,
  bundle,
  bundles,
  profiles,
  baseRevision,
  bundleRevision,
  revisionLoading,
  matchFilters,
  go,
  onReloadRevision,
  onDone,
}: Readonly<{
  profile: ProfileDef & { id: string };
  bundle: BundleDef & { id: string };
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  baseRevision: string | undefined;
  bundleRevision: string | undefined;
  revisionLoading: boolean;
  matchFilters: LiveFilters;
  go: Go;
  onReloadRevision: () => void;
  onDone?: (outcome: TrialOutcome) => void;
}>) {
  const { notify } = useLiveSession();
  const promoteTrial = usePromoteProfileTrial();
  const keepTrial = useKeepProfileTrial();
  const stopTrial = useStopProfileTrial();
  const [destination, setDestination] = useState("");

  const targets = bundles.filter(
    (b) =>
      b.id &&
      (profile.block ?? []).includes(b.id) &&
      !b.trial_profile &&
      (bundle.feeds ?? []).some((m) => !(b.feeds ?? []).some((f) => f.feed === m.feed)),
  );
  const chosenTarget = targets.find((b) => b.id === destination);
  const affectedProfiles = chosenTarget?.id
    ? profiles.filter((p) => (p.block ?? []).includes(chosenTarget.id ?? ""))
    : [];

  async function handleEnforce() {
    if (revisionLoading) throw new Error("Profile revision is still loading.");
    if (!baseRevision) {
      throw new Error("Profile revision is unavailable. Reload this bundle before changing the trial.");
    }
    try {
      const outcome =
        destination && chosenTarget?.id
          ? await promoteTrial.mutateAsync({
              profileId: profile.id,
              bundleId: bundle.id,
              into: chosenTarget.id,
              baseRevision,
              bundleRevision,
            })
          : await keepTrial.mutateAsync({
              profileId: profile.id,
              bundleId: bundle.id,
              baseRevision,
              bundleRevision,
            });
      notify(
        destination && chosenTarget?.id
          ? `Added trial feeds to ${chosenTarget.name || chosenTarget.id}`
          : `Now enforcing ${bundle.name || bundle.id}`,
      );
      onDone?.(outcome);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) onReloadRevision();
      throw trialWriteError(e);
    }
  }

  async function handleStop() {
    if (revisionLoading) throw new Error("Profile revision is still loading.");
    if (!baseRevision) {
      throw new Error("Profile revision is unavailable. Reload this bundle before stopping the trial.");
    }
    try {
      const outcome = await stopTrial.mutateAsync({
        profileId: profile.id,
        bundleId: bundle.id,
        baseRevision,
        bundleRevision,
      });
      notify(`Stopped trial of ${bundle.name || bundle.id}`);
      onDone?.(outcome);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) onReloadRevision();
      throw trialWriteError(e);
    }
  }

  const bundleLabel = escapeControl(bundle.name || bundle.id);
  const profileLabel = escapeControl(profile.name || profile.id);

  return (
    <div className="trial-actions">
      <a className="text-link" {...go.link("queries", undefined, undefined, undefined, undefined, matchFilters)}>
        View matches <ArrowUpRight size={14} />
      </a>
      {bundle.trial_profile === profile.id && targets.length > 0 ? (
        <PanelAction
          label="Enforce"
          title="Enforce trial"
          submit="Enforce"
          submitDisabled={revisionLoading}
          onOpen={() => setDestination("")}
          apply={handleEnforce}
        >
          <div className="section-title">
            <h3>{bundleLabel}</h3>
          </div>
          <div className="field">
            <span>Block bundle</span>
            <Choice
              label="Block bundle"
              value={destination}
              onChange={setDestination}
              options={[
                { value: "", label: "Keep as a separate bundle" },
                ...targets.map((b) => ({ value: b.id ?? "", label: escapeControl(b.name || b.id || "") })),
              ]}
            />
          </div>
          {chosenTarget ? (
            <>
              <p>
                Add missing feeds to {escapeControl(chosenTarget.name || chosenTarget.id || "")}. Existing feed
                settings stay unchanged.
              </p>
              <FactList
                rows={[
                  {
                    label: "Used by",
                    value: affectedProfiles.map((p) => escapeControl(p.name || p.id || "")).join(", ") || "—",
                  },
                ]}
              />
            </>
          ) : (
            <p>Keep this bundle and enable blocking for {profileLabel}.</p>
          )}
        </PanelAction>
      ) : (
        <Action label="Enforce" title="Enforce this bundle?" submit="Enforce" apply={handleEnforce}>
          <p>
            Move {bundleLabel} into the block bundles for {profileLabel}. Matching requests from any device using this
            profile can be blocked.
          </p>
        </Action>
      )}
      <Action label="Stop trial" title="Stop this trial?" submit="Stop trial" apply={handleStop}>
        <p>
          Stop checking {bundleLabel} on {profileLabel} without enabling blocking. Extra trial capture stops
          immediately and recorded matches expire under normal short retention.
          {bundle.trial_profile === profile.id ? " Picket removes the trial bundle if nothing else uses it." : ""}
        </p>
      </Action>
    </div>
  );
}

function coverageBadge(state: string, pending: number): { label: string; tone: string } | null {
  if (state === "unavailable") return { label: "Trial collection unavailable", tone: "red" };
  if (state === "partial") return { label: "Partial edge coverage", tone: "amber" };
  if (state === "pending") {
    return {
      label: pending > 0 ? `Checking (${fmt(pending)} pending)` : "Pending build or edge config",
      tone: "blue",
    };
  }
  return null;
}

type TrialWindow = "1h" | "6h" | "24h" | "72h";

export function trialMatchFilters(
  profileId: string,
  bundleId: string,
  window: TrialWindow,
  res: TrialResults | undefined,
): LiveFilters {
  const base: LiveFilters = {
    profile: profileId,
    would_block: bundleId,
  };
  const range = res?.range;
  if (!res || !range?.from || !range.to) {
    return { ...base, window };
  }
  const rangeFromMs = Date.parse(range.from);
  const rangeToMs = Date.parse(range.to);
  if (!Number.isFinite(rangeFromMs) || !Number.isFinite(rangeToMs) || rangeFromMs >= rangeToMs) {
    return { ...base, window };
  }
  let from = range.from;
  let fromMs = rangeFromMs;
  if (res.observing_since) {
    const obsMs = Date.parse(res.observing_since);
    if (Number.isFinite(obsMs) && obsMs > rangeFromMs && obsMs < rangeToMs) {
      from = res.observing_since;
      fromMs = obsMs;
    }
  }
  const expectedMs = Number(window.replace("h", "")) * 3_600_000;
  const matchesPreset = !range.clipped && rangeToMs - fromMs === expectedMs;
  return {
    ...base,
    ...(matchesPreset ? { window } : {}),
    from,
    to: range.to,
  };
}

export function LiveBundleTrialCard({
  profile,
  bundle,
  bundles,
  profiles,
  go,
  onDone,
}: Readonly<{
  profile: ProfileDef & { id: string };
  bundle: BundleDef & { id: string };
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  go: Go;
  onDone?: (outcome: TrialOutcome) => void;
}>) {
  const [window, setWindow] = useState<TrialWindow>("24h");
  const resultsQuery = useTrialResults(profile.id, bundle.id, window);
  const resolvedQuery = useProfileResolvedRevision(profile.id, true);
  const bundlesQuery = useEntities("bundles");
  // Capture the profile and bundle revisions seen when the trial card loaded so concurrent edits
  // fail safely with 409 instead of being silently overwritten.
  const [pinnedProfileRev, setPinnedProfileRev] = useState<string | undefined>(undefined);
  const [pinnedBundleRev, setPinnedBundleRev] = useState<string | undefined>(bundle.revision ?? undefined);
  const [capturedProfileId, setCapturedProfileId] = useState<string>("");

  if (!resolvedQuery.isFetching && resolvedQuery.data && capturedProfileId !== profile.id) {
    setCapturedProfileId(profile.id);
    setPinnedProfileRev(resolvedQuery.data.revision ?? undefined);
  }

  function reloadRevisions() {
    setCapturedProfileId("");
    setPinnedProfileRev(undefined);
    void Promise.all([resolvedQuery.refetch(), bundlesQuery.refetch()]).then(([pRes, bRes]) => {
      if (pRes.data) {
        setCapturedProfileId(profile.id);
        setPinnedProfileRev(pRes.data.revision ?? undefined);
      }
      const freshBundle = bRes.data?.find((b) => b.id === bundle.id);
      if (freshBundle) {
        setPinnedBundleRev(freshBundle.revision ?? undefined);
      }
    });
  }

  const res = resultsQuery.data;
  const covBadge = res ? coverageBadge(res.coverage.state, res.coverage.records_pending) : null;
  const revisionReady = capturedProfileId === profile.id && Boolean(pinnedProfileRev) && !resolvedQuery.isError;
  const matchFilters = trialMatchFilters(profile.id, bundle.id, window, res);

  return (
    <Section
      title={`Trial · ${escapeControl(profile.name || profile.id)}`}
      action={
        <Choice
          small
          label="Trial window"
          value={window}
          onChange={(v) => setWindow(v as TrialWindow)}
          options={[
            { value: "1h", label: "1 hour" },
            { value: "6h", label: "6 hours" },
            { value: "24h", label: "24 hours" },
            { value: "72h", label: "72 hours" },
          ]}
        />
      }
    >
      {resolvedQuery.error && (
        <Note
          severity="warning"
          title="Could not load profile revision"
          action={
            <button type="button" className="text-link" onClick={reloadRevisions}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(resolvedQuery.error)}</p>
        </Note>
      )}
      {resultsQuery.error && (
        <Note severity="warning" title="Could not load trial results">
          <p>{errorMessage(resultsQuery.error)}</p>
        </Note>
      )}
      {resultsQuery.isPending && !res && <p>Loading trial results…</p>}
      {res && (
        <>
          {covBadge && <State tone={covBadge.tone}>{covBadge.label}</State>}
          {res.observing_since && <p>Observing since {timestamp(res.observing_since)}</p>}
          <div className="trial-stats">
            <span>
              Would block<b>{fmt(res.total)}</b>
            </span>
            <span>
              Devices<b>{res.devices_total == null ? fmt(res.devices.length) : fmt(res.devices_total)}</b>
            </span>
            <span>
              Domains<b>{res.names_total == null ? fmt(res.names.length) : fmt(res.names_total)}</b>
            </span>
          </div>
          {!res.complete && (
            <State tone="amber">
              Partial results ({res.partial.map((p) => `${p.what}: ${p.reason}`).join(", ")})
            </State>
          )}
          {res.limits.map((lim) => (
            <p key={lim}>{escapeControl(lim)}</p>
          ))}
          {res.names.length > 0 && (
            <FactList
              rows={res.names.slice(0, 5).map((n) => ({
                label: escapeControl(n.name),
                value: `${fmt(n.count)} ${n.count === 1 ? "match" : "matches"}`,
              }))}
            />
          )}
        </>
      )}
      <TrialActionControls
        profile={profile}
        bundle={bundle}
        bundles={bundles}
        profiles={profiles}
        baseRevision={revisionReady ? pinnedProfileRev : undefined}
        bundleRevision={pinnedBundleRev}
        revisionLoading={!revisionReady && resolvedQuery.isFetching}
        matchFilters={matchFilters}
        go={go}
        onReloadRevision={reloadRevisions}
        onDone={onDone}
      />
    </Section>
  );
}
