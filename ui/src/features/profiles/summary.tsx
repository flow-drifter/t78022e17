import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { ModeBadge } from "@/components/patterns/status";
import type { ProfileDef } from "@/api/types";
import { LOOKUP_TIMING, QUERY_LOG, label } from "@/lib/terms";

/** What a profile does, in the terms an operator chose it for. */
export function ProfileSummary({ profile }: Readonly<{ profile: ProfileDef }>) {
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
            <PairBadge key={`t-${b}`} k="Trial" to="/profiles/$profileId/trials/$bundleId" params={{ profileId: profile.id ?? "", bundleId: b }} mono>
              {b}
            </PairBadge>
          ))}
        </PairBadges>
      )}
    </div>
  );
}
