import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { SafeText } from "@/components/patterns/text";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { EdgeRolloutList, RolloutChain, appliedStage, type Stage } from "@/components/patterns/rollout";
import { ModeBadge } from "@/components/patterns/status";
import { qk, useEntities } from "@/api/queries";
import type { BundleDef, BundleDetail, ProfileDef } from "@/api/types";
import { formatRelative } from "@/lib/format";
import { BUNDLE_PURPOSE, label } from "@/lib/terms";
import { useFollow, useFollowClock, type Follow } from "@/features/rollout/follow";
import { bundleRollout, publishedStage, rolloutSettled, useEdgeStatuses } from "@/features/rollout/rollout";

/** How a profile uses a bundle: it blocks with it, allows with it, or has it on trial. */
export type BundleUse = "block" | "allow" | "trial";

export function profilesUsing(bundle: string, profiles: ProfileDef[]): { profile: ProfileDef; use: BundleUse }[] {
  const out: { profile: ProfileDef; use: BundleUse }[] = [];
  for (const p of profiles) {
    if ((p.block ?? []).includes(bundle)) out.push({ profile: p, use: "block" });
    if ((p.allow ?? []).includes(bundle)) out.push({ profile: p, use: "allow" });
    if ((p.trial_bundles ?? []).includes(bundle)) out.push({ profile: p, use: "trial" });
  }
  return out;
}

const USE_LABEL: Record<BundleUse, string> = { block: "Blocks for", allow: "Allows for", trial: "On trial in" };

/** Which profiles a bundle acts for: a bundle no profile uses changes no reply. */
export function UsedBy({ bundle }: { bundle: BundleDef }) {
  const profiles = useEntities("profiles");
  const purpose = bundle.purpose ?? "block";
  if (purpose === "reference") return <Explain>A reference bundle is compared against block lists in list safety checks. Profiles do not use it, and it never changes a reply.</Explain>;
  if (purpose === "lookup_scope") return <Explain>A lookup-scope bundle decides which queries a lookup provider is asked about. It never blocks or allows by itself.</Explain>;
  if (purpose === "ids") return <Explain>An IDS bundle serves its Suricata feeds' rules as a file for a firewall's IDS. Profiles do not use it, and it never changes a reply.</Explain>;
  if (profiles.data === undefined) return <Explain>{profiles.error ? "Which profiles use this bundle could not be read." : "Reading which profiles use this bundle…"}</Explain>;
  const uses = profilesUsing(bundle.id ?? "", profiles.data);
  if (uses.length === 0)
    return (
      <AttentionCallout
        item={{
          tone: "info",
          title: "No profile uses this bundle",
          effect: `It is built and delivered, but it ${purpose === "allow" ? "allows" : "blocks"} nothing until a profile lists it.`,
          action: { label: "Open profiles", link: (c, cls) => <Link to="/profiles" className={cls}>{c}</Link> },
        }}
      />
    );
  return (
    <PairBadges label="Used by">
      {uses.map(({ profile, use }) => (
        <PairBadge key={`${use}-${profile.id}`} k={USE_LABEL[use]} to="/profiles/$profileId" params={{ profileId: profile.id ?? "" }} mono>
          {profile.id}
        </PairBadge>
      ))}
      {uses.some((u) => u.use === "trial") && <ModeBadge mode="observing" />}
    </PairBadges>
  );
}

/**
 * The built stage of a bundle, from its status and whether the saved feeds are in the built
 * version. With a followed change, a failure of a build from before it (an attempt not after the
 * one read before the save) is not its outcome: the change's own build is still to come.
 */
export function builtStage(bundle: BundleDef, d: BundleDetail, follow?: Follow | null): Stage {
  if (d.building) return { id: "built", state: "active", detail: "Building now" };
  if (d.status === "failed" && follow?.attempt !== undefined && d.attempt <= follow.attempt) return { id: "built", state: "waiting", detail: "Waiting for the build of this change" };
  if (d.status === "failed") return { id: "built", state: "failed", detail: "The last build failed; edges keep the previous version" };
  if (d.status === "never" || !d.built_at) return { id: "built", state: "waiting", detail: "Not built yet" };
  const missing = (bundle.feeds ?? []).filter((f) => !Object.hasOwn(d.feed_runs, f.feed ?? ""));
  const dropped = Object.keys(d.feed_runs).filter((f) => !(bundle.feeds ?? []).some((x) => x.feed === f));
  if (missing.length > 0 || dropped.length > 0) return { id: "built", state: "waiting", detail: "The saved feeds are not in a built version yet" };
  return { id: "built", state: "done", detail: formatRelative(d.built_at) };
}

/** The key a bundle's change is followed under (features/rollout/follow.ts). */
export const bundleFollowKey = (id: string) => `bundle:${id}`;

/**
 * Where the bundle is on its way to the edges (DESIGN §6.4): saved, built, published, applied,
 * with each edge's state. While a change made to the bundle is followed, the bundle's status and
 * the edges are read again until the change is applied or only offline edges are left.
 */
export function BundleDelivery({ bundle, d }: { bundle: BundleDef; d: BundleDetail }) {
  const qc = useQueryClient();
  const id = bundle.id ?? "";
  const follow = useFollow(bundleFollowKey(id));
  const [settled, setSettled] = React.useState(false);
  const clock = useFollowClock(follow, settled);
  const statuses = useEdgeStatuses(clock.interval);
  React.useEffect(() => {
    if (!clock.interval) return;
    const t = window.setInterval(() => void qc.invalidateQueries({ queryKey: qk.bundle(id, "status") }), clock.interval);
    return () => window.clearInterval(t);
  }, [clock.interval, id, qc]);
  const purpose = bundle.purpose ?? "block";
  const delivered = purpose === "block" || purpose === "allow";
  const built = builtStage(bundle, d, follow);
  const edges = bundleRollout(statuses, d.head, d.edges);
  const total = Object.keys(d.edges).length;
  const publishedTo = Object.values(d.edges).filter((h) => d.head && h.published === d.head).length;
  const settledBuild = built.state === "done";
  // The followed change is through when its build is in and the edges that can apply it have.
  const through = built.state === "failed" || (settledBuild && (!delivered || total === 0 || (publishedTo === total && rolloutSettled(edges))));
  if (follow && through !== settled) setSettled(through);
  const stages: Stage[] = [
    { id: "saved", state: "done", detail: `${(bundle.feeds ?? []).length} ${(bundle.feeds ?? []).length === 1 ? "feed" : "feeds"}` },
    built,
    ...(delivered
      ? [
          settledBuild ? publishedStage(edges, publishedTo) : ({ id: "published", state: "waiting", detail: total ? `Edges keep the previous version` : "No edge uses it" } as Stage),
          settledBuild && publishedTo === total ? appliedStage(edges) : ({ id: "applied", state: "waiting", detail: total ? "After it is published" : "No edge uses it" } as Stage),
        ]
      : []),
  ];
  return (
    <Panel
      title="Delivery to edges"
      description={
        delivered
          ? "A change reaches devices when the bundle is built with it, core publishes that version, and each edge applies it."
          : `A ${label(BUNDLE_PURPOSE, purpose).toLowerCase()} bundle is used by core and is not delivered to edges as a filter.`
      }
    >
      <div className="space-y-3">
        <RolloutChain stages={stages} />
        {d.error && (
          <AttentionCallout
            item={{
              tone: "critical",
              title: "The last build failed",
              effect: "Edges keep the last published version of this bundle. Newer feed content is not delivered.",
              next: "The build is tried again when its feeds change, or with Build now.",
            }}
            actions={<SafeText multiline className="block w-full font-mono text-small">{d.error}</SafeText>}
          />
        )}
        {delivered && (
          <>
            <EdgeRolloutList edges={edges} />
            {statuses.edges && statuses.edges.length > total && (
              <Explain>
                {statuses.edges.length - total} of {statuses.edges.length} edges serve no profile that uses this bundle, so they do not receive it.
              </Explain>
            )}
          </>
        )}
        <UsedBy bundle={bundle} />
      </div>
    </Panel>
  );
}
