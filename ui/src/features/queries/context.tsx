import { assignmentReason } from "@/features/unifi/reasons";
// How a query record's profile was chosen, and what is known to have changed since the request
// (DESIGN §6.11). Neither panel says the outcome would differ: "With today's lists" answers that
// for the deciding bundle.
import { Link } from "@tanstack/react-router";
import { Facts, Panel } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { useBundleStatuses, useEntities } from "@/api/queries";
import type { BundleStatus, ConfigChange, LookupProviderDef, ProfileDef } from "@/api/types";
import { useNewestChanges } from "@/features/profiles/data";
import { effectiveScope } from "@/features/profiles/model";
import { formatTime } from "@/lib/format";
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

/** Replay must explain the edge's choice at query time even if the device has moved. */
export function WhyProfile({ r }: { r: LogDetail }) {
  const reason = r.refusal ?? r.selected;
  return (
    <Panel title="DNS assignment at query time">
      <Facts items={[
        ["Outcome", <SafeText key="outcome">{r.refusal ? "Refused" : r.profile ?? "Unknown"}</SafeText>],
        ["Reason", <SafeText key="reason">{reason ? assignmentReason(reason) : "Not recorded"}</SafeText>],
        ["Policy revision", <SafeText key="policy-revision" mono>{r.assignment ?? "Unavailable"}</SafeText>],
        ["Network ID", <SafeText key="network-id" mono>{r.network ?? "Unknown"}</SafeText>],
        ["Observed MAC address", <SafeText key="observed-mac-address" mono>{r.mac ?? "Unknown"}</SafeText>],
        ["Device key", <SafeText key="device-key" mono>{r.device_key ?? "Not recorded"}</SafeText>],
        ["Policy tags ($ctag)", <><SafeText>{r.ctags.join(", ") || (r.ctags_complete ? "None" : "Unknown")}</SafeText>{!r.ctags_complete && " (incomplete)"}</>],
      ]} />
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
        <p className="text-small text-muted-foreground">Not covered: UniFi assignments, which feeds a bundle holds, forward zones and lookup providers. A change to any of them can also change what a device gets.</p>
      </div>
    </Panel>
  );
}
