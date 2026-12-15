import { QueryPreview } from "@/features/preview/query-preview";
import { Link, useParams } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { ErrorState, LoadingState, RefetchError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { AttentionCallout } from "@/components/patterns/attention";
import { Empty, Explain, Facts, PageHeader, Panel, type Crumb } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { ModeBadge } from "@/components/patterns/status";
import { ApiError, NO_SUCH_ENDPOINT } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import type { ProfileDef, SeenDevice } from "@/api/types";
import { formatNumber, formatRelative, formatSeconds } from "@/lib/format";
import { assignmentReason } from "../unifi/reasons";
import { LOOKUP_TIMING, QUERY_LOG, label } from "@/lib/terms";
import type { components } from "@/api/schema";
import { Activity } from "./activity";
import { DeviceMacs, MacBadges, deviceLabel } from "./mac";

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

/** The device by its controller's ID, from all its retained records (`GET /devices/{id}`); null when no controller lists it. */
function useDevice(id: string) {
  return useQuery({
    queryKey: ["devices", id],
    queryFn: async ({ signal }): Promise<SeenDevice | null> => {
      try {
        return await unwrap(client.GET("/api/ui/v1/devices/{id}", { params: { path: { id } }, signal }));
      } catch (e) {
        if (e instanceof ApiError && e.status === 404 && e.message !== NO_SUCH_ENDPOINT) return null;
        throw e;
      }
    },
  });
}

type ProtectionAnswer = components["schemas"]["Protection"];

/** What a device's records say of its profiles (`GET /devices/{id}/protection`). */
function useProtection(id: string, listed: boolean) {
  return useQuery({
    queryKey: ["devices", id, "protection"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices/{id}/protection", { params: { path: { id } }, signal })),
    enabled: listed,
  });
}

/** The profiles the device's logged queries got, and how the edge chose each. */
function Observed({ answer }: Readonly<{ answer: ProtectionAnswer }>) {
  if (answer.observed.length === 0) return <Explain>No logged query from this device is retained in the last {formatSeconds((Date.parse(answer.range.to) - Date.parse(answer.range.from)) / 1000)}.</Explain>;
  return (
    <div data-slot="observed" className="space-y-1">
      <h3 className="text-body font-semibold">What its queries got</h3>
      <ul className="space-y-1 text-body">
        {answer.observed.map((o) => (
          <li key={[o.edge, o.listener, o.profile, o.selected].join("/")}>
            <SafeText mono>{o.profile ?? "no profile"}</SafeText>: {formatNumber(o.queries)} {o.queries === 1 ? "query" : "queries"}, last {formatRelative(o.last_seen)}, on <SafeText>{o.edge}</SafeText> through <SafeText mono>{o.listener}</SafeText>. How: {o.selected ? assignmentReason(o.selected).toLowerCase() : "not recorded"}.
          </li>
        ))}
      </ul>
      {!answer.complete && <p className="text-small text-muted-foreground">Only the newest 1,000 groups of records were read; older ones are left out.</p>}
    </div>
  );
}

export function DevicePage() {
  const { id = "" } = useParams({ strict: false });
  const read = useDevice(id);
  const device = read.data;
  const prot = useProtection(id, !!device);
  const name = device ? deviceLabel(device) : id;
  const title = <SafeText>{name}</SafeText>;
  const crumbs: Crumb[] = [{ label: "Devices", to: "/devices" }, { label: title }];
  if (!device)
    return (
      <div className="space-y-4">
        <PageHeader title={title} crumbs={crumbs} />
        {device === null && (
          <Empty title="Device not listed">
            No edge&apos;s UniFi controller lists a device with this ID now. A controller gives a device it forgot and found again a new ID.
          </Empty>
        )}
        {read.isPending && <LoadingState rows={6} />}
        {device === undefined && read.error && <ErrorState error={read.error} onRetry={() => void read.refetch()} />}
      </div>
    );
  const edge = device.edge ?? undefined;
  return (
    <div className="space-y-4">
      <PageHeader
        title={title}
        crumbs={crumbs}
        badges={
          <PairBadges label="Device">
            <PairBadge k="MAC" mono>
              {device.key}
            </PairBadge>
            {device.edge && (
              <PairBadge k="Edge" to="/edges/$edgeId" params={{ edgeId: device.edge }}>
                {device.edge}
              </PairBadge>
            )}
            {device.last_seen && <PairBadge k="Last seen">{formatRelative(device.last_seen)}</PairBadge>}
            <MacBadges mac={device.key} />
          </PairBadges>
        }
      />
      {device.queries === 0 && (
        <AttentionCallout
          item={{
            tone: "info",
            title: "Not in the retained query log",
            effect: "No logged query from this device is retained, so its addresses and last activity are not known.",
          }}
        />
      )}
      {read.error && <RefetchError error={read.error} onRetry={() => void read.refetch()} />}
      <Panel title="Protection" description="Which profile this device's queries get, and why.">
        <div className="space-y-3">
          <p>
            Its edge chooses the profile from the UniFi assignments in <Link className="underline" to="/networks" search={{ edge }}>Networks</Link>,{" "}
            <Link className="underline" to="/client-devices" search={{ edge }}>Client Devices</Link> and{" "}
            <Link className="underline" to="/unifi-devices" search={{ edge }}>UniFi Devices</Link>.
          </p>
          {prot.error && <RefetchError error={prot.error} onRetry={() => void prot.refetch()} />}
          {!prot.error && (prot.data ? <Observed answer={prot.data} /> : <LoadingState rows={3} />)}
        </div>
      </Panel>
      {device.queries > 0 && (
        <Panel title="Identity" description="How the edges tell this device from others.">
          <Facts
            items={[
              ["MAC addresses", <DeviceMacs key="macs" device={device} />],
              ["Source addresses", device.addresses.length ? <SafeText key="addresses" mono>{device.addresses.join(", ")}</SafeText> : "—"],
              ["Seen by", device.edge ? <SafeText key="edge">{device.edge}</SafeText> : "—"],
            ]}
          />
        </Panel>
      )}
      <QueryPreview key={device.key} device={device.key} edge={device.edge ?? ""} />
      <section aria-label="Activity" className="space-y-3">
        <h2 className="text-section font-semibold">Activity</h2>
        <Activity subject={{ device: id }} what="The device's activity" />
      </section>
    </div>
  );
}
