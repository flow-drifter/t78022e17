// A device's Activity tab: what its logged queries asked for, and which profiles they got. Core finds
// the records by the controller's ID of the device.
import { useQuery } from "@tanstack/react-query";
import { Empty, Facts, Panel } from "@/components/patterns/page";
import { LoadingState, RefetchError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { client, unwrap } from "@/api/http";
import type { Window } from "@/api/types";
import { formatNumber, formatRelative } from "@/lib/format";
import { LIVE_TICK_MS } from "@/components/patterns/time-range";
import { ProfilePill } from "@/features/unifi/listing";
import { assignmentReason } from "@/features/unifi/reasons";
import { Activity } from "./activity";

/** The device in all the records its edge sent (`GET /devices/{id}`). */
function useDevice(id: string, edge: string) {
  return useQuery({
    queryKey: ["devices", id, edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices/{id}", { params: { path: { id }, query: { edge } }, signal })),
    // Until it has asked for something: its activity reads itself again from then on.
    refetchInterval: (q) => q.state.data?.queries === 0 && LIVE_TICK_MS,
  });
}

/** What a device's records of the range say of its profiles (`GET /devices/{id}/protection`). */
function useProtection(id: string, edge: string, window: Window) {
  return useQuery({
    queryKey: ["devices", id, "protection", edge, window],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices/{id}/protection", { params: { path: { id }, query: { edge, window } }, signal })),
  });
}

/** Each profile the device's logged queries were answered under, and why the edge chose it. */
function Profiles({ id, edge, window }: Readonly<{ id: string; edge: string; window: Window }>) {
  const protection = useProtection(id, edge, window);
  const answer = protection.data;
  return (
    <Panel title="Profiles used" description="Which profile this device got in this time range, and why.">
      {protection.error && <RefetchError error={protection.error} onRetry={() => void protection.refetch()} />}
      {!protection.error && !answer && <LoadingState rows={2} />}
      {answer?.observed.length === 0 && <p className="text-small text-muted-foreground">None in this time range.</p>}
      {!!answer?.observed.length && (
        <ul className="space-y-2 text-body">
          {answer.observed.map((o) => (
            <li key={[o.listener, o.profile, o.selected].join("/")} className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <ProfilePill id={o.profile} name={o.profile ? undefined : "No profile"} />
              <span>{o.selected ? assignmentReason(o.selected) : "Reason not recorded"}</span>
              <span className="text-small text-muted-foreground">
                {formatNumber(o.queries)} {o.queries === 1 ? "query" : "queries"} through <SafeText mono>{o.listener}</SafeText>, last {formatRelative(o.last_seen)}
              </span>
            </li>
          ))}
        </ul>
      )}
      {answer && !answer.complete && <p className="text-small text-muted-foreground">There is more in this time range than is counted here: its oldest queries are left out.</p>}
    </Panel>
  );
}

/** A device is one edge's, so this is what that edge logged: another network's device with the same MAC is not it. */
export function DeviceActivity({ id, edge }: Readonly<{ id: string; edge: string }>) {
  const device = useDevice(id, edge);
  const seen = device.data;
  if (seen?.queries === 0)
    return <Empty title="No queries logged">Nothing this device asked for is in the query log. Its profile&apos;s Query log setting decides which of its queries are kept.</Empty>;
  return (
    <div className="space-y-4">
      {device.error && <RefetchError error={device.error} onRetry={() => void device.refetch()} />}
      <Activity device={id} edge={edge}>
        {(window) => <Profiles id={id} edge={edge} window={window} />}
      </Activity>
      {seen && (
        <Facts
          items={[
            ["Addresses it asked from", <SafeText key="addresses" mono>{seen.addresses.join(", ") || "—"}</SafeText>],
            ["Last query", seen.last_seen ? formatRelative(seen.last_seen) : "—"],
          ]}
        />
      )}
    </div>
  );
}
