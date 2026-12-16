// A device's Activity tab: what its logged queries asked for, and which profiles they got. Core finds
// the records by the controller's ID of the device.
import { useQuery } from "@tanstack/react-query";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Facts, Panel } from "@/components/patterns/page";
import { LoadingState, RefetchError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { client, unwrap } from "@/api/http";
import type { components } from "@/api/schema";
import type { Window } from "@/api/types";
import { formatNumber, formatRelative, formatSeconds } from "@/lib/format";
import { assignmentReason } from "@/features/unifi/reasons";
import { Activity } from "./activity";

/** The device in all the records its edge sent (`GET /devices/{id}`). */
function useDevice(id: string, edge: string) {
  return useQuery({ queryKey: ["devices", id, edge], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices/{id}", { params: { path: { id }, query: { edge } }, signal })) });
}

type ProtectionAnswer = components["schemas"]["Protection"];

/** What a device's records of the range say of its profiles (`GET /devices/{id}/protection`). */
function useProtection(id: string, edge: string, window: Window) {
  return useQuery({
    queryKey: ["devices", id, "protection", edge, window],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices/{id}/protection", { params: { path: { id }, query: { edge, window } }, signal })),
  });
}

/** The profiles the device's logged queries got, and how the edge chose each. */
function Observed({ answer }: Readonly<{ answer: ProtectionAnswer }>) {
  if (answer.observed.length === 0) return <Explain>No logged query from this device is retained in the last {formatSeconds((Date.parse(answer.range.to) - Date.parse(answer.range.from)) / 1000)}.</Explain>;
  return (
    <div data-slot="observed" className="space-y-1">
      <ul className="space-y-1 text-body">
        {answer.observed.map((o) => (
          <li key={[o.listener, o.profile, o.selected].join("/")}>
            <SafeText mono>{o.profile ?? "no profile"}</SafeText>: {formatNumber(o.queries)} {o.queries === 1 ? "query" : "queries"}, last {formatRelative(o.last_seen)}, through <SafeText mono>{o.listener}</SafeText>. How: {o.selected ? assignmentReason(o.selected).toLowerCase() : "not recorded"}.
          </li>
        ))}
      </ul>
      {!answer.complete && <p className="text-small text-muted-foreground">Only the newest 1,000 groups of records were read; older ones are left out.</p>}
    </div>
  );
}

function Got({ id, edge, window }: Readonly<{ id: string; edge: string; window: Window }>) {
  const protection = useProtection(id, edge, window);
  return (
    <Panel title="What its queries got" description="The profile each got in this time range, and how the edge chose it.">
      {protection.error && <RefetchError error={protection.error} onRetry={() => void protection.refetch()} />}
      {!protection.error && (protection.data ? <Observed answer={protection.data} /> : <LoadingState rows={2} />)}
    </Panel>
  );
}

/** A device is one edge's, so this is what that edge logged: another network's device with the same MAC is not it. */
export function DeviceActivity({ id, edge }: Readonly<{ id: string; edge: string }>) {
  const device = useDevice(id, edge);
  const seen = device.data;
  return (
    <div className="space-y-4">
      {device.error && <RefetchError error={device.error} onRetry={() => void device.refetch()} />}
      {seen?.queries === 0 && (
        <AttentionCallout item={{ tone: "info", title: "Not in the retained query log", effect: "No logged query from this device is retained, so there is no activity to show." }} />
      )}
      <Activity subject={{ device: id }} edge={edge} what="The device's activity">
        {(_, __, window) => <Got id={id} edge={edge} window={window} />}
      </Activity>
      {!!seen?.queries && (
        <Facts
          items={[
            ["Asked from", <SafeText key="addresses" mono>{seen.addresses.join(", ") || "—"}</SafeText>],
            ["Last query", seen.last_seen ? formatRelative(seen.last_seen) : "—"],
          ]}
        />
      )}
    </div>
  );
}
