// The memberships of an alert about a UniFi group member without a client record, each with its
// removal. The client has no page of its own to remove them from.
import { useControllerStatus, useEdgeUnifi } from "@/api/queries";
import { SafeText } from "@/components/patterns/text";
import type { Alert } from "@/api/types";
import { detailsOf, text } from "@/features/alerts/kinds";
import { ProfilePill } from "./listing";
import { ControllerWrite } from "./memberships";

export function LeftBehindMemberships({ alert }: Readonly<{ alert: Alert }>) {
  const details = detailsOf(alert);
  const edge = text(details.edge) ?? "";
  const generation = text(details.generation) ?? "";
  const mac = text(details.mac) ?? "";
  const groups = (Array.isArray(details.groups) ? details.groups : []) as { id: string; name: string; profile: string | null }[];
  const status = useControllerStatus();
  const unifi = useEdgeUnifi(edge);
  const writable = !!unifi?.writes_enabled && !status.error;
  return (
    <div className="space-y-2">
      <p>Client groups that list <SafeText mono>{mac}</SafeText>:</p>
      <ul className="divide-y rounded-md border">
        {groups.map((g) => (
          <li key={g.id} className="flex flex-wrap items-center justify-between gap-3 px-3 py-2">
            <span className="flex min-w-0 flex-wrap items-center gap-2">
              <SafeText>{g.name || g.id}</SafeText>
              {g.profile ? <ProfilePill id={g.profile} /> : <span className="text-small text-muted-foreground">No profile</span>}
            </span>
            <ControllerWrite
              label="Remove from group"
              disabled={!writable}
              preview={<p>Remove client <SafeText mono>{mac}</SafeText> from <SafeText>{g.name || g.id}</SafeText>. Its other groups stay unchanged.</p>}
              body={{ generation, edge, op: { set_client_groups: { mac, add: [], remove: [g.id], if_no_record: true } } }}
            />
          </li>
        ))}
      </ul>
      {!writable && <p className="text-small">Read only. Controller write permission has not been verified.</p>}
    </div>
  );
}
