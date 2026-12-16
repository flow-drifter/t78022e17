import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { ProfileMember, ProfileObject, ProfileUsage } from "@/api/schema";
import { RefetchError } from "@/components/patterns/states";
import { EdgeName } from "./shared";

export function useProfileUsage() {
  return useQuery({
    queryKey: ["unifi", "profile-usage"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/profile-usage", { signal })),
  });
}

/** Whether a network, client or UniFi device uses the profile. */
export const isUsed = (usage: ProfileUsage | undefined) => !!usage && usage.bindings.length + usage.members.length > 0;

/** Where a member is listed, found by its MAC. */
export const memberPage = (m: ProfileMember) => m.kind === "device_tag" ? "/unifi-devices" as const : "/client-devices" as const;

/** How many clients and UniFi devices these are: one can be listed as both profile and allowed. */
export const deviceCount = (members: ProfileMember[]) => new Set(members.map((m) => [m.edge, m.kind, m.mac].join(" "))).size;

/** What is left to do for one edge's groups and tags; empty when they are ready. */
function unready(objects: ProfileObject[]) {
  const count = (state: ProfileObject["state"]) => objects.filter((o) => o.state === state).length;
  return [
    count("missing") > 0 && `${count("missing")} of ${objects.length} not in UniFi yet. Picket creates them.`,
    count("duplicated") > 0 && "Duplicates in UniFi. Picket merges them.",
    count("unsupported") > 0 && "This controller does not offer all of them.",
  ].filter(Boolean).join(" ");
}

const counted = (n: number, what: string) => `${n} ${n === 1 ? what : `${what}s`}`;

/** What a change of the profile reaches, in a line; and the edges whose UniFi groups and tags for it are not ready. */
export function ProfileUse({ profile }: Readonly<{ profile: string }>) {
  const usage = useProfileUsage();
  const used = usage.data?.find((p) => p.profile === profile);
  if (!used) return usage.error ? <RefetchError what="what uses this profile" error={usage.error} onRetry={() => void usage.refetch()} /> : null;
  const { bindings, members, objects, edges } = used;
  const inactive = bindings.filter((b) => b.state !== "active").length;
  const devices = deviceCount(members);
  const by = [bindings.length > 0 && counted(bindings.length, "network"), devices > 0 && counted(devices, "device")].filter(Boolean).join(" and ");
  const waiting = [...new Set(objects.map((o) => o.edge))].map((edge) => ({ edge, left: unready(objects.filter((o) => o.edge === edge)) })).filter((w) => w.left);
  return (
    <div data-slot="profile-use" className="space-y-1 text-small">
      {by && (
        <p>
          Used by {by}, on {counted(edges.length, "edge")}. A change here reaches all of them.
          {inactive > 0 && <span className="text-attention-foreground"> {counted(inactive, "network assignment")} not active.</span>}
        </p>
      )}
      {waiting.map((w) => (
        <p key={w.edge} className="text-attention-foreground">
          <EdgeName edge={w.edge} /> · UniFi groups and tags: {w.left}
        </p>
      ))}
    </div>
  );
}
