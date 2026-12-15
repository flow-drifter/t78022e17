import { NetworkIcon } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { client, unwrap } from "@/api/http";
import type { ProfileMember, ProfileObject, ProfileUsage } from "@/api/schema";
import { SafeText } from "@/components/patterns/text";
import { QueryView } from "@/components/patterns/states";
import { Panel } from "@/components/patterns/page";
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

/** Whether one edge's groups and tags are there, and what is left to do. */
function readiness(objects: ProfileObject[]) {
  const count = (state: ProfileObject["state"]) => objects.filter((o) => o.state === state).length;
  return [
    count("missing") > 0 && `${count("missing")} of ${objects.length} not in UniFi yet. Picket creates them.`,
    count("duplicated") > 0 && "Duplicates in UniFi. Picket merges them.",
    count("unsupported") > 0 && "This controller does not offer all of them.",
  ].filter(Boolean).join(" ") || "Ready.";
}

export function ProfileAssignments({ profile }: { profile: string }) {
  const usage = useProfileUsage();
  return (
    <QueryView query={usage} what="Profile assignments">
      {(data) => {
        const usage = data.find((p) => p.profile === profile);
        if (!usage) return null;
        const { bindings, members, objects } = usage;
        const edgeCount = usage.edges.length === 1 ? "1 edge" : `${usage.edges.length} edges`;
        const devices = deviceCount(members);
        const edges = [...new Set(objects.map((o) => o.edge))];
        if (!isUsed(usage) && !edges.length) return null;
        return (
          <Panel title={isUsed(usage) ? `Used on ${edgeCount}` : "UniFi groups and tags"}
            description={isUsed(usage) ? "Editing this shared profile affects everything below. Change a network, client or UniFi device on its own page." : undefined}>
            <ul className="grid gap-2 text-small md:grid-cols-2">
              {bindings.map((b) => <li key={b.id} className="flex items-center gap-3 rounded-md border px-3 py-2">
                <NetworkIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                <div className="min-w-0">
                  <Link className="underline underline-offset-2" to="/networks/$edgeId/$object" params={{ edgeId: b.edge, object: b.object }}>
                    <SafeText>{b.name || b.object}</SafeText>
                  </Link>
                  {b.additional && " · Named DNS only"}
                  {b.state !== "active" && <> · <SafeText>{b.state.replaceAll("_", " ")}</SafeText></>}
                  <div className="text-caption text-muted-foreground"><EdgeName edge={b.edge} /> · network</div>
                </div>
              </li>)}
            </ul>
            {!!members.length && <details className="mt-3 text-small">
              <summary className="w-fit cursor-pointer font-medium">{devices} {devices === 1 ? "device has" : "devices have"} it as {devices === 1 ? "its" : "their"} own</summary>
              <ul className="mt-2 grid gap-1 md:grid-cols-2">
                {members.map((m) => <li key={[m.edge, m.kind, m.role, m.mac].join(" ")}>
                  <Link className="underline underline-offset-2" to={memberPage(m)} search={{ edge: m.edge, q: m.mac }}><SafeText>{m.name || m.mac}</SafeText></Link>
                  {m.role === "allow" && " · Named DNS only"} · <EdgeName edge={m.edge} />
                </li>)}
              </ul>
            </details>}
            {edges.map((edge) => <p key={edge} className="mt-3 text-small"><EdgeName edge={edge} /> · UniFi groups and tags: {readiness(objects.filter((o) => o.edge === edge))}</p>)}
          </Panel>
        );
      }}
    </QueryView>
  );
}
