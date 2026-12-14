import { NetworkIcon, TagIcon, UsersIcon } from "lucide-react";
import { inventoryKey } from "./search";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { client, unwrap } from "@/api/http";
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

const icons = { network: NetworkIcon, client_group: UsersIcon, device_tag: TagIcon };

export function ProfileAssignments({ profile }: { profile: string }) {
  const usage = useProfileUsage();
  return (
    <QueryView query={usage} what="Profile assignments">
      {(data) => {
        const usage = data.find((p) => p.profile === profile);
        if (!usage?.bindings.length) return null;
        const bindings = usage.bindings;
        const count = usage.edges.length;
        return (
          <Panel title={`Used on ${count} ${count === 1 ? "edge" : "edges"}`}
            description="Editing this shared profile affects every assignment below. Change an assignment in Networks to limit its scope.">
            <ul className="grid gap-2 text-small md:grid-cols-2">
              {bindings.map((b) => {
                const Icon = icons[b.kind];
                return <li key={b.id} className="flex items-center gap-3 rounded-md border px-3 py-2">
                  <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                  <div className="min-w-0">
                    <Link className="underline underline-offset-2" to="/networks" search={{ edge: b.edge, record: inventoryKey(b.edge, b.site, b.kind, b.object) }}>
                      <SafeText>{b.name || b.object}</SafeText>
                    </Link>
                    {b.additional && " · Named DNS only"}
                    {b.state !== "active" && <> · <SafeText>{b.state.replaceAll("_", " ")}</SafeText></>}
                    <div className="text-caption text-muted-foreground">
                      <EdgeName edge={b.edge} /> · <SafeText>{b.site}</SafeText> · <SafeText>{b.kind.replaceAll("_", " ")}</SafeText>
                    </div>
                  </div>
                </li>;
              })}
            </ul>
          </Panel>
        );
      }}
    </QueryView>
  );
}
