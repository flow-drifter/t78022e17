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
            <ul className="space-y-1">
              {bindings.map((b) => (
                <li key={b.id}>
                  <EdgeName edge={b.edge} /> · <SafeText>{b.site}</SafeText> · <SafeText>{b.kind.replaceAll("_", " ")}</SafeText>{" "}
                  <Link className="underline underline-offset-2" to="/networks" search={{ edge: b.edge, record: inventoryKey(b.edge, b.site, b.kind, b.object) }}>
                    <SafeText>{b.name || b.object}</SafeText>
                  </Link>
                  {b.additional && " · Named DNS only"}
                  {b.state !== "active" && <> · <SafeText>{b.state.replaceAll("_", " ")}</SafeText></>}
                </li>
              ))}
            </ul>
          </Panel>
        );
      }}
    </QueryView>
  );
}
