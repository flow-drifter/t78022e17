import { assignmentReason } from "./reasons";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { Effective } from "@/api/schema";
import { PageHeader, Panel } from "@/components/patterns/page";
import { EdgeSelector } from "@/components/patterns/scope";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { formatTime } from "@/lib/format";
import { errorMessage } from "@/api/errors";

export function useControllerStatus() {
  return useQuery({
    queryKey: ["unifi", "status"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/status", { signal })),
    refetchInterval: 30_000,
  });
}

export function useScope() {
  const search: { edge?: string; record?: string } = useSearch({ strict: false });
  const navigate = useNavigate();
  const change = (edge?: string, record?: string) => void navigate({ to: ".", search: { edge, record } });
  return { ...search, change };
}

export function EdgeName({ edge }: { edge: string }) {
  return <Link className="underline underline-offset-2" to="/edges/$edgeId" params={{ edgeId: edge }}><SafeText>{edge}</SafeText></Link>;
}

export function InventoryHeader({ title, description }: { title: string; description: string }) {
  const { edge, change } = useScope();
  const status = useControllerStatus();
  const controller = status.data?.controller;
  return (
    <>
      <PageHeader title={title} description={description} actions={
        <>
          <EdgeSelector value={edge ?? "all"} onChange={(value) => change(value === "all" ? undefined : value)} />
          <Button variant="outline" asChild><Link to="/networks/controller">Controller settings</Link></Button>
        </>
      } />
      {status.error && <p role="alert">Cannot verify controller status. {errorMessage(status.error)}</p>}
      {status.data && !controller && <p>No controller configured. Connect a controller to read UniFi inventory.</p>}
      {controller && (
        <Panel title="Policy delivery" description={controller.capabilities.writes ? "Controller writes enabled" : "Read-only access"}>
          {controller.error && <p role="alert"><SafeText>{controller.error.detail}</SafeText></p>}
          {status.data?.edges.filter((e) => e.site && (!edge || edge === e.edge)).map((e) => (
            <div key={e.edge} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-small">
              <EdgeName edge={e.edge} />
              <StatusText tone={e.freshness === "current" ? "ok" : "attention"}>{e.freshness}</StatusText>
              {e.observed_at && <span>Observed <TimeAgo value={e.observed_at} /></span>}
              {e.expires_at && <span>Expiry {formatTime(e.expires_at)}</span>}
              <span>Offered <SafeText mono>{e.issued ?? "—"}</SafeText></span>
              <span>Applied <SafeText mono>{e.applied ?? "—"}</SafeText></span>
              {e.issued && e.issued !== e.applied && <StatusText tone="attention">Awaiting activation</StatusText>}
            </div>
          ))}
        </Panel>
      )}
    </>
  );
}

export function DnsAccess({ policy }: { policy: Effective }) {
  const reason = policy.refusal ?? policy.reason;
  return (
    <div className="space-y-0.5">
      <StatusText tone={policy.ordinary ? "ok" : "attention"}><SafeText>{policy.ordinary ?? "Refused"}</SafeText></StatusText>
      <div className="text-small"><SafeText>{assignmentReason(reason)}</SafeText></div>
      <div className="text-caption text-muted-foreground">Named DoH / DoT · <SafeText>{policy.named.join(", ") || "None"}</SafeText></div>
    </div>
  );
}
