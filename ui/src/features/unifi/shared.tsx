import { useEffect, useRef } from "react";
import { assignmentReason } from "./reasons";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { EffectiveView } from "@/api/schema";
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
  const error = status.data?.last_read?.error;
  const qc = useQueryClient();
  const revision = status.data && JSON.stringify([
    status.data.controller?.updated_at, status.data.last_complete_read?.read_id,
    status.data.edges.map((e) => [e.edge, e.site, e.assignment]),
  ]);
  const previous = useRef(revision);
  useEffect(() => {
    if (!revision || previous.current === revision) return;
    previous.current = revision;
    // Inventory can load before status, including while the first controller read finishes.
    void qc.invalidateQueries({ queryKey: ["unifi"], predicate: (q) => q.queryKey[1] !== "status" && q.queryKey[1] !== "writes" });
  }, [qc, revision]);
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
        <Panel title="Policy delivery" description={status.data?.writes_enabled ? "Controller writes enabled" : "Read-only access"}>
          {error && <p role="alert"><SafeText>{error.detail ?? error.code}</SafeText></p>}
          {status.data?.edges.filter((e) => e.site && (!edge || edge === e.edge)).map((e) => {
            const site = status.data.sites.find((s) => s.id === e.site);
            return (
              <div key={e.edge} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-small">
                <EdgeName edge={e.edge} />
                <StatusText tone={site?.freshness === "fresh" ? "ok" : "attention"}>{site?.freshness ?? "missing"}</StatusText>
                {site?.observed_at && <span>Observed <TimeAgo value={site.observed_at} /></span>}
                {e.lease_expires_at && <span>Expiry {formatTime(e.lease_expires_at)}</span>}
                <span className="break-all">Offered <SafeText mono>{e.assignment ?? "—"}</SafeText></span>
                <span className="break-all">Applied <SafeText mono>{e.applied ?? "—"}</SafeText></span>
                <StatusText tone={e.state === "active" ? "ok" : "attention"}>{e.state === "pending" ? "Awaiting activation" : e.state}</StatusText>
              </div>
            );
          })}
        </Panel>
      )}
    </>
  );
}

export function DnsAccess({ policy }: { policy: Pick<EffectiveView, "ordinary" | "named"> }) {
  const { ordinary, named } = policy;
  const reason = ordinary.refusal ?? ordinary.selected;
  const namedReason = named.refusal ?? named.selected;
  return (
    <div className="space-y-0.5">
      <StatusText tone={ordinary.profile ? "ok" : "attention"}><SafeText>{ordinary.profile ?? "Refused"}</SafeText></StatusText>
      <div className="text-small"><SafeText>{reason && assignmentReason(reason)}</SafeText></div>
      <div className="text-caption text-muted-foreground">Named DoH / DoT · <SafeText>{named.profiles.join(", ") || "None"}</SafeText>
        {namedReason && namedReason !== reason && <> · <SafeText>{assignmentReason(namedReason)}</SafeText></>}</div>
    </div>
  );
}
