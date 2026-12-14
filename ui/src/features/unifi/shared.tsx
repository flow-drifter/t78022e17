import { useEffect, useRef } from "react";
import { ProfilePill } from "./listing";
import { assignmentReason } from "./reasons";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useControllerStatus } from "@/api/queries";
import type { EffectiveView } from "@/api/schema";
import { PageHeader } from "@/components/patterns/page";
import { EdgeSelector } from "@/components/patterns/scope";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { formatTime } from "@/lib/format";
import { errorMessage } from "@/api/errors";

export function useScope() {
  const search: { edge?: string; record?: string; q?: string } = useSearch({ strict: false });
  const navigate = useNavigate();
  const change = (edge?: string, record?: string, q = search.q) => void navigate({ to: ".", search: { edge, record, q: q || undefined } });
  return { ...search, change };
}

export function EdgeName({ edge }: { edge: string }) {
  const status = useControllerStatus();
  const name = status.data?.edges.find(item => item.edge === edge)?.name;
  return <Link className="underline underline-offset-2" to="/edges/$edgeId" params={{ edgeId: edge }}><SafeText>{name || edge}</SafeText></Link>;
}

export function useInventoryScope() {
  const status = useControllerStatus();
  const qc = useQueryClient();
  const revision = status.data && JSON.stringify([
    status.data.controller?.generation, status.data.controller?.updated_at, status.data.last_complete_read?.read_id,
    status.data.edges.map((e) => [e.edge, e.site, e.assignment]),
  ]);
  const previous = useRef(revision);
  useEffect(() => {
    if (!revision || previous.current === revision) return;
    previous.current = revision;
    // Inventory can load before status, including while the first controller read finishes.
    void qc.invalidateQueries({ queryKey: ["unifi"], predicate: (q) => q.queryKey[1] !== "status" && q.queryKey[1] !== "writes" });
  }, [qc, revision]);
  return useScope();
}

export function InventoryHeader({ title, description }: { title: string; description: string }) {
  const { edge, change } = useScope();
  const status = useControllerStatus();
  const controller = status.data?.controller;
  const error = status.data?.last_read?.error;
  return (
    <>
      <PageHeader title={title} description={description} actions={
        <>
          <EdgeSelector className="w-40" value={edge ?? "all"} onChange={(value) => change(value === "all" ? undefined : value)} />
          <Button variant="ghost" asChild><Link to="/networks/controller">UniFi connection</Link></Button>
        </>
      } />
      {status.error && <p role="alert">Cannot verify controller status. {errorMessage(status.error)}</p>}
      {status.data && !controller && <p>Set up the UniFi connection to read networks and devices from your console.</p>}
      {error && <p role="alert"><SafeText>{error.detail ?? error.code}</SafeText></p>}
      {controller && !status.isError && (
        <details className="space-y-2 text-small">
          <summary className="w-fit cursor-pointer text-muted-foreground">
            Policy delivery · {status.data?.writes_enabled ? "Controller writes enabled" : "Read-only access"}
          </summary>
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
                <StatusText tone={e.state === "active" ? "ok" : "attention"}>{e.state}</StatusText>
              </div>
            );
          })}
        </details>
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
      <div className="mb-1 text-caption text-muted-foreground">Ordinary DNS</div>
      <ProfilePill id={ordinary.profile} />
      <div className="text-small"><SafeText>{reason && assignmentReason(reason)}</SafeText></div>
      <div className="text-caption text-muted-foreground">Named DoH / DoT · <SafeText>{named.profiles.join(", ") || "None"}</SafeText>
        {namedReason && namedReason !== reason && <> · <SafeText>{assignmentReason(namedReason)}</SafeText></>}</div>
    </div>
  );
}
