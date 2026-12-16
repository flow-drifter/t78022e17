import { Fragment, useEffect, useRef, type ReactNode } from "react";
import { ProfilePill } from "./listing";
import { assignmentReason } from "./reasons";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useControllerStatus } from "@/api/queries";
import type { EffectiveView } from "@/api/schema";
import { Empty, PageHeader } from "@/components/patterns/page";
import { EdgeSelector } from "@/components/patterns/scope";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { formatTime } from "@/lib/format";
import { errorMessage } from "@/api/errors";

export function useScope() {
  const search: { edge?: string; q?: string; edgesOnly?: boolean } = useSearch({ strict: false });
  const navigate = useNavigate();
  const change = (edge?: string, q = search.q) => void navigate({ to: ".", search: { edge, q: q || undefined, edgesOnly: search.edgesOnly } });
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
  const revision = status.data && JSON.stringify(
    status.data.edges.map((e) => [e.edge, e.controller.generation, e.controller.updated_at, e.last_complete_read?.read_id, e.assignment]),
  );
  const previous = useRef(revision);
  useEffect(() => {
    if (!revision || previous.current === revision) return;
    previous.current = revision;
    // Inventory can load before status, including while the first controller read finishes.
    void qc.invalidateQueries({ queryKey: ["unifi"], predicate: (q) => q.queryKey[1] !== "status" && q.queryKey[1] !== "writes" });
  }, [qc, revision]);
  return useScope();
}

/** Why Picket's changes to a controller are off: no recent complete read of it. */
export const NOT_READY = "Changes are off until Picket has a recent read of this controller.";

export function InventoryHeader({ title, description }: { title: string; description: string }) {
  const { edge, change } = useScope();
  const status = useControllerStatus();
  const edges = status.data?.edges.filter((e) => !edge || edge === e.edge) ?? [];
  const ready = edges.filter((e) => e.ready).length;
  let delivery = "Waiting for a controller read";
  if (ready === edges.length) delivery = "Ready";
  else if (ready > 0) delivery = "Ready on some edges";
  return (
    <>
      <PageHeader title={title} description={description} actions={
        <>
          <EdgeSelector className="w-40" value={edge ?? "all"} onChange={(value) => change(value === "all" ? undefined : value)} />
          {edge && <Button variant="ghost" asChild><Link to="/edges/$edgeId" params={{ edgeId: edge }} search={{ tab: "unifi" }}>UniFi connection</Link></Button>}
        </>
      } />
      {status.error && <p role="alert">Cannot verify controller status. {errorMessage(status.error)}</p>}
      {status.data && !edges.length && <p>Connect an edge to its UniFi controller (the edge’s UniFi tab) to read networks and devices from its console.</p>}
      {edges.map((e) => e.last_read?.error && <p key={e.edge} role="alert"><EdgeName edge={e.edge} /> · <SafeText>{e.last_read.error.detail ?? e.last_read.error.code}</SafeText></p>)}
      {!!edges.length && !status.isError && (
        <details className="space-y-2 text-small">
          <summary className="w-fit cursor-pointer text-muted-foreground">
            Policy delivery · {delivery}
          </summary>
          {edges.map((e) => {
            const site = e.site;
            return (
              <div key={e.edge} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-small">
                <EdgeName edge={e.edge} />
                <StatusText tone={site.freshness === "fresh" ? "ok" : "attention"}>{site.freshness}</StatusText>
                {site.observed_at && <span>Observed <TimeAgo value={site.observed_at} /></span>}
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

/** No row for an object's path. The last read of `edge`, else of each edge, says whether the list may be incomplete. */
export function NotListed({ edge, title, children }: Readonly<{ edge?: string; title: string; children: ReactNode }>) {
  const status = useControllerStatus();
  const owners = status.data?.edges.filter(e => edge === undefined || e.edge === edge) ?? [];
  return <>
    {status.error && <p role="alert">Cannot verify controller status. {errorMessage(status.error)}</p>}
    {owners.map(e => <Fragment key={e.edge}>
      {e.last_read?.error && <p role="alert"><EdgeName edge={e.edge} /> · The last controller read failed: <SafeText>{e.last_read.error.detail ?? e.last_read.error.code}</SafeText></p>}
      {e.site.freshness !== "fresh" && <p className="text-attention-foreground"><EdgeName edge={e.edge} /> · <span>Inventory {e.site.freshness}</span></p>}
    </Fragment>)}
    <Empty title={title}>{children}</Empty>
  </>;
}

export function DnsAccess({ policy }: { policy: Pick<EffectiveView, "ordinary" | "named"> }) {
  const { ordinary, named } = policy;
  const reason = ordinary.refusal ?? ordinary.selected;
  return (
    <div className="space-y-0.5">
      <div className="mb-1 text-caption text-muted-foreground">Ordinary DNS</div>
      <ProfilePill id={ordinary.profile} />
      <div className="text-small"><SafeText>{reason && assignmentReason(reason)}</SafeText></div>
      <div className="text-caption text-muted-foreground">Named DoH / DoT · <SafeText>{named.profiles.join(", ") || "None"}</SafeText></div>
    </div>
  );
}
