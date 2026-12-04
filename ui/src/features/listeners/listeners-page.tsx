import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, Explain, PageHeader } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useEntities } from "@/api/queries";
import type { ListenerDef } from "@/api/types";
import { LISTENER_PROTO, label } from "@/lib/terms";
import { ConfigRollout } from "@/features/rollout/rollout";
import type { ListenerOnEdge } from "./checks";
import { stateOf, useOnEdges } from "./on-edges";
import { LISTENERS_FOLLOW } from "./search";

function NewListener() {
  return (
    <Button asChild size="sm">
      <Link to="/new/listener">
        <PlusIcon /> New listener
      </Link>
    </Button>
  );
}

/** How a listener proves who it is, in words. */
export function certificateText(l: ListenerDef): string {
  if (l.proto === "dns") return "None: plain DNS is not encrypted";
  if (l.tls?.managed) return `LAN CA, as ${l.tls.managed}`;
  if (l.tls?.cert_file) return `Files on the edge: ${l.tls.cert_file}`;
  return "None set";
}

/** A listener's edges, each with what it reported: one line per edge, the worst first. */
function OnEdges({ rows }: { rows: ListenerOnEdge[] }) {
  if (rows.length === 0) return <StatusText tone="neutral">On no edge: nothing answers on it</StatusText>;
  const rank = { failed: 0, refused: 0, unreported: 1, pending: 2, serving: 3 } as const;
  // An edge whose report lacks what the listener names comes before the others of its state, so a
  // warning is never only in "and N more".
  const worse = (r: ListenerOnEdge) => rank[r.state] * 2 + (r.fit?.tone === "problem" ? 0 : 1);
  const sorted = [...rows].sort((a, b) => worse(a) - worse(b));
  return (
    <ul className="space-y-0.5">
      {sorted.slice(0, 4).map((r) => (
        <li key={r.edge} data-edge={r.edge} data-state={r.state} className="flex flex-wrap items-center gap-x-2">
          <Link to="/edges/$edgeId" params={{ edgeId: r.edge }} className="hover:underline">
            <SafeText>{r.name}</SafeText>
          </Link>
          <StatusText tone={stateOf(r).tone} className="text-small">
            {stateOf(r).word}
          </StatusText>
          {r.fit?.tone === "problem" && (
            <StatusText tone="attention" className="text-small">
              Names an interface or address the edge lacks
            </StatusText>
          )}
        </li>
      ))}
      {sorted.length > 4 && <li className="text-small text-muted-foreground">and {sorted.length - 4} more</li>}
    </ul>
  );
}

/**
 * Listeners: the addresses and protocols on which edges answer DNS. Each row says, per edge,
 * whether the edge opened the listener, from what the edges report.
 */
export function ListenersPage() {
  const listeners = useEntities("listeners");
  // Only edges some listener is on have rows here: only theirs are read again when their reports go stale.
  const on = useOnEdges(LISTENERS_FOLLOW, [...new Set((listeners.data ?? []).flatMap((l) => l.edges ?? []))]);
  const columns: Column<ListenerDef>[] = [
    {
      id: "listener",
      header: "Listener",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (l) => (
        <Link to="/listeners/$listenerId" params={{ listenerId: l.id ?? "" }} className="font-medium hover:underline">
          <SafeText>{l.name || l.id}</SafeText>
        </Link>
      ),
    },
    { id: "edges", header: "On its edges", priority: "status", cell: (l) => <OnEdges rows={on.of(l)} /> },
    { id: "proto", header: "Protocol", priority: "detail", from: "sm", sort: (a, b) => (a.proto ?? "").localeCompare(b.proto ?? ""), cell: (l) => label(LISTENER_PROTO, l.proto) },
    { id: "bind", header: "Address and port", priority: "detail", from: "sm", cell: (l) => <Mono>{l.bind}</Mono> },
    { id: "tls", header: "Certificate", priority: "detail", from: "lg", cell: (l) => <SafeText>{certificateText(l)}</SafeText> },
    {
      id: "api",
      header: "Temporary-allow endpoint",
      priority: "detail",
      from: "xl",
      cell: (l) => (l.proto !== "doh" ? <span className="text-muted-foreground">Does not apply</span> : l.api ? "Served" : "Not served"),
    },
  ];
  return (
    <div className="space-y-4">
      <PageHeader
        title="Listeners"
        description="A listener is an address and port on which edges answer DNS queries: plain DNS, DNS over TLS or DNS over HTTPS. A listener gives no profile by itself: the client list, the path or name a device used, or the default profile decides."
        actions={<NewListener />}
      />
      <ConfigRollout followKey={LISTENERS_FOLLOW} title="The change's way to the edges" />
      <QueryView query={listeners} what="Listeners" rows={4}>
        {(list) => (
          <CollectionTable
            label="Listeners"
            columns={columns}
            rows={list}
            rowKey={(l) => l.id ?? ""}
            rowLabel={(l) => l.name || l.id || ""}
            empty={
              <Empty title="No listeners." action={<NewListener />}>
                Without a listener no edge answers DNS queries. Add one for each address devices send their queries to.
              </Empty>
            }
          />
        )}
      </QueryView>
      <Explain>
        &quot;Opened&quot; means the edge applied the configuration that holds the listener and reported no problem with it. An edge reports a listener it could not open, with its reason; core also checks each listener against the interfaces and
        addresses the edge reports, and says when one names something the edge lacks.
      </Explain>
    </div>
  );
}
