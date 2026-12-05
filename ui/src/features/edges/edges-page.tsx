import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Confirm } from "@/components/patterns/confirm";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, PageHeader } from "@/components/patterns/page";
import { PairBadge } from "@/components/patterns/pair-badge";
import type { EdgeRollout } from "@/components/patterns/rollout";
import { QueryView } from "@/components/patterns/states";
import { StatusText, type Tone } from "@/components/patterns/status";
import { ObjectTabs, tabPanelProps, useTab, type ObjectTab } from "@/components/patterns/tabs";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { client, unwrap } from "@/api/http";
import { useEdgeMutation, useEdges, useEntities, usePendingEdges } from "@/api/queries";
import type { EdgeView, ListenerDef, PendingEdge } from "@/api/types";
import { EDGE_CONDITION, PLATFORM, label } from "@/lib/terms";
import { configRollout, useEdgeStatuses, type EdgeStatuses } from "@/features/rollout/rollout";
import { CopyValue } from "@/features/network/copy";
import { conditionsOf, connectionWords } from "./facts";

const TABS = [
  { id: "edges", label: "Edges" },
  { id: "waiting", label: "Waiting for approval" },
] as const satisfies readonly ObjectTab<string>[];

function AddEdge() {
  return (
    <Button asChild>
      <Link to="/new/edge">
        <PlusIcon /> Add edge
      </Link>
    </Button>
  );
}

const ROLLOUT_WORD: Record<EdgeRollout["state"], string> = { applied: "Applied", pending: "Not applied yet", failed: "Failed to apply", unconfirmed: "Not confirmed" };
const ROLLOUT_TONE: Record<EdgeRollout["state"], Tone> = { applied: "ok", pending: "info", failed: "critical", unconfirmed: "attention" };

/** Whether the edge runs the configuration core published to it, from the shared rollout state. */
function Configuration({ row }: { row: EdgeRollout | undefined }) {
  if (!row) return <StatusText tone="attention">Not known</StatusText>;
  const offline = row.state === "pending" && row.offline;
  return (
    <span className="flex flex-col gap-0.5">
      <StatusText tone={offline ? "attention" : ROLLOUT_TONE[row.state]}>{offline ? "Offline, not applied yet" : ROLLOUT_WORD[row.state]}</StatusText>
      {row.state !== "applied" && typeof row.reason === "string" && <span className="text-caption text-muted-foreground">{row.reason}</span>}
    </span>
  );
}

function Edges({ edges, statuses, listeners }: { edges: EdgeView[]; statuses: EdgeStatuses; listeners: ListenerDef[] | undefined }) {
  const rollout = configRollout(statuses);
  const columns: Column<EdgeView>[] = [
    {
      id: "edge",
      header: "Edge",
      priority: "primary",
      sort: (a, b) => (a.name || a.id || "").localeCompare(b.name || b.id || ""),
      cell: (e) => (
        <Link to="/edges/$edgeId" params={{ edgeId: e.id ?? "" }} className="font-medium hover:underline">
          <SafeText>{e.name || e.id}</SafeText>
        </Link>
      ),
    },
    {
      id: "state",
      header: "Connection and conditions",
      priority: "status",
      sort: (a, b) => Number(b.status?.online ?? false) - Number(a.status?.online ?? false),
      cell: (e) => {
        const c = connectionWords(e.status?.online, e.status?.last_seen);
        const open = conditionsOf(e.status?.conditions);
        return (
          <span className="flex flex-col gap-0.5">
            <StatusText tone={c.tone}>
              {c.word}
              {!e.status?.online && e.status?.last_seen && (
                <span className="font-normal">
                  , last seen <TimeAgo value={e.status.last_seen} />
                </span>
              )}
            </StatusText>
            {open.length > 0 && (
              <StatusText tone="attention" className="text-small">
                {open
                  .slice(0, 2)
                  .map((x) => label(EDGE_CONDITION, x.kind))
                  .join("; ")}
                {open.length > 2 && ` and ${open.length - 2} more`}
                {!e.status?.online && " (as last reported)"}
              </StatusText>
            )}
          </span>
        );
      },
    },
    { id: "config", header: "Configuration", priority: "detail", from: "sm", cell: (e) => <Configuration row={rollout.find((r) => r.edge === e.id)} /> },
    {
      id: "listeners",
      header: "Listeners",
      priority: "detail",
      from: "md",
      cell: (e) => {
        const ids = e.listeners;
        if (ids.length === 0) return <StatusText tone="neutral">None: it answers no queries</StatusText>;
        return (
          <span>
            {ids.slice(0, 4).map((id, i) => (
              <span key={id}>
                {i > 0 && ", "}
                <Link to="/listeners/$listenerId" params={{ listenerId: id }} className="hover:underline">
                  <SafeText>{listeners?.find((l) => l.id === id)?.name || id}</SafeText>
                </Link>
              </span>
            ))}
            {ids.length > 4 && <span className="text-small text-muted-foreground"> and {ids.length - 4} more</span>}
          </span>
        );
      },
    },
    { id: "platform", header: "Platform", priority: "detail", from: "lg", cell: (e) => <PairBadge k="Platform">{label(PLATFORM, e.platform)}</PairBadge> },
    {
      id: "version",
      header: "Software",
      priority: "detail",
      from: "xl",
      cell: (e) => {
        const v = statuses.statuses.get(e.id ?? "")?.hello?.edge_version;
        return v ? <SafeText mono>{v}</SafeText> : <span className="text-muted-foreground">Not reported</span>;
      },
    },
  ];
  return (
    <CollectionTable
      label="Edges"
      columns={columns}
      rows={edges}
      rowKey={(e) => e.id ?? ""}
      rowLabel={(e) => e.name || e.id || ""}
      empty={
        <Empty title="No edges." action={<AddEdge />}>
          Nothing is filtered until an edge is added. Install picket-edge on the gateway or a server of the network, then add it here by its key.
        </Empty>
      }
    />
  );
}

/**
 * Keys that tried to connect and are not an edge yet. Everything in a row except the key was
 * claimed by whoever holds the key, so it is labelled as a claim; approving happens on its own
 * page, where the key is compared first.
 */
function Waiting({ pending }: { pending: PendingEdge[] }) {
  const out = useOutcome();
  const forget = useEdgeMutation((fp: string) => unwrap(client.DELETE("/api/ui/v1/edges/pending/{fp}", { params: { path: { fp } } })));
  const columns: Column<PendingEdge>[] = [
    { id: "key", header: "Key fingerprint", priority: "primary", cell: (p) => <CopyValue value={p.key} label={`Copy the key fingerprint ${p.key}`} /> },
    {
      id: "act",
      className: "max-sm:w-28",
      header: "Actions",
      headerHidden: true,
      priority: "action",
      cell: (p) => (
        <span className="flex flex-wrap justify-end gap-2">
          <Button asChild size="sm" className="max-sm:h-auto max-sm:max-w-full max-sm:px-1 max-sm:py-1 max-sm:text-center max-sm:whitespace-normal">
            <Link to="/new/edge" search={{ pending: p.key_path }} aria-label={`Review and approve key ${p.key}`}>
              Review and approve
            </Link>
          </Button>
          <Confirm
            title="Forget this key?"
            description={
              <>
                <Mono>{p.key}</Mono> leaves this list. It is listed again if it tries to connect again.
              </>
            }
            confirmLabel="Forget the key"
            onConfirm={() => void out.run({ doing: "Forgetting the key…", done: "The key was forgotten", failed: "The key was not forgotten" }, () => forget.mutateAsync(p.key_path))}
          >
            <Button size="sm" variant="outline" disabled={out.busy} aria-label={`Forget key ${p.key}`}>
              Forget
            </Button>
          </Confirm>
        </span>
      ),
    },
    {
      id: "claimed",
      header: "Name it claims",
      priority: "detail",
      from: "md",
      cell: (p) => (p.claimed_name ? <SafeText>{p.claimed_name}</SafeText> : <span className="text-muted-foreground">None</span>),
    },
    { id: "addr", header: "Connected from", priority: "detail", from: "md", cell: (p) => (p.addr ? <SafeText mono>{p.addr}</SafeText> : <span className="text-muted-foreground">Not known</span>) },
    { id: "first", header: "First tried", priority: "detail", from: "lg", cell: (p) => <TimeAgo value={p.first_seen} /> },
    { id: "last", header: "Last tried", priority: "detail", from: "lg", cell: (p) => <TimeAgo value={p.last_seen} /> },
  ];
  return (
    <div className="space-y-3">
      <p className="text-body text-muted-foreground">
        Keys that tried to connect and are not an edge yet. Anyone who can reach core can put a key here, with any name: approve one only after comparing its fingerprint with what <Mono>picket-edge key</Mono> prints on the machine you
        installed.
      </p>
      <OutcomeNote outcome={out.outcome} onDismiss={out.clear} />
      <CollectionTable
        label="Keys waiting for approval"
        columns={columns}
        rows={pending}
        rowKey={(p) => p.key_path}
        rowLabel={(p) => p.key}
        empty={<Empty title="No key is waiting.">A key appears here when a machine running picket-edge tries to connect with a key core does not know.</Empty>}
      />
    </div>
  );
}

/**
 * Edges: where filtering is enforced. Each row says whether the edge is connected, what it
 * reports wrong, and whether it runs the configuration core published to it.
 */
export function EdgesPage() {
  const edges = useEdges();
  const pending = usePendingEdges();
  const listeners = useEntities("listeners");
  const statuses = useEdgeStatuses();
  const tabs: ObjectTab<(typeof TABS)[number]["id"]>[] = [TABS[0], { ...TABS[1], count: pending.data?.length || undefined }];
  const tab = useTab(tabs);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Edges"
        description="A network edge answers DNS queries for the devices on a network and applies their filtering. It does not have to route the network's traffic. An edge keeps working from its last configuration while core is unreachable; changes for an offline edge apply when it reconnects."
        actions={<AddEdge />}
      />
      <ObjectTabs tabs={tabs} value={tab} label="Edges and waiting keys" />
      {tab === "edges" ? (
        <div {...tabPanelProps("edges")} className="space-y-4 outline-none">
          <QueryView query={edges} what="Edges" rows={4}>
            {(list) => <Edges edges={list} statuses={statuses} listeners={listeners.data} />}
          </QueryView>
          {(pending.data?.length ?? 0) > 0 && (
            <Explain>
              {pending.data?.length === 1 ? "A key is" : `${pending.data?.length} keys are`} waiting for approval.{" "}
              <Link to="/edges" search={{ tab: "waiting" }} className="underline underline-offset-2">
                Review {pending.data?.length === 1 ? "it" : "them"}
              </Link>
            </Explain>
          )}
        </div>
      ) : (
        <div {...tabPanelProps("waiting")} className="outline-none">
          <QueryView query={pending} what="The keys waiting for approval" rows={3}>
            {(list) => <Waiting pending={list} />}
          </QueryView>
        </div>
      )}
    </div>
  );
}
