// Temporary allows: who is allowed what, on which edge, until when; and the revoke. The states
// are core's (`AllowState`, as of each edge's last report): active, a revoke requested and not
// confirmed yet, revoked, ended, expired. Core cannot make an allow (API-NEEDS A-26): the page
// says where they are made.
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { ConfirmImpact } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge } from "@/components/patterns/pair-badge";
import { EdgeSelector } from "@/components/patterns/scope";
import { ErrorState, LoadingState, PagedListError } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { qk, revokeAllow, useEdges, usePagedList } from "@/api/queries";
import { ApiError } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useConnection } from "@/api/events";
import type { TempAllowView } from "@/api/types";
import { DeviceLink, DeviceQueries } from "@/features/devices/link";
import { formatTime } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { allowStatus } from "./allow-state";
import type { AllowsSearch } from "./search";

/** `GET temp-allows?state`: `active`, or `recent` (ended or past the reported expiry). */
type Wanted = "active" | "recent";

/**
 * How often an open list reads again while the event socket is down. While it is open, core's
 * `temp_allow` events say when allows change (allow records from an edge's log, a revoke
 * requested or acknowledged, a reported expiry passed: api/events.ts), so nothing polls; the lists
 * read once more when it first opens (api/events.ts keptByEvents).
 */
export const TEMP_ALLOWS_POLL = 60_000;

/** One state's allows, newest first, a page of 100 at a time (core filters by state before paging). */
function useTempAllows(state: Wanted, edge: string) {
  const live = useConnection() === "open";
  return usePagedList({
    queryKey: [...qk.tempAllows, state, edge],
    fetchPage: (cursor, signal) =>
      unwrap(
        client.GET("/api/ui/v1/temp-allows", {
          params: { query: { state, edge: edge === "all" ? undefined : edge, cursor, limit: 100 } },
          signal,
        }),
      ),
    rowKey: (a) => `${a.edge}/${a.allow_id}`,
    interval: live ? undefined : TEMP_ALLOWS_POLL,
  });
}

const KIND: Record<string, string> = { dns: "Name", ip: "Address" };

/** What an allow lets through, in words: a name (a DNS allow) or an address (a firewall allow). */
const kindWord = (kind: string | null | undefined) => (kind && Object.hasOwn(KIND, kind) ? KIND[kind] : "Target");

const keyOf = (a: TempAllowView) => `${a.edge}/${a.allow_id}`;

/** An allow's state in words, with the time that goes with it: when it expires, was requested, confirmed or ended. */
function AllowState({ allow: a }: { allow: TempAllowView }) {
  const s = allowStatus(a);
  const when = a.revoke_pending ? a.revoke_requested_at : a.state === "active" ? a.expires_at : (a.ended_at ?? (a.state === "revoked" ? a.revoke_acked_at : null));
  return (
    <span className="flex flex-col gap-0.5" title={s.help}>
      <StatusText tone={s.tone}>{s.label}</StatusText>
      <span className="text-caption text-muted-foreground">
        {a.revoke_pending ? "requested " : a.state === "active" ? "expires " : a.state === "revoked" ? "confirmed " : ""}
        <TimeAgo value={when} />
      </span>
    </span>
  );
}

/** Who an allow is for: the device (its name or MAC), with the address it was made from. */
function AllowDevice({ allow: a, range }: { allow: TempAllowView; range?: boolean }) {
  const key = a.device ?? a.source_addr;
  if (!key) return <span className="text-muted-foreground">Not reported</span>;
  // The queries behind the allow: the device's, or its address's when no controller lists it.
  // Whether the allow covers the names below is not served (API-NEEDS A-26), so the link shows the name and below.
  const name = a.kind === "dns" && a.target ? { name: a.target, match: "suffix" as const } : {};
  return (
    <span className="flex flex-col gap-0.5">
      <DeviceLink id={a.device_id} className="underline underline-offset-2">
        <SafeText>{key}</SafeText>
      </DeviceLink>
      {a.device && a.source_addr && (
        <span className="text-caption text-muted-foreground">
          from <SafeText mono>{a.source_addr}</SafeText>
        </span>
      )}
      {!a.device && <span className="text-caption text-muted-foreground">Known by its source address</span>}
      {range && (
        <DeviceQueries id={a.device_id} address={a.source_addr} search={name} className="text-caption underline underline-offset-2">
          Its queries
          {a.kind === "dns" && a.target ? " for this name and below" : ""}
        </DeviceQueries>
      )}
    </span>
  );
}

export function TemporaryAllowsPage() {
  const search: AllowsSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const edge = search.edge ?? "all";
  return (
    <div className="space-y-4">
      <PageHeader
        title="Temporary allows"
        description="A temporary allow lets one device reach a blocked name or address for a limited time. Nothing else changes: other devices stay blocked, and the allow ends by itself."
        actions={<EdgeSelector value={edge} onChange={(e) => void navigate({ to: "/temporary-allows", search: { edge: e === "all" ? undefined : e } })} />}
      />
      <Explain>
        A device makes one for itself from the block page or the browser extension, where its profile permits self-service (a profile&apos;s Settings, Temporary allows). Picket cannot make one for a device from here yet; it can
        revoke one. States are as of each edge&apos;s last report.
      </Explain>
      <AllowSection state="active" edge={edge} pointAt={search.allow && search.edge ? `${search.edge}/${search.allow}` : undefined} />
      <AllowSection state="recent" edge={edge} pointAt={search.allow && search.edge ? `${search.edge}/${search.allow}` : undefined} />
    </div>
  );
}

function AllowSection({ state, edge, pointAt }: { state: Wanted; edge: string; pointAt?: string }) {
  const q = useTempAllows(state, edge);
  const edges = useEdges();
  const qc = useQueryClient();
  const { outcome, run, clear, busy } = useOutcome();
  const [revoking, setRevoking] = React.useState<TempAllowView | null>(null);
  const edgeName = (id: string) => (edges.data ?? []).find((e) => e.id === id)?.name || id;
  const active = state === "active";
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];

  const revoke = (a: TempAllowView) => {
    setRevoking(null);
    const what = `${a.target ?? "the allow"} for ${a.device ?? a.source_addr ?? "its device"}`;
    void run(
      {
        doing: `Asking ${edgeName(a.edge)} to revoke ${what}…`,
        done: `Revoke requested: ${what}. It stays in force until ${edgeName(a.edge)} confirms.`,
        failed: `The revoke of ${what} was not requested`,
      },
      async () => {
        try {
          await revokeAllow(a.edge, a.allow_id);
        } catch (e) {
          // Core refuses a revoke of an allow that has ended (409): the row here is out of date, so the lists are read again.
          if (e instanceof ApiError && e.status === 409) void qc.invalidateQueries({ queryKey: qk.tempAllows });
          throw e;
        }
        void qc.invalidateQueries({ queryKey: qk.tempAllows });
        void qc.invalidateQueries({ queryKey: ["edges"] });
      },
    );
  };

  const columns: Column<TempAllowView>[] = [
    {
      id: "target",
      header: "Allowed",
      priority: "primary",
      cell: (a) => (
        <span className="flex flex-col gap-0.5">
          <span>
            <span className="text-caption text-muted-foreground">{kindWord(a.kind)} </span>
            {a.target ? <SafeText mono>{a.target}</SafeText> : <span className="text-muted-foreground">not reported</span>}
          </span>
          {/* At phone width the state and the device are under the target; wider, each is a column. */}
          <span className="sm:hidden" data-slot="state-under-name">
            <AllowState allow={a} />
          </span>
          <span className="text-caption text-muted-foreground md:hidden">
            for <SafeText>{a.device ?? a.source_addr}</SafeText>
          </span>
        </span>
      ),
    },
    {
      id: "state",
      header: "State",
      priority: "status",
      // At phone width the state is under the allowed name (above), so the name has the row's width.
      hiddenBelowSm: true,
      cell: (a) => <AllowState allow={a} />,
    },
    { id: "device", header: "Device", priority: "detail", from: "md", cell: (a) => <AllowDevice allow={a} range /> },
    {
      id: "edge",
      header: "Edge",
      priority: "detail",
      from: "lg",
      cell: (a) => (
        <Link to="/edges/$edgeId" params={{ edgeId: a.edge }} className="underline underline-offset-2">
          <SafeText>{edgeName(a.edge)}</SafeText>
        </Link>
      ),
    },
    { id: "created", header: "Made", priority: "detail", from: "lg", className: "text-small whitespace-nowrap", cell: (a) => <TimeAgo value={a.created_at} /> },
    {
      id: "id",
      header: "Allow id on its edge",
      priority: "detail",
      from: "xl",
      className: "text-small",
      cell: (a) => <SafeText mono>{a.allow_id}</SafeText>,
    },
    ...(active
      ? [
          {
            id: "revoke",
            header: "Revoke",
            headerHidden: true,
            priority: "action",
            // Only an active allow without a revoke pending can be revoked.
            cell: (a) =>
              a.state === "active" && !a.revoke_pending ? (
                <Button size="sm" variant="outline" disabled={busy} onClick={() => setRevoking(a)} aria-label={`Revoke ${a.target ?? a.allow_id} for ${a.device ?? a.source_addr ?? "its device"}`}>
                  Revoke
                </Button>
              ) : null,
          } satisfies Column<TempAllowView>,
        ]
      : []),
  ];

  let body: React.ReactNode;
  if (q.data === undefined) body = q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : <LoadingState rows={3} />;
  else
    body = (
      <div className="panel-table-group space-y-3">
        <OutcomeNote outcome={outcome} onDismiss={clear} />
        <PagedListError query={q} placement="top" what="more allows" />
        <CollectionTable
          label={active ? "Active temporary allows" : "Recent temporary allows"}
          columns={columns}
          rows={items}
          rowKey={keyOf}
          selectedRow={pointAt}
          rowLabel={(a) => a.target ?? a.allow_id}
          empty={
            <Empty title={active ? "No temporary allow is in force." : "No temporary allow ended recently."}>
              {active ? (edge === "all" ? "No device has an allow on any edge right now." : "No device has an allow on this edge right now.") : "Ended allows are listed here for as long as core keeps them."}
            </Empty>
          }
        />
        <PagedListError query={q} placement="bottom" what="more allows" />
        {q.hasNextPage && (
          <Button variant="outline" onClick={() => void q.fetchNextPage()} disabled={q.isFetching}>
            Load more
          </Button>
        )}
      </div>
    );
  return (
    <Panel
      title={active ? "In force, as last reported" : "Revoked, ended or past their expiry"}
      description={
        active
          ? "Not ended, not revoked, and not past the expiry the edge last reported. An allow whose revoke the edge has not confirmed yet stays here, as Revoke requested, until the edge reports its end."
          : "Revoked (the edge confirmed the revoke; its log has not reported the end yet), ended (the edge logged the end), or expired: past the expiry the edge last reported, with no later news. An expired allow is not ended yet: the edge's next report can extend it, which puts it back in force, or end it. Kept as long as Settings, Retention keeps temporary allows."
      }
    >
      {body}
      {revoking && (
        <ConfirmImpact
          open
          onOpenChange={(o) => !o && setRevoking(null)}
          title={`Revoke the allow for ${escapeControl(revoking.target ?? revoking.allow_id)}?`}
          effect={
            <>
              {kindWord(revoking.kind)} <SafeText mono>{revoking.target}</SafeText> is blocked again for this device as soon as the edge <SafeText>{edgeName(revoking.edge)}</SafeText> applies the revoke. An edge that is offline applies it
              when it reconnects; until then the allow stays in force and shows as Revoke requested. Made {formatTime(revoking.created_at)}.
            </>
          }
          consumers={{
            state: "known",
            items: revoking.device || revoking.source_addr ? [{ kind: "Device", label: revoking.device ?? revoking.source_addr ?? "", ...(revoking.device_id ? { to: "/devices/$id", params: { id: revoking.device_id } } : {}), effect: "loses this allow" }] : [],
          }}
          none="The edge did not report which device the allow is for."
          confirmLabel="Revoke"
          destructive
          onConfirm={() => revoke(revoking)}
        />
      )}
      {!active && items.length > 0 && (
        <p className="mt-3 text-small text-muted-foreground">
          <PairBadge k="Why an end is missing">Revoked</PairBadge> means the edge confirmed the revoke and the allow is no longer in force, though its log has not reported the end.
        </p>
      )}
    </Panel>
  );
}
