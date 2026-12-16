// One device's temporary allows, on its page in Client Devices: what it is allowed, under which
// profile, until when, and the revoke. The states are core's (`AllowState`, as of the edge's last
// report): active, a revoke requested and not confirmed yet, revoked, ended, expired.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Confirm } from "@/components/patterns/confirm";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, PagedListError } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { qk, revokeAllow, usePagedList } from "@/api/queries";
import { ApiError } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useConnection } from "@/api/events";
import type { TempAllowView } from "@/api/types";
import { ProfilePill } from "@/features/unifi/listing";
import { escapeControl } from "@/lib/text";
import { allowStatus } from "./allow-state";

/** `GET temp-allows?state`: `active`, or `recent` (ended or past the reported expiry). */
type Wanted = "active" | "recent";

/** The device as its page names it: its edge and the controller's ID of it. */
interface Device {
  edge: string;
  id: string;
}

/**
 * How often an open list reads again while the event socket is down. While it is open, core's
 * `temp_allow` events say when allows change (allow records from an edge's log, a revoke
 * requested or acknowledged, a reported expiry passed: api/events.ts), so nothing polls; the lists
 * read once more when it first opens (api/events.ts keptByEvents).
 */
const TEMP_ALLOWS_POLL = 60_000;

/** A device's allows in one state, newest first, a page of 100 at a time (core filters before paging). */
function useTempAllows(state: Wanted, { edge, id: device }: Device) {
  const live = useConnection() === "open";
  return usePagedList({
    queryKey: [...qk.tempAllows, state, edge, device],
    fetchPage: (cursor, signal) => unwrap(client.GET("/api/ui/v1/temp-allows", { params: { query: { state, edge, device, cursor, limit: 100 } }, signal })),
    rowKey: (a) => a.allow_id,
    interval: live ? undefined : TEMP_ALLOWS_POLL,
  });
}

const KIND: Record<string, string> = { dns: "Name", ip: "Address" };

/** What an allow lets through, in words: a name (a DNS allow) or an address (a firewall allow). */
const kindWord = (kind: string | null | undefined) => (kind && Object.hasOwn(KIND, kind) ? KIND[kind] : "Target");

/** The time that goes with an allow's state, and what it is the time of. */
function stateTime(a: TempAllowView): { word: string; at?: string | null } {
  if (a.revoke_pending) return { word: "requested ", at: a.revoke_requested_at };
  if (a.state === "active") return { word: "expires ", at: a.expires_at };
  if (a.state === "revoked") return { word: "confirmed ", at: a.revoke_acked_at };
  return { word: "", at: a.ended_at };
}

/** An allow's state in words, with the time that goes with it: when it expires, was requested, confirmed or ended. */
function AllowState({ allow: a }: Readonly<{ allow: TempAllowView }>) {
  const s = allowStatus(a);
  const { word, at } = stateTime(a);
  return (
    <span className="flex flex-col gap-0.5" title={s.help}>
      <StatusText tone={s.tone}>{s.label}</StatusText>
      <span className="text-caption text-muted-foreground">
        {word}
        <TimeAgo value={at} />
      </span>
    </span>
  );
}

/** The profile a name's allow holds under. An address's allow is the firewall's, for the device under any profile. */
function AllowProfile({ allow: a }: Readonly<{ allow: TempAllowView }>) {
  if (a.profile)
    return (
      <Link to="/profiles/$profileId" params={{ profileId: a.profile }}>
        <ProfilePill id={a.profile} />
      </Link>
    );
  return <span className="text-muted-foreground">{a.kind === "ip" ? "Any profile" : "Not reported"}</span>;
}

const COLUMNS: Column<TempAllowView>[] = [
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
        {/* At phone width the state is under the target, so the name has the row's width. */}
        <span className="sm:hidden" data-slot="state-under-name">
          <AllowState allow={a} />
        </span>
      </span>
    ),
  },
  { id: "profile", header: "Profile", priority: "status", className: "sm:w-1/4", cell: (a) => <AllowProfile allow={a} /> },
  { id: "state", header: "State", priority: "status", hiddenBelowSm: true, className: "sm:w-1/4", cell: (a) => <AllowState allow={a} /> },
];

/** The revoke of an allow in force, confirmed first. One with a revoke pending has none. */
function revokeColumn(busy: boolean, revoke: (a: TempAllowView) => void): Column<TempAllowView> {
  return {
    id: "revoke",
    header: "Revoke",
    headerHidden: true,
    priority: "action",
    cell: (a) =>
      a.state === "active" && !a.revoke_pending ? (
        <Confirm
          title={`Revoke the allow for ${escapeControl(a.target ?? a.allow_id)}?`}
          description="It is blocked again for this device as soon as the edge applies the revoke. An edge that is offline applies it when it reconnects; until then the allow stays in force and shows as Revoke requested."
          confirmLabel="Revoke"
          destructive
          onConfirm={() => revoke(a)}
        >
          <Button size="sm" variant="outline" disabled={busy} aria-label={`Revoke ${a.target ?? a.allow_id}`}>
            Revoke
          </Button>
        </Confirm>
      ) : null,
  };
}

function AllowList({ state, device, action }: Readonly<{ state: Wanted; device: Device; action?: Column<TempAllowView> }>) {
  const q = useTempAllows(state, device);
  const active = state === "active";
  if (q.data === undefined) return q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : <LoadingState rows={2} />;
  return (
    <div className="space-y-3">
      <PagedListError query={q} placement="top" what="more allows" />
      <CollectionTable
        label={active ? "Active temporary allows" : "Ended temporary allows"}
        columns={action ? [...COLUMNS, action] : COLUMNS}
        rows={q.data.pages.flatMap((p) => p.items)}
        rowKey={(a) => a.allow_id}
        rowLabel={(a) => a.target ?? a.allow_id}
        empty={<Empty title={active ? "No temporary allow is in force." : "No ended allow is kept."} />}
      />
      <PagedListError query={q} placement="bottom" what="more allows" />
      {q.hasNextPage && (
        <Button variant="outline" onClick={() => void q.fetchNextPage()} disabled={q.isFetching}>
          Load more
        </Button>
      )}
    </div>
  );
}

export function DeviceAllows({ device }: Readonly<{ device: Device }>) {
  const qc = useQueryClient();
  const { outcome, run, clear, busy } = useOutcome();
  const [ended, setEnded] = React.useState(false);

  const revoke = (a: TempAllowView) => {
    const what = a.target ?? "the allow";
    void run(
      {
        doing: `Asking the edge to revoke ${what}…`,
        done: `Revoke requested: ${what}. It stays in force until the edge confirms.`,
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

  return (
    <Panel
      title="Temporary allows"
      description="Blocked names and addresses this device may reach for a limited time. It makes them itself, from the block page or the browser extension, where its profile permits it. States are as of the edge's last report."
    >
      {/* The panel keeps its place on the page however many allows there are: they scroll inside it. */}
      <div className="max-h-96 space-y-3 overflow-y-auto">
        <OutcomeNote outcome={outcome} onDismiss={clear} />
        <AllowList
          state="active"
          device={device}
          action={revokeColumn(busy, revoke)}
        />
        <details onToggle={(e) => setEnded(e.currentTarget.open)}>
          <summary className="w-fit cursor-pointer text-small text-muted-foreground">Ended allows</summary>
          {ended && (
            <div className="mt-2">
              <AllowList state="recent" device={device} />
            </div>
          )}
        </details>
      </div>
    </Panel>
  );
}
