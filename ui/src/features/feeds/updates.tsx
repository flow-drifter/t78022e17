// A feed's updates (DESIGN §11 area 3, journey 4): the list, one update with what it changed
// and what it could not read, and, for an update that was held or rejected, what the feed uses
// meanwhile, what Picket does next by itself and what the reader can do.
//
// How a held update ends is core's (feeds/check.rs, feeds/ingest.rs), said here as it is:
// - the same content seen by a check at least `confirm_after` after the hold confirms it (a
//   check that only compares the start of the file never does);
// - a newer download that differs little from the held one is applied once that time has passed
//   (before it, the newer one is held and the wait goes on; a newer one that differs more starts
//   the wait again);
// - confirmation skips only the change limit: the other gates can still reject it;
// - no held update keeps its number: the update that comes of it is stored under a new one, with
//   `source_run` naming the old.
// What waits is core's own account (`FeedStatus.pending_update`, API-NEEDS A-7): when the hold
// began, the earliest time it can be confirmed, the actions there are, and how the last attempt
// to judge it again ended. An admin can accept the update reviewed (by its content hash, so a
// newer download is never accepted unseen) or discard it; a rejected update cannot be forced.
import * as React from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { LoaderIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { Empty, Explain, Facts, Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, PagedListError } from "@/components/patterns/states";
import { StatusBadge, type Tone } from "@/components/patterns/status";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";
import type { FeedDef, FeedStatus, RunRow } from "@/api/types";
import { formatNumber, formatSeconds, formatTime, parseDuration } from "@/lib/format";
import { POLICY_OPTION_NAME } from "./rule-handling";
import { RULE_TYPE, UPDATE_GATE, UPDATE_KIND, UPDATE_STATUS, label, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { useAsk } from "@/features/lists/ask";
import { RULE_TYPES, gateKind, resolveUpdate, sum, useFeedStatus, useFeedUpdates } from "./data";

type PendingUpdate = NonNullable<FeedStatus["pending_update"]>;
type Resolution = NonNullable<RunRow["resolution"]>;

/** How a wait ended, in words (`RunRow.resolution`). */
export function resolutionText(r: Resolution): string {
  const by: Record<string, string> = {
    check: "a check found the same content at the source after the confirmation time",
    download: "a newer download",
    admin: "an admin",
    gates_changed: "the update gates were changed and it was judged again",
  };
  const who = by[r.by] ?? r.by;
  switch (r.how) {
    case "accepted":
      return r.by === "admin" ? "Accepted by an admin" : `Accepted: ${who}`;
    case "rejected":
      return `Judged again (${who}) and rejected${r.gate ? ` by the update gate “${label(UPDATE_GATE, r.gate)}”` : ""}`;
    case "superseded":
      return `Replaced by update ${r.run}, a newer download judged in its place`;
    case "discarded":
      return "Discarded by an admin; the feed kept the content it had";
    default:
      return r.how;
  }
}

/**
 * What can be done about the update that waits (API-NEEDS A-7): accept exactly the content
 * reviewed (every gate but the change limit still judges it) or discard it. A retried accept
 * answers the same job, so a second press never applies twice. `onActed` gets what the
 * decision did, for a page that drops these buttons once the wait ends.
 */
export function PendingActions({ feedId, pending, onActed }: Readonly<{ feedId: string; pending: PendingUpdate; onActed?: (text: string) => void }>) {
  const qc = useQueryClient();
  const asking = useAsk();
  const done = () => {
    const status = qc.invalidateQueries({ queryKey: qk.feed(feedId, "status") });
    void qc.invalidateQueries({ queryKey: qk.feed(feedId, "runs") });
    // Its alert resolves with the hold.
    void qc.invalidateQueries({ queryKey: ["alerts"] });
    return status;
  };
  const accept = useMutation({
    mutationFn: () =>
      unwrap(client.POST("/api/ui/v1/feeds/{id}/runs/{run}/accept", { params: { path: { id: feedId, run: pending.run } }, body: { blob: pending.blob ?? "" } })),
    onSuccess: (r) => {
      // Core mostly answers before it has applied the update: the other gates can still reject it.
      if (r.state !== "rejected") onActed?.(r.accepted_as == null ? "Accepted. The alert resolves once core has applied the update." : `Accepted as update ${r.accepted_as}.`);
      // Pending until the status is read again: from then on it alone says where the accept stands.
      return done();
    },
  });
  const discard = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/feeds/{id}/runs/{run}/discard", { params: { path: { id: feedId, run: pending.run } } })),
    onSuccess: () => {
      void done();
      onActed?.("Discarded. The feed keeps the content it has.");
    },
  });
  const canAccept = pending.actions.includes("accept") && !!pending.blob;
  const canDiscard = pending.actions.includes("discard");
  const queued = pending.accept;
  const busy = accept.isPending || discard.isPending || !!queued;
  const outcome = accept.data;
  return (
    <div className="space-y-2" data-slot="pending-actions">
      {queued && (
        <p role="status" className="flex items-center gap-2">
          <LoaderIcon aria-hidden className="size-4 animate-spin motion-reduce:animate-none" />
          {queued === "queued" ? "Accepted: it runs once the feed's job in progress ends." : "Accepted: core is applying it now, judged by every gate but the change limit."}
        </p>
      )}
      {outcome?.state === "rejected" && (
        <p role="status">
          The accept ended in a rejection{outcome.gate ? ` by the update gate “${label(UPDATE_GATE, outcome.gate)}”` : ""}
          {outcome.reason ? `: ${escapeControl(outcome.reason)}` : ""}. The feed keeps the content it had.
        </p>
      )}
      {outcome?.state === "accepted" && <p role="status">Accepted{outcome.accepted_as != null ? ` as update ${outcome.accepted_as}` : ""}.</p>}
      {pending.last_judged && <p>Last time it was judged again: {resolutionText(pending.last_judged)}.</p>}
      {(canAccept || canDiscard) && (
        <div className="flex flex-wrap gap-2">
          {canAccept && (
            <Button
              size="sm"
              disabled={busy}
              onClick={() => {
                void asking
                  .ask({
                    title: `Accept update ${pending.run}?`,
                    body: (
                      <>
                        <p>Core applies exactly this download, without the change limit. The other update gates still judge it, and it can still be rejected by one of them.</p>
                        <p>The bundles built from the feed are built again with its entries.</p>
                      </>
                    ),
                    confirmLabel: "Accept this update",
                  })
                  .then((yes) => {
                    if (yes) accept.mutate();
                  });
              }}
            >
              Accept this update
            </Button>
          )}
          {canDiscard && (
            <Button
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => {
                void asking
                  .ask({
                    title: `Discard update ${pending.run}?`,
                    body: <p>The wait ends and the feed keeps the content it uses now. The next download that differs is judged afresh.</p>,
                    confirmLabel: "Discard it",
                    destructive: true,
                  })
                  .then((yes) => {
                    if (yes) discard.mutate();
                  });
              }}
            >
              Discard it
            </Button>
          )}
        </div>
      )}
      {(accept.error || discard.error) && (
        <p role="alert" className="text-critical">
          {errorMessage(accept.error ?? discard.error)}
        </p>
      )}
      {asking.dialog}
    </div>
  );
}

export const STATUS_TONE: Record<string, Tone> = { applied: "ok", held: "attention", rejected: "critical", expired: "neutral" };

export function UpdateStatus({ run }: { run: Pick<RunRow, "status"> }) {
  const s = run.status ?? "";
  return <StatusBadge tone={STATUS_TONE[s] ?? "neutral"}>{s ? label(UPDATE_STATUS, s) : "Not stated"}</StatusBadge>;
}

/** Added, removed and total per rule type. */
function CountsTable({ run }: { run: RunRow }) {
  return (
    <div className="overflow-x-auto">
      <table aria-label="Counts per rule type" className="w-full text-body">
        <thead>
          <tr className="border-b text-left text-small text-muted-foreground">
            <th scope="col" className="py-1.5 pr-3 font-medium">
              Rule type
            </th>
            <th scope="col" className="px-3 py-1.5 text-right font-medium">
              Added
            </th>
            <th scope="col" className="px-3 py-1.5 text-right font-medium">
              Removed
            </th>
            <th scope="col" className="py-1.5 pl-3 text-right font-medium">
              Total
            </th>
          </tr>
        </thead>
        <tbody>
          {RULE_TYPES.map((t) => (
            <tr key={t} className="border-b last:border-b-0">
              <th scope="row" className="py-1.5 pr-3 text-left font-normal">
                {label(RULE_TYPE, t)}
              </th>
              <td className="px-3 py-1.5 text-right tabular-nums">{formatNumber(run.added[t] ?? 0)}</td>
              <td className="px-3 py-1.5 text-right tabular-nums">{formatNumber(run.removed[t] ?? 0)}</td>
              <td className="py-1.5 pl-3 text-right tabular-nums">{formatNumber(run.total[t] ?? 0)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const SURFACE: Record<"attention" | "critical" | "info", string> = {
  attention: "border-attention/50 bg-attention-surface",
  critical: "border-critical/40 bg-critical-surface",
  info: "border-info/40 bg-info-surface",
};

/**
 * Why an update was not accepted, what the feed uses meanwhile, what happens next by itself and
 * what the reader can do. `feed` gives the wait (`confirm_after`) and the way to its gates.
 */
export function GateExplanation({
  run,
  feed,
  newest,
  pending,
}: {
  run: RunRow;
  feed?: FeedDef;
  /** Whether this is the feed's newest download: only that one is judged again. */
  newest?: boolean;
  /** What waits, as core says it, when it is this run. */
  pending?: PendingUpdate | null;
}) {
  const kind = gateKind(run.gate);
  if (run.resolution && run.status !== "accepted")
    return (
      <div data-slot="gate" className={`space-y-1 rounded-md border p-3 text-body ${SURFACE.info}`}>
        <p className="font-medium">How the wait ended</p>
        <p>
          {resolutionText(run.resolution)}
          {run.resolution.at ? `, ${formatTime(run.resolution.at)}` : ""}.
        </p>
      </div>
    );
  if (!kind || (run.status !== "held" && run.status !== "rejected")) return null;
  const waits = pending && pending.run === run.id ? pending : null;
  const gate = run.gate ?? "";
  const reason = run.error ? escapeControl(run.error) : null;
  const wait = feed?.update_gates?.confirm_after ? formatSeconds(parseDuration(feed.update_gates.confirm_after)) : null;
  const gates = feed?.id ? (
    <Link to="/feeds/$feedId" params={{ feedId: feed.id }} search={{ tab: "settings", step: "gates" }} hash="update-gates" className="font-medium underline underline-offset-2">
      Change the update gates
    </Link>
  ) : null;
  if (kind === "superseded")
    return (
      <div data-slot="gate" className={`space-y-1 rounded-md border p-3 text-body ${SURFACE.info}`}>
        <p className="font-medium">{label(UPDATE_GATE, gate)}</p>
        <p>{reason ? `${reason}. ` : ""}This download waited for confirmation when a newer one arrived, and the newer one was judged in its place. No gate rejected it, and there is nothing to do.</p>
      </div>
    );
  if (kind === "import")
    return (
      <div data-slot="gate" className={`space-y-1 rounded-md border p-3 text-body ${SURFACE.attention}`}>
        <p className="font-medium">{label(UPDATE_GATE, gate)}</p>
        <p>
          {reason ? `${reason}. ` : ""}
          {term(UPDATE_GATE, gate).help} The feed keeps the content it had. This is not one of the feed's update gates, so changing them does not bring the import back.
        </p>
      </div>
    );
  const held = run.status === "held";
  return (
    <div data-slot="gate" className={`space-y-2 rounded-md border p-3 text-body ${held ? SURFACE.attention : SURFACE.critical}`}>
      <p className="font-medium">
        {held ? "Held" : "Rejected"} by the update gate “{label(UPDATE_GATE, gate)}”
      </p>
      {reason && <p>Core's reason: {reason}.</p>}
      <p>The feed keeps the content it had before this update, and the bundles built from it stay as they are.</p>
      {held ? (
        <>
          <p>Picket judges this update again by itself, without the change limit, when one of these happens:</p>
          <ul className="list-disc space-y-1 pl-5">
            <li>
              A check finds the same content at the source {wait ? `about ${wait} or more` : "the feed's confirmation time or more"} after the update was held. A check that only compares the start of the file does not count, so
              this may not be the very next check.
            </li>
            <li>
              A newer download that differs from this one by no more than the change limit arrives after that time. Before it, the newer one is held too and the wait goes on; one that differs more starts the wait again.
            </li>
          </ul>
          <p>It can still be rejected then, by one of the other gates. If the source serves the earlier content again, the hold ends and nothing changes.</p>
          {waits?.since ? (
            <p>
              Held since {formatTime(waits.since)}
              {waits.next.earliest ? `; it can be confirmed from ${formatTime(waits.next.earliest)}` : ""}.
            </p>
          ) : null}
        </>
      ) : (
        <p>A rejected update is not tried again by itself. The next download that differs from it is judged afresh.</p>
      )}
      <p>
        {newest === false ? (
          "A newer download exists: only the newest one is judged again when the gates change."
        ) : (
          <>
            {gates}
            {gates ? ": " : "Changing the feed's update gates: "}
            core then judges this update again as a job of its own, which ends accepted, held or rejected.
            {!held && waits ? " A rejected update cannot be accepted by hand: a rejection is about its content, not a limit to trade." : ""}
          </>
        )}
      </p>
      {waits && feed?.id && <PendingActions feedId={feed.id} pending={waits} />}
    </div>
  );
}

/** What one update did: its outcome, its counts, what could not be read, and what was dropped on purpose. */
export function UpdateBody({ run, feed, newest, pending }: { run: RunRow; feed?: FeedDef; newest?: boolean; pending?: PendingUpdate | null }) {
  const dropped = Object.entries(run.policy_dropped).filter(([, n]) => n > 0);
  const broad = run.parse?.notices?.BroadBrowser ?? 0;
  return (
    <div className="space-y-3">
      <GateExplanation run={run} feed={feed} newest={newest} pending={pending} />
      <Facts
        items={[
          ["What made it", run.kind ? `${label(UPDATE_KIND, run.kind)}: ${term(UPDATE_KIND, run.kind).help ?? ""}` : "Not stated"],
          ...(run.source_run != null ? ([["Source update", `Update ${run.source_run}, which was held or rejected and judged again. That number is no longer in use.`]] as [string, React.ReactNode][]) : []),
          ["Downloaded", run.downloaded_at ? formatTime(run.downloaded_at) : "Not stated"],
          ...(run.confirmed_at ? ([["Last seen unchanged at the source", formatTime(run.confirmed_at)]] as [string, React.ReactNode][]) : []),
          ["Stored", run.updated_at ? formatTime(run.updated_at) : "Not stated"],
        ]}
      />
      {run.parse?.rebuild && (
        <div>
          <h4 className="mb-1 text-body font-medium">What the rebuild read back</h4>
          <p className="text-small text-muted-foreground">
            {formatNumber(run.parse.rebuild.entries_read)} of the feed's {formatNumber(run.parse.rebuild.entries_before)} entries were read back from the damaged files ({formatNumber(run.parse.rebuild.records_read)} of{" "}
            {formatNumber(run.parse.rebuild.records_expected)} stored records), and {formatNumber(run.parse.rebuild.downloads)} kept {run.parse.rebuild.downloads === 1 ? "download was" : "downloads were"} read again. The counts below are
            those of the newest of them.
            {(run.parse.rebuild.downloads_skipped ?? 0) > 0 &&
              ` ${formatNumber(run.parse.rebuild.downloads_skipped ?? 0)} kept ${run.parse.rebuild.downloads_skipped === 1 ? "download was" : "downloads were"} left out: gone, damaged, or failing a hash check.`}{" "}
            What was wrong: <SafeText mono>{run.parse.rebuild.why}</SafeText>
          </p>
        </div>
      )}
      <CountsTable run={run} />
      {run.parse && (
        <p className="text-small text-muted-foreground">
          {formatNumber(run.parse.lines)} lines, {formatNumber(run.parse.rule_lines)} rule lines, {formatNumber(run.parse.kept)} kept, {formatNumber(run.parse.errors)} parse errors.
        </p>
      )}
      {run.parse?.error_samples && run.parse.error_samples.length > 0 && (
        <div>
          <h4 className="mb-1 text-body font-medium">First parse errors</h4>
          <ul className="space-y-1 text-small">
            {run.parse.error_samples.map((e, i) => (
              <li key={i} className="rounded bg-muted px-2 py-1">
                line {e.line_no}: {escapeControl(e.reason)}: <SafeText mono>{e.text}</SafeText>
              </li>
            ))}
          </ul>
        </div>
      )}
      {broad > 0 && (
        <div>
          <h4 className="mb-1 text-body font-medium">
            {formatNumber(broad)} broad browser rules {run.status === "accepted" ? "kept" : "in this update"}
          </h4>
          <p className="mb-1 text-small text-muted-foreground">
            Browser rules with no domain restriction and a pattern that matches most requests.{" "}
            {run.status === "accepted" ? "They are kept and go to the browser lists built from this feed" : "This update was not accepted; an accepted one keeps them for the browser lists built from this feed"}; set the feed's browser rules to “Not
            stored” to leave them out.
          </p>
        </div>
      )}
      {run.parse?.suffix_snapshot && (
        <p className="text-small">{formatNumber(run.parse.notices?.UnknownPublicSuffix ?? 0)} entries use a delegated TLD with no explicit public suffix rule. PSL snapshot {run.parse.suffix_snapshot}.</p>
      )}
      {run.parse?.root_snapshot && (
        <p className="text-small">{formatNumber(run.parse.notices?.UndelegatedTld ?? 0)} entries have a final label absent from the IANA root. Snapshot {run.parse.root_snapshot}.</p>
      )}
          {run.parse?.notice_samples && run.parse.notice_samples.length > 0 && (
            <ul className="space-y-1 text-small">
              {run.parse.notice_samples.map((e, i) => (
                <li key={i} className="rounded bg-muted px-2 py-1">
                  line {e.line_no}: {escapeControl(e.reason)}: <SafeText mono>{e.text}</SafeText>
                </li>
              ))}
            </ul>
          )}
      {dropped.length > 0 && (
        <p className="text-body">
          Dropped by the feed's rule handling: {dropped.map(([k, n]) => `${POLICY_OPTION_NAME[k] ?? escapeControl(k)} ${formatNumber(n)}`).join(", ")}
        </p>
      )}
    </div>
  );
}

/** An update's result after a save or an import, or the wait for it. */
export function UpdateResult({ run, slow, retryAt, running, feed }: { run: RunRow | null; slow?: boolean; retryAt?: string | null; running?: boolean; feed?: FeedDef }) {
  if (!run) {
    return (
      <Panel title="Update">
        <p className="flex items-center gap-2 text-body text-muted-foreground" role="status">
          <LoaderIcon className="size-4 animate-spin motion-reduce:animate-none" aria-hidden /> Waiting for the update's result…
        </p>
        {retryAt ? (
          <Explain className="mt-1">
            Core is idle and has stored no update for this save yet: its update could not start (the heavy lane was full, or starting failed). Core tries it again at {formatTime(retryAt)}.
          </Explain>
        ) : running ? (
          <Explain className="mt-1">An update of this feed is running now; core stores it when it ends.</Explain>
        ) : (
          slow && <Explain className="mt-1">Still waiting: core runs one heavy job at a time, and stores an update when it ends. Its result appears here then.</Explain>
        )}
      </Panel>
    );
  }
  return (
    <Panel title={`Update ${run.id}`} actions={<UpdateStatus run={run} />}>
      <UpdateBody run={run} feed={feed} />
    </Panel>
  );
}

/** The rules this update's rule handling dropped (the first 100). */
function PolicyDrops({ feedId, run }: { feedId: string; run: RunRow }) {
  const q = useQuery({
    queryKey: qk.feed(feedId, `run:${run.id}`),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/runs/{run}", { params: { path: { id: feedId, run: run.id } }, signal })),
  });
  if (q.isPending) return <LoadingState rows={2} />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (q.data.policy_drops.length === 0) return null;
  return (
    <div>
      <h4 className="mb-1 text-body font-medium">Rules the feed's rule handling dropped (first 100)</h4>
      <ul className="space-y-1 text-small">
        {q.data.policy_drops.map((p) => (
          <li key={p.id}>
            <span className="text-muted-foreground">{POLICY_OPTION_NAME[p.option] ?? escapeControl(p.option)}:</span> <SafeText mono>{p.raw}</SafeText>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** The update an address names, read by itself when the list has not reached it. */
function useNamedUpdate(feedId: string, id: number | undefined, loaded: RunRow[]) {
  const found = id === undefined ? null : resolveUpdate(loaded, id);
  const direct = useQuery({
    queryKey: qk.feed(feedId, `run:${id}`),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/runs/{run}", { params: { path: { id: feedId, run: Number(id) } }, signal })),
    enabled: id !== undefined && !found,
    retry: false,
  });
  if (id === undefined) return { state: "none" as const };
  if (found) return { state: "found" as const, ...found };
  if (direct.data) return { state: "found" as const, run: direct.data.run, from: null };
  if (direct.isPending) return { state: "loading" as const };
  // Only core's "no such update" means it is not kept; anything else is a read that failed.
  if (direct.error instanceof ApiError && direct.error.status === 404) return { state: "gone" as const };
  return { state: "failed" as const, error: direct.error, retry: () => void direct.refetch() };
}

/** The feed's updates, newest first; `?update=` opens one beside the list. */
export function Updates({ feed, open }: { feed: FeedDef; open: number | undefined }) {
  const feedId = feed.id ?? "";
  const navigate = useNavigate();
  const q = useFeedUpdates(feedId);
  const items = React.useMemo(() => q.data?.pages.flatMap((p) => p.items) ?? [], [q.data]);
  const named = useNamedUpdate(feedId, open, items);
  const status = useFeedStatus(feedId);
  // As core counts it (feeds/store.rs `newest_download`): the newest download or manual save,
  // one without a stated kind included, whatever came of it.
  const newestDownload = items.find((r) => r.kind === "save" || (r.kind ?? "download") === "download");
  const setOpen = (id: number | undefined) => void navigate({ to: ".", search: ((prev: Record<string, unknown>) => ({ ...prev, update: id })) as never, replace: id === undefined, resetScroll: false });
  const columns: Column<RunRow>[] = [
    {
      id: "update",
      header: "Update",
      priority: "primary",
      cell: (r) => (
        <span className="flex flex-col gap-0.5">
          <Link to="." search={((prev: Record<string, unknown>) => ({ ...prev, update: r.id })) as never} resetScroll={false} className="font-medium underline underline-offset-2">
            Update {r.id}
          </Link>
          <span className="text-caption text-muted-foreground">
            {r.kind ? label(UPDATE_KIND, r.kind) : "Not stated"}
            {r.source_run != null ? `, came of held update ${r.source_run}` : ""}
          </span>
        </span>
      ),
    },
    {
      id: "outcome",
      header: "Outcome",
      priority: "status",
      cell: (r) => (
        <span className="flex flex-col items-start gap-0.5">
          <UpdateStatus run={r} />
          {r.gate && <span className="text-caption text-muted-foreground">{label(UPDATE_GATE, r.gate)}</span>}
        </span>
      ),
    },
    { id: "when", header: "When", priority: "detail", from: "sm", cell: (r) => <TimeAgo value={r.updated_at ?? r.downloaded_at} /> },
    { id: "added", header: "Added", priority: "detail", from: "md", align: "right", cell: (r) => formatNumber(sum(r.added)) },
    { id: "removed", header: "Removed", priority: "detail", from: "md", align: "right", cell: (r) => formatNumber(sum(r.removed)) },
    { id: "total", header: "Entries after", priority: "detail", from: "lg", align: "right", cell: (r) => formatNumber(sum(r.total)) },
  ];
  return (
    <Panel
      title="Updates"
      description="One for each change to the feed's entries: a download, a re-read after a settings change, an expiry sweep or an import. An update that is held or rejected changes nothing; the feed keeps what it had."
    >
      <PagedListError query={q} placement="top" what="The updates" />
      {q.isPending ? (
        <LoadingState rows={6} />
      ) : q.error && items.length === 0 ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <CollectionTable
          label="Updates"
          columns={columns}
          rows={items}
          rowKey={(r) => String(r.id)}
          rowLabel={(r) => `update ${r.id}`}
          selectedRow={named.state === "found" ? String(named.run.id) : undefined}
          onRowClick={(r) => setOpen(r.id)}
          empty={
            <Empty title="No updates yet.">
              {feed.provider ? "The first one is stored when the provider's next check downloads this feed's file." : "The first one is stored when the file is saved."}
            </Empty>
          }
          more={{ hasMore: q.hasNextPage, loading: q.isFetching, onMore: () => void q.fetchNextPage(), label: "Load more updates" }}
        />
      )}
      <DetailSheet
        open={open !== undefined}
        onClose={() => setOpen(undefined)}
        title={named.state === "found" ? `Update ${named.run.id}` : `Update ${open ?? ""}`}
        description={named.state === "found" && named.run.kind ? label(UPDATE_KIND, named.run.kind) : undefined}
      >
        {named.state === "loading" && <LoadingState rows={4} />}
        {named.state === "failed" && <ErrorState error={named.error} onRetry={named.retry} />}
        {named.state === "gone" && (
          <div className="space-y-2 text-body" role="status">
            <p className="font-medium">Update {open} is not kept under this number.</p>
            <p>
              A held or rejected update gets a new number when it is judged again, and old updates are removed after a while. In the list, the update that came of it says “came of held update {open}”. Load more updates if it is
              not among the newest.
            </p>
          </div>
        )}
        {named.state === "found" && (
          <div className="space-y-3">
            {named.from !== null && (
              <p role="status" className={`rounded-md border p-2 text-body ${SURFACE.info}`}>
                Update {named.from} was judged again and is now update {named.run.id}, shown here.
              </p>
            )}
            <UpdateStatus run={named.run} />
            <UpdateBody run={named.run} feed={feed} newest={newestDownload ? newestDownload.id === named.run.id : undefined} pending={status.data?.pending_update} />
            <PolicyDrops feedId={feedId} run={named.run} />
            <p className="text-small text-muted-foreground">
              Content version <Mono>{named.run.version ? named.run.version.slice(0, 16) : "not stated"}</Mono>
            </p>
          </div>
        )}
      </DetailSheet>
    </Panel>
  );
}
