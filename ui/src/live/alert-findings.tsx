import { useState } from "react";
import { ArrowUpRight, List } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { useFeedStatus } from "@/api/queries/lists";
import type { Alert, AlertKindView, FeedStatus } from "@/api/types";
import { UPDATE_GATE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { FactList, LinkRow, Note, QuickActions, Section, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { FeedPendingReviewActions, FeedPendingUpdateBanner, TypeChangeSummaryList } from "./feed-history";

type PendingUpdate = NonNullable<FeedStatus["pending_update"]>;

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function strVal(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" && v.trim().length > 0 ? v.trim() : undefined;
}

function numVal(obj: Record<string, unknown>, key: string): number | undefined {
  const v = obj[key];
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function parsePendingUpdate(raw: unknown): PendingUpdate | undefined {
  const rec = asRecord(raw);
  if (typeof rec.run !== "number" || typeof rec.status !== "string") return undefined;
  if (!Array.isArray(rec.changes) || !Array.isArray(rec.actions)) return undefined;
  if (!rec.next || typeof rec.next !== "object") return undefined;
  return rec as unknown as PendingUpdate;
}

function pendingMatchesAlert(
  livePending: PendingUpdate | null | undefined,
  alertRun: number | undefined,
  recordedPending: PendingUpdate | undefined,
): livePending is PendingUpdate {
  if (!livePending || alertRun === undefined) return false;
  if (livePending.run !== alertRun) return false;
  if (recordedPending?.blob && livePending.blob !== recordedPending.blob) return false;
  return true;
}

function feedGateLabel(gate: string | undefined): string | undefined {
  if (!gate) return undefined;
  return UPDATE_GATE[gate]?.label ?? escapeControl(gate);
}

function feedOutcomeLabel(status: string | undefined): string | undefined {
  if (status === "held") return "Held";
  if (status === "rejected") return "Rejected";
  return status ? escapeControl(status) : undefined;
}

function buildFeedHeldFacts(
  feedLabel: string | undefined,
  runId: number | undefined,
  status: string | undefined,
  gate: string | undefined,
  reason: string | undefined,
): FactRow[] {
  const rows: FactRow[] = [];
  if (feedLabel) rows.push({ label: "Feed", value: escapeControl(feedLabel) });
  if (runId !== undefined) rows.push({ label: "Run", value: `#${fmt(runId)}` });
  const outcome = feedOutcomeLabel(status);
  if (outcome) rows.push({ label: "Outcome", value: outcome });
  const gateText = feedGateLabel(gate);
  if (gateText) rows.push({ label: "Gate", value: gateText });
  if (reason) rows.push({ label: "Reason", value: escapeControl(reason) });
  return rows;
}

function FeedHeldStatusNotice({
  feedId,
  runId,
  statusQuery,
  recordedPending,
  matchesLive,
}: Readonly<{
  feedId: string | undefined;
  runId: number | undefined;
  statusQuery: ReturnType<typeof useFeedStatus>;
  recordedPending: PendingUpdate | undefined;
  matchesLive: boolean;
}>) {
  if (!feedId) {
    return (
      <Note title="Feed unavailable">
        <p>This alert does not identify a feed, so review actions are unavailable.</p>
      </Note>
    );
  }
  if (statusQuery.isPending) {
    return <p>Checking whether run {runId !== undefined ? `#${fmt(runId)}` : ""} is still pending…</p>;
  }
  if (statusQuery.error instanceof ApiError && statusQuery.error.status === 404) {
    return (
      <Note title="Feed no longer exists">
        <p>
          Feed {escapeControl(feedId)} has been removed from Picket; this recorded update can no longer be accepted or
          discarded.
        </p>
      </Note>
    );
  }
  if (statusQuery.error) {
    return (
      <Note
        severity="warning"
        title="Could not check current feed status"
        action={
          <button type="button" className="text-link" onClick={() => void statusQuery.refetch()}>
            Retry
          </button>
        }
      >
        <p>{errorMessage(statusQuery.error)}</p>
      </Note>
    );
  }
  if (matchesLive) return null;
  const livePending = statusQuery.data.pending_update;
  if (livePending) {
    const runDesc = runId !== undefined ? `Run #${fmt(runId)}` : "This recorded update";
    const sameRunDifferentBlob = runId !== undefined && livePending.run === runId && Boolean(recordedPending?.blob);
    const currentDesc = sameRunDifferentBlob
      ? "a different content revision is now pending"
      : `run #${fmt(livePending.run)} is currently ${escapeControl(livePending.status)}`;
    return (
      <Note severity="warning" title="Update superseded">
        <p>
          {runDesc} is no longer the pending update on this feed ({currentDesc}). Review the newer update on the feed
          page so this alert does not act on a different run.
        </p>
      </Note>
    );
  }
  const runDesc = runId !== undefined ? `Run #${fmt(runId)}` : "This recorded update";
  return (
    <Note title="No longer pending">
      <p>{runDesc} is no longer pending on this feed (it was already accepted, discarded, or cleared).</p>
    </Note>
  );
}

export function FeedHeldAlertSection({
  alert,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const [actionError, setActionError] = useState("");
  const d = asRecord(alert.details);
  const feedId = alert.feed ?? strVal(d, "feed");
  const recordedPending = parsePendingUpdate(d.pending_update);
  const runId = numVal(d, "run") ?? recordedPending?.run;
  const recordedStatus = strVal(d, "status") ?? recordedPending?.status;
  const recordedGate = strVal(d, "gate") ?? recordedPending?.gate ?? undefined;
  const recordedReason = strVal(d, "reason") ?? recordedPending?.reason ?? undefined;

  const statusQuery = useFeedStatus(feedId);
  const feedDeleted = statusQuery.error instanceof ApiError && statusQuery.error.status === 404;
  const livePending = statusQuery.isSuccess ? statusQuery.data.pending_update : undefined;
  const matchesLive = statusQuery.isSuccess && pendingMatchesAlert(livePending, runId, recordedPending);
  const feedLabel = statusQuery.data?.name || feedId;

  const facts = buildFeedHeldFacts(feedLabel, runId, recordedStatus, recordedGate, recordedReason);
  const sectionTitle = recordedStatus === "rejected" ? "Rejected feed update" : "Held feed update";

  return (
    <>
      {actionError && (
        <div role="alert">
          <Note severity="warning">{actionError}</Note>
        </div>
      )}

      {matchesLive && feedId && (
        <>
          <FeedPendingUpdateBanner pending={livePending} relatedAlertId={undefined} go={go} />
          <QuickActions>
            <FeedPendingReviewActions
              feedId={feedId}
              feedLabel={feedLabel || feedId}
              pending={livePending}
              onError={setActionError}
            />
          </QuickActions>
        </>
      )}

      <FeedHeldStatusNotice
        feedId={feedId}
        runId={runId}
        statusQuery={statusQuery}
        recordedPending={recordedPending}
        matchesLive={matchesLive}
      />

      <Section
        title={sectionTitle}
        action={
          <a className="text-link" {...go.link("diagnostics", "core", feedId ?? "")}>
            View logs <ArrowUpRight size={14} />
          </a>
        }
      >
        <FactList rows={facts} />
        {!matchesLive && recordedPending && recordedPending.changes.length > 0 && (
          <TypeChangeSummaryList changes={recordedPending.changes} />
        )}
        {!matchesLive && recordedPending?.parse && (recordedPending.parse.errors ?? 0) > 0 && (
          <p className="under">
            Recorded parse errors: {fmt(recordedPending.parse.errors ?? 0)} unreadable
            {recordedPending.parse.rule_lines !== undefined
              ? ` of ${fmt(recordedPending.parse.rule_lines)} rule lines`
              : ""}
            .
          </p>
        )}
        {kindInfo?.resolves.when && <p>Automatic recovery: {escapeControl(kindInfo.resolves.when)}</p>}
      </Section>

      {feedId && !feedDeleted && (
        <Section title="Related items">
          <LinkRow go={go} page="feeds" id={feedId} label={escapeControl(feedLabel || feedId)} meta="Feed" icon={<List size={16} />} />
        </Section>
      )}
    </>
  );
}
