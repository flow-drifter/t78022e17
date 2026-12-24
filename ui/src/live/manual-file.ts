import { useCallback, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError } from "@/api/errors";
import { feedRunsOf, isReplaced, useConnection, useUiEvent } from "@/api/events";
import { qk } from "@/api/queries/keys";
import { useFeedFile, useFeedRun, useFeedRuns, useFeedStatus } from "@/api/queries/lists";
import type { FeedRunItem, FeedStatus, RunDetail, RunRow, SaveResult } from "@/api/types";

export interface ManualFileSnapshot {
  content: string;
  /** The lines Core reads as comments; left out for our own save until Core's answer to it is read. */
  commentLines?: readonly number[];
  version: string | undefined;
  savedAt: string | null;
  statusVersion: string | null | undefined;
  statusSavedAt: string | null | undefined;
}

export interface TrackedManualSave {
  version: string;
  savedAt: string;
  feedEnabled: boolean;
}

/** Asks before something removes the line view while it holds unsaved edits. */
export function confirmDiscardLineEdits(): boolean {
  return window.confirm("Discard unsaved inline line edits?");
}

export function isMissingManualFileError(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    error.status === 404 &&
    error.code === "not_found" &&
    error.message === "the feed has no file yet"
  );
}

function timeOrder(a: string, b: string): number {
  const ta = Date.parse(a);
  const tb = Date.parse(b);
  if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) {
    return ta - tb;
  }
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function statusHasFileMeta(status: FeedStatus | undefined): boolean {
  return Boolean(status && (status.version !== undefined || status.saved_at !== undefined));
}

function statusDiffersFromSnapshot(
  snapshot: ManualFileSnapshot | null,
  status: FeedStatus | undefined,
): boolean {
  if (!snapshot || !statusHasFileMeta(status) || !status) return false;
  // Ignore an unchanged status reading that was already present when the snapshot was captured
  // (e.g. before a status refresh catches up with Load latest).
  if (status.version === snapshot.statusVersion && status.saved_at === snapshot.statusSavedAt) {
    return false;
  }
  if (snapshot.version === undefined) {
    return Boolean(status.version || status.saved_at);
  }
  if ((status.version ?? undefined) !== snapshot.version) return true;
  if (snapshot.savedAt !== null && status.saved_at !== undefined && status.saved_at !== snapshot.savedAt) {
    return true;
  }
  return false;
}

function runDiffersFromSnapshot(snapshot: ManualFileSnapshot, run: FeedRunItem): boolean {
  if (snapshot.version === undefined) {
    return Boolean(run.version || run.saved_at);
  }
  if (run.version !== null && run.version !== snapshot.version) return true;
  if (snapshot.savedAt !== null && run.saved_at !== null && run.saved_at !== snapshot.savedAt) return true;
  return false;
}

/**
 * Manages an open manual-file editing session (`#1299`).
 *
 * - Captures `(content, version, savedAt)` once per open session so background refreshes never swap
 *   `baseVersion` underneath an operator's draft.
 * - Detects concurrent edits via `feed_run` events, `status.{version,saved_at}`, `lagged`/`resync`
 *   status checks, and `dataset_replaced` without redownloading unrelated open files.
 * - Keeps a previously loaded file editable after a failed background read while blocking edits on
 *   a failed initial read so an unreadable file never produces a blank replacement.
 */
export function useManualFileSession(
  feedId: string,
  active: boolean,
  status: FeedStatus | undefined,
) {
  const qc = useQueryClient();
  const fileQuery = useFeedFile(feedId, active);
  const [snapshot, setSnapshot] = useState<ManualFileSnapshot | null>(null);
  const [loadingOpen, setLoadingOpen] = useState(false);
  const [reloadingLatest, setReloadingLatest] = useState(false);
  const [remoteChanged, setRemoteChanged] = useState(false);
  const [datasetReplaced, setDatasetReplaced] = useState(false);
  const openRef = useRef(0);

  const isNewFile = isMissingManualFileError(fileQuery.error);
  const loadError = fileQuery.error && !isNewFile ? fileQuery.error : null;

  // Capture initial loaded state once per open session.
  if (active && !snapshot && !loadingOpen && !fileQuery.isFetching && !loadError) {
    if (isNewFile) {
      setSnapshot({
        content: "",
        version: undefined,
        savedAt: null,
        statusVersion: status?.version,
        statusSavedAt: status?.saved_at,
      });
    } else if (fileQuery.isSuccess) {
      setSnapshot({
        content: fileQuery.data.content,
        commentLines: fileQuery.data.comment_lines,
        version: fileQuery.data.version,
        savedAt: fileQuery.data.saved_at,
        statusVersion: status?.version,
        statusSavedAt: status?.saved_at,
      });
    }
  }

  // Core's own reading of what we saved, once it is there.
  const read = fileQuery.data;
  if (snapshot && !snapshot.commentLines && read?.comment_lines && read.version === snapshot.version) {
    setSnapshot({ ...snapshot, commentLines: read.comment_lines });
  }

  // Subscribe to relevant events while a snapshot is open, avoiding full-file downloads on unrelated runs.
  useUiEvent(
    useCallback(
      (ev) => {
        if (!active || !snapshot) return;
        if (isReplaced(ev)) {
          setDatasetReplaced(true);
          setRemoteChanged(true);
          return;
        }
        if (ev.type === "lagged" || ev.type === "resync") {
          void qc.invalidateQueries({ queryKey: qk.feed(feedId, "status") });
          return;
        }
        if (ev.type === "feed_run") {
          const { runs, truncated } = feedRunsOf(ev.data);
          const mine = runs.filter((r) => r.feed === feedId);
          if (mine.some((r) => runDiffersFromSnapshot(snapshot, r))) {
            setRemoteChanged(true);
            return;
          }
          if (truncated && mine.length === 0) {
            void qc.invalidateQueries({ queryKey: qk.feed(feedId, "status") });
          }
        }
      },
      [active, feedId, qc, snapshot],
    ),
  );

  const cachedChanged = Boolean(
    snapshot &&
      !loadingOpen &&
      ((fileQuery.isSuccess &&
        (fileQuery.data.version !== snapshot.version ||
          (snapshot.savedAt !== null && fileQuery.data.saved_at !== snapshot.savedAt))) ||
        (isNewFile && snapshot.version !== undefined)),
  );

  const externallyChanged = Boolean(
    snapshot && !loadingOpen && (remoteChanged || statusDiffersFromSnapshot(snapshot, status) || cachedChanged),
  );

  const beginOpen = useCallback(() => {
    const token = ++openRef.current;
    setSnapshot(null);
    setRemoteChanged(false);
    setDatasetReplaced(false);
    setLoadingOpen(true);
    void fileQuery.refetch().finally(() => {
      if (openRef.current === token) setLoadingOpen(false);
    });
  }, [fileQuery]);

  const closeSession = useCallback(() => {
    openRef.current += 1;
    setSnapshot(null);
    setLoadingOpen(false);
    setReloadingLatest(false);
    setRemoteChanged(false);
    setDatasetReplaced(false);
  }, []);

  const retryLoad = useCallback(() => {
    if (snapshot) {
      void fileQuery.refetch();
      void qc.invalidateQueries({ queryKey: qk.feed(feedId, "status") });
      return;
    }
    const token = ++openRef.current;
    setLoadingOpen(true);
    void fileQuery.refetch().finally(() => {
      if (openRef.current === token) setLoadingOpen(false);
    });
  }, [feedId, fileQuery, qc, snapshot]);

  const loadLatest = useCallback(
    async (onLoaded?: () => void) => {
      const token = openRef.current;
      setReloadingLatest(true);
      try {
        const res = await fileQuery.refetch();
        if (openRef.current !== token) return;
        if (res.data) {
          setSnapshot({
            content: res.data.content,
            commentLines: res.data.comment_lines,
            version: res.data.version,
            savedAt: res.data.saved_at,
            statusVersion: status?.version,
            statusSavedAt: status?.saved_at,
          });
          setRemoteChanged(false);
          setDatasetReplaced(false);
          onLoaded?.();
        } else if (isMissingManualFileError(res.error)) {
          setSnapshot({
            content: "",
            version: undefined,
            savedAt: null,
            statusVersion: status?.version,
            statusSavedAt: status?.saved_at,
          });
          setRemoteChanged(false);
          setDatasetReplaced(false);
          onLoaded?.();
        }
      } finally {
        if (openRef.current === token) setReloadingLatest(false);
      }
    },
    [fileQuery, status?.saved_at, status?.version],
  );

  const applySavedSnapshot = useCallback(
    (content: string, result: SaveResult) => {
      // Keep the manual-file query cache in sync with our own save so cachedChanged does not
      // briefly flag our own save as an external change before the invalidation refetch lands.
      qc.setQueryData(qk.manualFile(feedId), (prev: Record<string, unknown> | undefined) => ({
        ...prev,
        content,
        comment_lines: undefined,
        version: result.version,
        saved_at: result.saved_at,
      }));
      setSnapshot({
        content,
        version: result.version,
        savedAt: result.saved_at ?? null,
        statusVersion: status?.version,
        statusSavedAt: status?.saved_at,
      });
      setRemoteChanged(false);
      setDatasetReplaced(false);
    },
    [feedId, qc, status?.saved_at, status?.version],
  );

  const markConflict = useCallback(() => {
    setRemoteChanged(true);
  }, []);

  return {
    fileQuery,
    snapshot,
    loaded: snapshot !== null,
    loadingOpen,
    reloadingLatest,
    initialLoadError: snapshot === null ? loadError : null,
    backgroundLoadError: snapshot !== null ? loadError : null,
    externallyChanged,
    datasetReplaced,
    beginOpen,
    closeSession,
    retryLoad,
    loadLatest,
    applySavedSnapshot,
    markConflict,
  };
}

export type SaveOutcomePhase =
  | "disabled"
  | "processing"
  | "retry_scheduled"
  | "accepted"
  | "rejected"
  | "superseded";

export interface ManualSaveOutcome {
  phase: SaveOutcomePhase;
  run?: RunRow;
  eventRun?: FeedRunItem;
  detail?: RunDetail;
  retryAt?: string | null;
}

function matchesTrackedRunRow(run: RunRow | null | undefined, tracked: TrackedManualSave): boolean {
  if (!run) return false;
  return run.version === tracked.version && run.updated_at === tracked.savedAt;
}

function matchesTrackedEventItem(item: FeedRunItem, feedId: string, tracked: TrackedManualSave): boolean {
  return item.feed === feedId && item.version === tracked.version && item.saved_at === tracked.savedAt;
}

function isSupersededByStatus(
  tracked: TrackedManualSave,
  status: FeedStatus | undefined,
  runsLoaded: boolean,
): boolean {
  if (!runsLoaded || !statusHasFileMeta(status) || !status?.saved_at || status.busy || status.manual_retry_at) {
    return false;
  }
  const newerTime = timeOrder(status.saved_at, tracked.savedAt) > 0;
  const changed = status.version !== tracked.version || status.saved_at !== tracked.savedAt;
  return newerTime && changed;
}

function resolveSaveOutcome(params: {
  tracked: TrackedManualSave | null;
  status: FeedStatus | undefined;
  matchedRun: RunRow | undefined;
  activeEventMatch: FeedRunItem | null;
  detail: RunDetail | undefined;
  runsLoaded: boolean;
}): ManualSaveOutcome | null {
  const { tracked, status, matchedRun, activeEventMatch, detail, runsLoaded } = params;
  if (!tracked) return null;
  if (!tracked.feedEnabled) return { phase: "disabled" };
  const terminalStatus = matchedRun?.status ?? activeEventMatch?.status;
  if (terminalStatus === "accepted") {
    return { phase: "accepted", run: matchedRun, eventRun: activeEventMatch ?? undefined };
  }
  if (terminalStatus === "rejected" || terminalStatus === "held") {
    return { phase: "rejected", run: matchedRun, eventRun: activeEventMatch ?? undefined, detail };
  }
  if (isSupersededByStatus(tracked, status, runsLoaded)) return { phase: "superseded" };
  if (status?.manual_retry_at && !status.busy) {
    return { phase: "retry_scheduled", retryAt: status.manual_retry_at };
  }
  return { phase: "processing" };
}

/**
 * Follows a persisted manual-file save `(version, savedAt)` through Core's ingest run without
 * attributing another writer's run to this save (`#1299`).
 */
export function useManualSaveOutcome(
  feedId: string,
  tracked: TrackedManualSave | null,
  status: FeedStatus | undefined,
  onClear: () => void,
): ManualSaveOutcome | null {
  const qc = useQueryClient();
  const connection = useConnection();
  const [eventMatch, setEventMatch] = useState<{ key: string; item: FeedRunItem } | null>(null);
  const trackedKey = tracked ? `${tracked.version}:${tracked.savedAt}` : null;
  const activeEventMatch = trackedKey && eventMatch?.key === trackedKey ? eventMatch.item : null;

  useUiEvent(
    useCallback(
      (ev) => {
        if (!tracked) return;
        if (isReplaced(ev)) {
          onClear();
          return;
        }
        if (ev.type !== "feed_run") return;
        const { runs, truncated } = feedRunsOf(ev.data);
        const found = runs.find((r) => matchesTrackedEventItem(r, feedId, tracked));
        if (found) setEventMatch({ key: `${tracked.version}:${tracked.savedAt}`, item: found });
        if (found || truncated) {
          void qc.invalidateQueries({ queryKey: qk.feed(feedId, "runs") });
          void qc.invalidateQueries({ queryKey: qk.feed(feedId, "status") });
        }
      },
      [feedId, onClear, qc, tracked],
    ),
  );

  // Determine whether we already have a terminal run from status.latest_run or WS event.
  const latestRunMatch = tracked && matchesTrackedRunRow(status?.latest_run, tracked) ? (status?.latest_run ?? undefined) : undefined;
  const needsRunPoll = Boolean(tracked?.feedEnabled && !latestRunMatch && !activeEventMatch);
  const pollMs = needsRunPoll && connection !== "open" ? 2000 : false;

  // Poll status when disconnected while a tracked save is still processing.
  useFeedStatus(feedId, { enabled: needsRunPoll, refetchInterval: pollMs });

  const runsQuery = useFeedRuns(
    feedId,
    { limit: 10 },
    { enabled: Boolean(tracked?.feedEnabled), refetchInterval: pollMs },
  );

  const matchedRun = useMemo(() => {
    if (!tracked) return undefined;
    if (latestRunMatch) return latestRunMatch;
    return runsQuery.data?.items.find((r) => matchesTrackedRunRow(r, tracked));
  }, [latestRunMatch, runsQuery.data?.items, tracked]);

  const terminalStatus = matchedRun?.status ?? activeEventMatch?.status;
  const terminalRunId = matchedRun?.id ?? activeEventMatch?.run;
  const isRejected = terminalStatus === "rejected" || terminalStatus === "held";
  const detailQuery = useFeedRun(feedId, isRejected ? terminalRunId : undefined);

  return resolveSaveOutcome({
    tracked,
    status,
    matchedRun,
    activeEventMatch,
    detail: detailQuery.data,
    runsLoaded: runsQuery.isSuccess,
  });
}
