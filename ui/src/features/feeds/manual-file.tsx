// A manual list's file and its editor (DESIGN §6.8, feeds.md §1). The logic is the editor's as it
// was (which save core holds is placed by save time: manual-line.ts); what it shows is rebuilt on
// the shared patterns, and what it used to say in passing messages stays on the page.
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Text } from "@codemirror/state";
import { AlertTriangleIcon, RefreshCwIcon, RotateCcwIcon, SaveIcon } from "lucide-react";
import { CodeEditor, type CodeEditorHandle } from "@/components/patterns/code-editor";
import { useDraft } from "@/components/patterns/drafts";
import { Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, RefetchError } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { ApiError, errorMessage } from "@/api/errors";
import { feedRunsOf, getDatasetGeneration, useUiEvent } from "@/api/events";
import { client, request, unwrap } from "@/api/http";
import { nextOrder } from "@/api/order";
import { qk } from "@/api/queries";
import type { FeedDef, FeedFile, FeedStatus, JobEvent, RunRow, SaveResult } from "@/api/types";
import { formatBytes, formatTime } from "@/lib/format";
import { utf8Length } from "@/lib/text";
import { feedRuns, fetchManualFile, rereadFileOut } from "./data";
import { DISABLED_NOTICE } from "./import";
import { clearEditorBase, getRecoveryBase, hasNewerFeedObservation, learn, lineId, movedPast, notifyFeedRepaired, pageWrite, pinRecoveryBase, placeable, recordSave, replaceRecoveryBase, setEditorBase, subscribeFeedRepaired, subscribeRecoveryBase, timeOrder, type Line, type RecoveryBase, type Save, type SaveNotice } from "./manual-line";
import { UpdateResult } from "./updates";

type NoteTone = "info" | "ok" | "failed";
type EditorNote = { tone: NoteTone; text: string };

interface RecoveryCarry {
  feedId: string;
  waiting: Waiting | null;
  notice: string | null;
  said: EditorNote;
  /** Document currently held in the recovery editor when transitioning (includes in-flight edits or drafts). */
  doc?: Text;
  /** Exact clean baseline matching the saved/original version. */
  clean?: Text;
  /** Explicit stale base (e.g. pre-recovery version when preserving a dirty draft across instance replacement). */
  baseOverride?: FeedFile | null;
  /** Whether `baseOverride` (or the transitioned base) holds verified file bytes rather than metadata-only placeholders. */
  baseVerified?: boolean;
  /** Version to display immediately in "The file changed elsewhere" banner on mount. */
  elsewhere?: string | null;
}

interface RecoveryRetryResult {
  loaded: boolean;
  file: FeedFile | null;
  meta: RecoveryBase | null;
  error: unknown;
}

const saveOf = (f: FeedFile | null): Save => (f ? { version: f.version, at: f.saved_at } : { version: null, at: null });

function unreadableMetaOf(error: unknown): RecoveryBase | null {
  if (!(error instanceof ApiError) || error.code !== "file_unreadable" || !error.details) return null;
  const { version, saved_at, size } = error.details;
  if (typeof version !== "string" || !version) return null;
  return {
    version,
    saved_at: typeof saved_at === "string" && saved_at ? saved_at : null,
    size: typeof size === "number" && Number.isFinite(size) && size >= 0 ? size : null,
    message: errorMessage(error),
  };
}

function isRecoverableReadError(error: unknown): boolean {
  if (!(error instanceof ApiError)) return false;
  return error.code === "file_unreadable" || error.status === 500 || (error.status === 0 && error.code === "network");
}

/**
 * The save a run read (a stored run with its `updated_at`, or a `feed_run` event with its
 * `saved_at`), when it is a manual feed's save run (feeds.md §1): a re-ingest, an
 * expiry or a confirmation (`source_run`) applies an earlier save.
 */
function savedBy(r: { kind?: string | null; source_run?: number | null; version?: string | null }, at: string | null | undefined): Save | null {
  if (r.kind !== "save" || r.source_run != null || !r.version || !at) return null;
  return { version: r.version, at };
}

/** A save waiting for its run: the page's save of this version at this save time. */
interface Waiting {
  version: string;
  at: string | null;
}

interface EditorHandlers {
  onRun: (r: RunRow) => void;
  onFile: (f: FeedFile | null) => void;
  onStatus: (st: FeedStatus) => void;
  onPageSave: (n: SaveNotice) => void;
  onSaved: (file: FeedFile, snapshot: Text) => void;
  onIdle: (st: FeedStatus, items: RunRow[]) => void;
  onJob: (j: JobEvent, seen: number) => void;
  checkMoved: (fresh?: FeedFile | null, ours?: boolean) => void;
  onReplaced: (reread: boolean) => void;
}

const REPLACED_DISCARDED = "An instance recovery replaced the file before this save's run: the save was discarded.";
const REPLACED_UNCHECKED = "An instance recovery replaced the file before this save's run, and the file couldn't be read to check whether the save survived: reload it to see.";

async function retryManualRecoveryRead(
  refetchFile: (opts: { cancelRefetch: boolean }) => Promise<{ data?: FeedFile | null; error?: unknown }>,
  refetchStatus: (opts: { cancelRefetch: boolean }) => Promise<{ data?: FeedStatus; error?: unknown }>,
  join?: boolean,
): Promise<RecoveryRetryResult> {
  const r = await refetchFile({ cancelRefetch: !join });
  if (r.data !== undefined && !r.error) return { loaded: true, file: r.data, meta: null, error: null };
  const direct = r.error ? unreadableMetaOf(r.error) : null;
  if (direct) return { loaded: false, file: null, meta: direct, error: r.error };
  if (r.error && isRecoverableReadError(r.error)) {
    const sr = await refetchStatus({ cancelRefetch: !join });
    const meta =
      !sr.error && sr.data?.version
        ? { version: sr.data.version, saved_at: sr.data.saved_at ?? null, size: null, message: errorMessage(r.error) }
        : null;
    return { loaded: false, file: null, meta, error: sr.error ?? r.error };
  }
  return { loaded: false, file: null, meta: null, error: r.error };
}

function resolveFallbackRecovery(
  needsFallback: boolean,
  fileError: unknown,
  fallbackStatus: { isFetching: boolean; error: unknown; data?: FeedStatus },
): RecoveryBase | null {
  if (!needsFallback || fallbackStatus.isFetching || fallbackStatus.error || !fallbackStatus.data?.version) {
    return null;
  }
  return {
    version: fallbackStatus.data.version,
    saved_at: fallbackStatus.data.saved_at ?? null,
    size: null,
    message: errorMessage(fileError),
  };
}

/** Core strips one leading UTF-8 BOM (`body::copy_text`) before storing and hashing a manual file. */
function normalizeStoredText(text: string): string {
  return text.startsWith("\uFEFF") ? text.slice(1) : text;
}

interface EditorBaseStatus {
  version: string | null;
  verified: boolean;
}

function needsStatusFallback(
  pinnedRecovery: RecoveryBase | null,
  file: { isFetching: boolean; data: FeedFile | null | undefined; error: unknown; errorUpdatedAt: number },
  directRecovery: RecoveryBase | null,
  explicitRetryAt: number,
): boolean {
  const allowCachedFallback = explicitRetryAt > 0 && file.errorUpdatedAt >= explicitRetryAt;
  return (
    pinnedRecovery === null &&
    !file.isFetching &&
    (file.data == null || allowCachedFallback) &&
    Boolean(file.error) &&
    !directRecovery &&
    isRecoverableReadError(file.error)
  );
}

function classifyRecovery(
  editorBase: EditorBaseStatus | null,
  fileData: FeedFile | null | undefined,
  candidate: RecoveryBase | null,
  normalDirty: boolean,
): { observedRecovery: RecoveryBase | null; dirtyUnreadable: RecoveryBase | null } {
  // Suppress recovery only when the mounted editor actually holds verified bytes for the
  // unreadable version (so Restore file is available). Otherwise open recovery when clean, or
  // surface a draft-preserving recovery action when the editor is dirty or unverified.
  if (candidate === null) {
    return { observedRecovery: null, dirtyUnreadable: null };
  }
  const hasVerifiedMatch =
    editorBase !== null
      ? editorBase.verified && editorBase.version === candidate.version
      : fileData?.version === candidate.version;
  if (hasVerifiedMatch) {
    return { observedRecovery: null, dirtyUnreadable: null };
  }
  return normalDirty
    ? { observedRecovery: null, dirtyUnreadable: candidate }
    : { observedRecovery: candidate, dirtyUnreadable: null };
}

function renderInitialFileState(
  file: { error: unknown; isFetching: boolean; refetch: () => Promise<unknown> },
  needsFallback: boolean,
  fallbackStatus: { isPending: boolean; refetch: () => Promise<unknown> },
): React.ReactElement {
  if (!file.error || file.isFetching) return <LoadingState rows={8} />;
  if (needsFallback && fallbackStatus.isPending) return <LoadingState rows={8} />;
  return (
    <ErrorState
      error={file.error}
      onRetry={() => {
        void file.refetch();
        if (needsFallback) void fallbackStatus.refetch();
      }}
    />
  );
}

export function ManualFileEditor({ feed, line }: Readonly<{ feed: FeedDef; line: Line }>) {
  const id = feed.id ?? "";
  const page = lineId(line);
  const [afterRecovery, setAfterRecovery] = React.useState<RecoveryCarry | null>(null);
  const [recoveryDraft, setRecoveryDraft] = React.useState<{ feedId: string; doc: Text } | null>(null);
  const [normalDirty, setNormalDirty] = React.useState(false);
  const [editorBase, setEditorBase] = React.useState<EditorBaseStatus | null>(null);
  const [explicitRetryAt, setExplicitRetryAt] = React.useState(0);
  const pinnedRecovery = React.useSyncExternalStore(
    React.useCallback((cb) => subscribeRecoveryBase(line, cb), [line]),
    () => getRecoveryBase(line),
  );
  const file = useQuery<FeedFile | null>({
    queryKey: qk.manualFile(id),
    queryFn: ({ signal }) => fetchManualFile(id, signal),
    // Up to the download cap: read when the editor opens (again after the usual staleness, or
    // after a feed_run while it was closed, so a change made elsewhere shows) or when the editor
    // asks; never on focus, on reconnect, on remount while recovery is pinned, or by the events
    // that refresh feed views (its key is outside the `feeds` prefix).
    enabled: pinnedRecovery === null,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });
  const directRecovery = file.error ? unreadableMetaOf(file.error) : null;
  const needsFallback = needsStatusFallback(pinnedRecovery, file, directRecovery, explicitRetryAt);
  const fallbackStatus = useQuery<FeedStatus>({
    // Include `file.errorUpdatedAt` so a new failed read never reuses cached status from an earlier fallback.
    queryKey: [...qk.manualFileRecovery(id), page, file.errorUpdatedAt],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/status", { params: { path: { id } }, signal })),
    enabled: needsFallback,
    staleTime: Infinity,
    retry: false,
    refetchOnMount: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });
  const fallbackFetching = fallbackStatus.isFetching;
  const fallbackError = fallbackStatus.error;
  const fallbackData = fallbackStatus.data;
  const candidateRecovery = React.useMemo<RecoveryBase | null>(() => {
    if (!file.error || file.isFetching) return null;
    if (directRecovery) return directRecovery;
    return resolveFallbackRecovery(needsFallback, file.error, { isFetching: fallbackFetching, error: fallbackError, data: fallbackData });
  }, [file.error, file.isFetching, directRecovery, needsFallback, fallbackFetching, fallbackError, fallbackData]);
  const { observedRecovery, dirtyUnreadable } = classifyRecovery(editorBase, file.data, candidateRecovery, normalDirty);

  React.useEffect(() => {
    if (pinnedRecovery === null && observedRecovery !== null) {
      pinRecoveryBase(line, observedRecovery);
    }
  }, [line, pinnedRecovery, observedRecovery]);

  const activeRecovery = pinnedRecovery ?? observedRecovery;
  if (activeRecovery) {
    return (
      <ManualFileRecovery
        key={id}
        feed={feed}
        line={line}
        meta={activeRecovery}
        initialDraft={recoveryDraft?.feedId === id ? recoveryDraft.doc : null}
        onRecovered={(carry) => {
          setRecoveryDraft(null);
          setAfterRecovery(carry);
        }}
        onRetry={(join) => retryManualRecoveryRead(file.refetch, fallbackStatus.refetch, join)}
      />
    );
  }
  if (file.data === undefined) {
    return renderInitialFileState(file, needsFallback, fallbackStatus);
  }
  // Once open, a failed read never closes the editor (its text may be a draft): it says so above it.
  return (
    <div className="space-y-4">
      {file.error && !dirtyUnreadable && (
        <RefetchError
          error={file.error}
          onRetry={() => {
            setExplicitRetryAt(Date.now());
            void file.refetch();
          }}
        />
      )}
      <ManualFileEditorInner
        key={id}
        feed={feed}
        line={line}
        latest={file.data}
        initialRecovery={afterRecovery?.feedId === id ? afterRecovery : null}
        unreadableVersion={candidateRecovery?.version ?? null}
        dirtyUnreadable={dirtyUnreadable}
        onOpenRecovery={(meta, draftDoc) => {
          setRecoveryDraft({ feedId: id, doc: draftDoc });
          pinRecoveryBase(line, meta);
        }}
        onDirtyReport={setNormalDirty}
        onBaseReport={setEditorBase}
        reload={async (join) => {
          setExplicitRetryAt(Date.now());
          const r = await file.refetch({ cancelRefetch: !join });
          if (r.error) throw r.error;
          return r.data ?? null;
        }}
      />
    </div>
  );
}

/**
 * Full-file replacement path when `GET feeds/{id}/file` fails to verify or read the stored blob on
 * disk. Never loads partial or unverified text into the editor; keeps the displayed base pinned
 * across background invalidations and tab switches, sends `PUT feeds/{id}/file` with the pinned
 * `base_version` so optimistic concurrency (409) stays intact, and preserves typed drafts across
 * reloads and instance replacements.
 */
type RecoveryReloadReason = "retry" | "reload" | "replaced" | "repaired";

function recoveryNoteText(dirty: boolean, confirmEmpty: boolean): string {
  if (dirty) return "Ready to replace the unreadable file";
  if (confirmEmpty) return "Ready to replace the unreadable file with an empty file.";
  return "Enter the complete replacement file above.";
}

function buildRecoveryCarry(
  id: string,
  before: RecoveryBase,
  file: FeedFile | null,
  currentDoc: Text,
  opts: { wasReplaced: boolean; hasDraft: boolean; typedWhileWaiting: boolean; reason: RecoveryReloadReason },
): RecoveryCarry | null {
  const matchedVerified = file !== null && file.version === before.version;
  const baseOverride: FeedFile = matchedVerified
    ? file
    : { version: before.version, saved_at: before.saved_at ?? "", size: before.size ?? 0, content: "" };
  const baseVerified = matchedVerified;
  const clean = matchedVerified ? Text.of(file.content.split(/\r\n?|\n/)) : Text.of([""]);
  const elsewhere = file?.version ?? "none";
  if (opts.wasReplaced) {
    if (!opts.hasDraft) {
      return { feedId: id, waiting: null, notice: null, said: { tone: "info", text: "An instance recovery replaced the file: reloaded." } };
    }
    return {
      feedId: id,
      waiting: null,
      notice: null,
      said: { tone: "info", text: "An instance recovery replaced the file. Copy what you want to keep, then reload." },
      doc: currentDoc,
      clean,
      baseOverride,
      baseVerified,
      elsewhere,
    };
  }
  if (opts.typedWhileWaiting || ((opts.reason === "retry" || opts.reason === "repaired") && opts.hasDraft)) {
    const text =
      opts.reason === "repaired"
        ? "The stored file was updated, and your typed edits were kept. Copy what you want to keep, then reload."
        : "The stored file is readable again, and your typed edits were kept. Copy what you want to keep, then reload.";
    return {
      feedId: id,
      waiting: null,
      notice: null,
      said: { tone: "info", text },
      doc: currentDoc,
      clean,
      baseOverride,
      baseVerified,
      elsewhere,
    };
  }
  return null;
}

function describeFailedRecoveryReload(wasReplaced: boolean, before: RecoveryBase, res: RecoveryRetryResult): { clearConflict: boolean; note: EditorNote } {
  if (!res.meta) {
    return { clearConflict: false, note: { tone: "failed", text: `The file was not reloaded: ${errorMessage(res.error)}` } };
  }
  if (wasReplaced) {
    return { clearConflict: true, note: { tone: "info", text: `An instance recovery replaced the file, and the recovered file (version ${res.meta.version.slice(0, 16)}) could not be read.` } };
  }
  if (res.meta.version !== before.version) {
    return { clearConflict: true, note: { tone: "info", text: `Reloaded current version ${res.meta.version.slice(0, 16)}. Click Replace file to overwrite it.` } };
  }
  return { clearConflict: false, note: { tone: "info", text: "The stored file is still unreadable at the same version." } };
}

function isOlderThanLatestObservation(
  qc: ReturnType<typeof useQueryClient>,
  id: string,
  line: Line,
  savedAt: string | null | undefined,
  version: string,
): boolean {
  const cached = qc.getQueryData<FeedFile | null>(qk.manualFile(id));
  if (cached?.saved_at) {
    if (savedAt) {
      if (timeOrder(cached.saved_at, savedAt) > 0) return true;
    } else if (cached.version !== version) {
      return true;
    }
  }
  return hasNewerFeedObservation(id, line, savedAt);
}

function applyManualSaveResult(opts: {
  qc: ReturnType<typeof useQueryClient>;
  id: string;
  line: Line;
  startDatasetGen: number;
  r: SaveResult;
  stored: string;
  snapshot: Text;
  fallbackSavedAt: string | undefined;
  wasUnreadable: boolean;
  onSaved: ((file: FeedFile, snapshot: Text) => void) | undefined;
}): { result: SaveResult; restored: boolean; staleDataset: boolean } {
  const { qc, id, line, startDatasetGen, r, stored, snapshot, fallbackSavedAt, wasUnreadable, onSaved } = opts;
  if (getDatasetGeneration() !== startDatasetGen) {
    void qc.invalidateQueries({ queryKey: qk.manualFile(id), exact: true, refetchType: "active" });
    return { result: r, restored: false, staleDataset: true };
  }
  if (isOlderThanLatestObservation(qc, id, line, r.saved_at ?? null, r.version)) {
    void qc.invalidateQueries({ queryKey: qk.manualFile(id), exact: true, refetchType: "active" });
    return { result: r, restored: false, staleDataset: false };
  }
  const file = { version: r.version, saved_at: r.saved_at ?? fallbackSavedAt ?? "", size: utf8Length(stored), content: stored };
  qc.setQueryData<FeedFile>(qk.manualFile(id), file);
  onSaved?.(file, snapshot);
  if (r.changed) recordSave(line, { version: r.version, at: r.saved_at ?? null, content: stored });
  return { result: r, restored: !r.changed && wasUnreadable, staleDataset: false };
}

function applyRecoverySaveResult(opts: {
  qc: ReturnType<typeof useQueryClient>;
  id: string;
  feedEnabled: boolean;
  line: Line;
  startEra: number;
  startDatasetGen: number;
  r: SaveResult;
  stored: string;
  snapshot: Text;
  currentDoc: Text;
  fallbackSavedAt: string | null;
  mounted: boolean;
  onRecovered: (carry: RecoveryCarry) => void;
  onOvertaken: () => void;
}): SaveResult {
  const { qc, id, feedEnabled, line, startEra, startDatasetGen, r, stored, snapshot, currentDoc, fallbackSavedAt, mounted, onRecovered, onOvertaken } = opts;
  const datasetChanged = getDatasetGeneration() !== startDatasetGen;
  if (line.era !== startEra || datasetChanged) {
    if (datasetChanged) {
      void qc.invalidateQueries({ queryKey: qk.manualFile(id), exact: true, refetchType: "active" });
    }
    return r;
  }
  if (isOlderThanLatestObservation(qc, id, line, r.saved_at ?? null, r.version)) {
    if (mounted) {
      // Keep the recovery pin until the draft-preserving reload handles the newer file so a live
      // recovery draft is never unmounted and lost.
      onOvertaken();
    }
    return r;
  }
  const savedFile: FeedFile = {
    version: r.version,
    saved_at: r.saved_at ?? fallbackSavedAt ?? "",
    size: utf8Length(stored),
    content: stored,
  };
  const carry: RecoveryCarry = {
    feedId: id,
    waiting: r.changed && feedEnabled ? { version: r.version, at: r.saved_at ?? null } : null,
    notice: r.changed && !feedEnabled ? DISABLED_NOTICE : null,
    said: r.changed
      ? { tone: "ok", text: feedEnabled ? "Replaced the file. The update's result follows." : "Replaced the file." }
      : { tone: "ok", text: "Restored the stored file." },
    doc: currentDoc,
    clean: snapshot,
    baseVerified: true,
  };
  qc.removeQueries({ queryKey: qk.manualFileRecovery(id) });
  qc.setQueryData<FeedFile>(qk.manualFile(id), savedFile);
  if (mounted) {
    onRecovered(carry);
    replaceRecoveryBase(line, null);
  }
  notifyFeedRepaired(id, line, { version: r.version, savedAt: r.saved_at ?? null, changed: r.changed }, { skipOrigin: mounted });
  if (r.changed) recordSave(line, { version: r.version, at: r.saved_at ?? null, content: stored });
  return r;
}

function ManualFileRecovery({
  feed,
  line,
  meta,
  initialDraft,
  onRecovered,
  onRetry,
}: Readonly<{
  feed: FeedDef;
  line: Line;
  meta: RecoveryBase;
  initialDraft: Text | null;
  onRecovered: (carry: RecoveryCarry | null) => void;
  onRetry: (join?: boolean) => Promise<RecoveryRetryResult>;
}>) {
  const id = feed.id ?? "";
  const qc = useQueryClient();
  const editor = React.useRef<CodeEditorHandle>(null);
  const [initial] = React.useState<string | Text>(() => initialDraft ?? "");
  const [cleanInitial] = React.useState<Text | undefined>(() => (initialDraft ? Text.of([""]) : undefined));
  const [dirty, setDirty] = React.useState(() => (initialDraft ? initialDraft.length > 0 : false));
  const [confirmEmptyFor, setConfirmEmptyFor] = React.useState<string | null>(null);
  const confirmEmpty = !dirty && confirmEmptyFor === meta.version;
  useDraft(dirty);
  const [conflict, setConflict] = React.useState(false);
  const [reloading, setReloading] = React.useState(false);
  const [said, setSaid] = React.useState<EditorNote | null>(null);
  const metaRef = React.useRef(meta);
  const dirtyRef = React.useRef(dirty);
  const reloadingRef = React.useRef(false);
  const reloadSeqRef = React.useRef(0);
  const pendingReloadRef = React.useRef<"replaced" | "repaired" | null>(null);
  const mountedRef = React.useRef(true);
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const queueWhileReloading = (reason: RecoveryReloadReason) => {
    if (reason === "replaced") {
      reloadSeqRef.current++;
      pendingReloadRef.current = "replaced";
    } else if (reason === "repaired") {
      reloadSeqRef.current++;
      pendingReloadRef.current ??= "repaired";
    }
  };

  const applyReloadResult = (res: RecoveryRetryResult, before: RecoveryBase, docBefore: Text | undefined, wasReplaced: boolean, reason: RecoveryReloadReason) => {
    if (res.loaded) {
      qc.removeQueries({ queryKey: qk.manualFileRecovery(id) });
      const currentDoc = editor.current?.doc() ?? Text.of([""]);
      const typedWhileWaiting = editor.current != null && docBefore != null && !currentDoc.eq(docBefore);
      const hasDraft = dirtyRef.current || typedWhileWaiting;
      const carry = buildRecoveryCarry(id, before, res.file, currentDoc, { wasReplaced, hasDraft, typedWhileWaiting, reason });
      if (carry) learn(line, saveOf(res.file));
      onRecovered(carry);
      replaceRecoveryBase(line, null);
      return;
    }
    if (res.meta) replaceRecoveryBase(line, res.meta);
    const outcome = describeFailedRecoveryReload(wasReplaced, before, res);
    if (outcome.clearConflict) setConflict(false);
    setSaid(outcome.note);
  };

  const doReload = async (reason: RecoveryReloadReason) => {
    if (reloadingRef.current) {
      queueWhileReloading(reason);
      return;
    }
    const seq = ++reloadSeqRef.current;
    reloadingRef.current = true;
    setReloading(true);
    const era = line.era;
    const before = metaRef.current;
    const docBefore = editor.current?.doc();
    try {
      const res = await onRetry(reason === "replaced");
      if (!mountedRef.current || reloadSeqRef.current !== seq) return;
      const wasReplaced = reason === "replaced" || line.era !== era;
      applyReloadResult(res, before, docBefore, wasReplaced, reason);
    } finally {
      reloadingRef.current = false;
      if (mountedRef.current) {
        setReloading(false);
        const pending = pendingReloadRef.current;
        if (pending) {
          pendingReloadRef.current = null;
          void doReload(pending);
        }
      }
    }
  };

  const onReplacedRef = React.useRef<(reread: boolean) => void>(() => {});
  const onRepairedRef = React.useRef<() => void>(() => {});
  React.useEffect(() => {
    metaRef.current = meta;
    onReplacedRef.current = (reread: boolean) => {
      if (reread && reloadingRef.current) rereadFileOut(qc, id);
      void doReload("replaced");
    };
    onRepairedRef.current = () => {
      void doReload("repaired");
    };
  });
  React.useEffect(() => {
    const fn = (reread: boolean) => onReplacedRef.current(reread);
    line.replacements.add(fn);
    const unsubRepaired = subscribeFeedRepaired(id, line, () => onRepairedRef.current());
    return () => {
      line.replacements.delete(fn);
      unsubRepaired();
    };
  }, [id, line]);

  const replace = useMutation({
    mutationFn: async () => {
      const snapshot = editor.current?.doc() ?? Text.of([""]);
      const content = snapshot.toString();
      const stored = normalizeStoredText(content);
      const sent = metaRef.current.version;
      const startEra = line.era;
      const startDatasetGen = getDatasetGeneration();
      return pageWrite(
        line,
        async () => {
          const r = await request<SaveResult>("PUT", `/feeds/${encodeURIComponent(id)}/file`, {
            query: { base_version: sent },
            body: new Blob([content], { type: "text/plain;charset=utf-8" }),
          });
          // Cancel any in-flight Retry read without reverting data so an earlier response cannot
          // overwrite the replaced file after it is published to the File query cache, unless a
          // replacement or newer observation has already overtaken this write.
          if (
            getDatasetGeneration() === startDatasetGen &&
            line.era === startEra &&
            !isOlderThanLatestObservation(qc, id, line, r.saved_at ?? null, r.version)
          ) {
            await qc.cancelQueries({ queryKey: qk.manualFile(id), exact: true }, { revert: false, silent: true });
          }
          return r;
        },
        (r) =>
          applyRecoverySaveResult({
            qc,
            id,
            feedEnabled: Boolean(feed.enabled),
            line,
            startEra,
            startDatasetGen,
            r,
            stored,
            snapshot,
            currentDoc: editor.current?.doc() ?? snapshot,
            fallbackSavedAt: metaRef.current.saved_at,
            mounted: mountedRef.current,
            onRecovered,
            onOvertaken: () => onRepairedRef.current(),
          }),
      );
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["feeds", id] });
    },
    onError: (e) => {
      if (e instanceof ApiError && e.status === 409) {
        setConflict(true);
        setConfirmEmptyFor(null);
      }
      setSaid({ tone: "failed", text: `Not replaced: ${errorMessage(e)}` });
    },
  });

  return (
    <div className="space-y-4">
      <div role="alert" data-testid="file-recovery-alert" className="space-y-2 rounded-lg border border-critical/40 bg-critical-surface p-3 text-body">
        <p className="flex items-center gap-2 font-medium text-critical-foreground">
          <AlertTriangleIcon className="size-4 shrink-0" aria-hidden /> The stored file could not be read
        </p>
        <p>{meta.message}</p>
        <p className="text-small text-muted-foreground">
          Current version <Mono>{meta.version.slice(0, 16)}</Mono>
          {meta.saved_at ? `, saved ${formatTime(meta.saved_at)}` : ""}
          {meta.size !== null ? `, ${formatBytes(meta.size)}` : ""}. Unverified contents were not loaded. Type or paste the complete replacement rules below, or use Import… to replace the file.
        </p>
        <Button size="sm" variant="outline" disabled={reloading} onClick={() => void doReload("retry")}>
          <RefreshCwIcon /> Retry reading
        </Button>
      </div>
      {conflict && (
        <div role="alert" className="space-y-2 rounded-lg border border-critical/40 bg-critical-surface p-3 text-body">
          <p className="font-medium text-critical-foreground">The file changed since you opened it</p>
          <p>Someone saved, imported or appended to it in the meantime. Reload to load the current file (or update to its current version if it is still unreadable).</p>
          <Button size="sm" variant="outline" disabled={reloading} onClick={() => void doReload("reload")}>
            <RotateCcwIcon /> Reload the file
          </Button>
        </div>
      )}
      <Panel
        title="Replace unreadable file"
        description={
          <>
            Replacing version <Mono>{meta.version.slice(0, 16)}</Mono>. Submitting overwrites the stored file completely.
          </>
        }
        actions={
          <>
            {dirty && (
              <Button variant="ghost" onClick={() => editor.current?.revert()}>
                Clear
              </Button>
            )}
            <Button onClick={() => replace.mutate()} disabled={(!dirty && !confirmEmpty) || replace.isPending}>
              <SaveIcon /> {replace.isPending ? "Replacing…" : "Replace file"}
            </Button>
          </>
        }
      >
        <CodeEditor
          ref={editor}
          initial={initial}
          cleanInitial={cleanInitial}
          onDirtyChange={(d) => {
            dirtyRef.current = d;
            setDirty(d);
            if (d) {
              setConfirmEmptyFor(null);
              setSaid(null);
            }
          }}
          ariaLabel={`Replacement file for ${feed.name || id}`}
        />
        {!dirty && (
          <label className="mt-2 flex items-center gap-2 text-small text-muted-foreground">
            <input
              type="checkbox"
              checked={confirmEmpty}
              onChange={(e) => {
                setConfirmEmptyFor(e.target.checked ? meta.version : null);
                if (e.target.checked) setSaid(null);
              }}
            />
            <span>Replace with an empty file</span>
          </label>
        )}
        <output data-slot="editor-note" data-tone={said?.tone} className={said?.tone === "failed" ? "mt-2 block text-small text-critical-foreground" : "mt-2 block text-small text-muted-foreground"}>
          {said ? <SafeText>{said.text}</SafeText> : null}
          {!said && recoveryNoteText(dirty, confirmEmpty)}
        </output>
      </Panel>
    </div>
  );
}

/**
 * The editor (core.md §12, feeds.md §1). Its base is the save the text was edited from: the one
 * a save returned (api.md §7 `base_version`, with its `saved_at`), never one read afterwards, so
 * another writer's change after the save makes the next save a 409 instead of being dropped.
 * Runs, events, file reads and the feed's status say which save core holds, by save time
 * (manual-line.ts); when that is later than the text's base (another writer's save, or a save of
 * the page made outside this editor) a clean editor takes the file and a dirty one says so. After
 * a save the page shows the run of that save, or of a later save that took its place, waiting for
 * it (event, or polling with backoff) however long the run takes, and says so when core makes no
 * run.
 */
function saveButtonLabel(pending: boolean, canRestoreSame: boolean): string {
  if (pending) return "Saving…";
  if (canRestoreSame) return "Restore file";
  return "Save";
}

function ManualFileEditorInner({
  feed,
  line,
  latest,
  initialRecovery,
  unreadableVersion,
  dirtyUnreadable,
  onOpenRecovery,
  onDirtyReport,
  onBaseReport,
  reload,
}: Readonly<{
  feed: FeedDef;
  line: Line;
  latest: FeedFile | null;
  initialRecovery: RecoveryCarry | null;
  unreadableVersion: string | null;
  dirtyUnreadable: RecoveryBase | null;
  onOpenRecovery: (meta: RecoveryBase, draftDoc: Text) => void;
  onDirtyReport: (dirty: boolean) => void;
  onBaseReport: (status: EditorBaseStatus | null) => void;
  reload: (join?: boolean) => Promise<FeedFile | null>;
}>) {
  const id = feed.id ?? "";
  const qc = useQueryClient();
  const editor = React.useRef<CodeEditorHandle>(null);
  const [editorOwner] = React.useState(() => Symbol("manual-editor"));
  const mountedRef = React.useRef(true);
  const [initial] = React.useState<string | Text>(() => initialRecovery?.doc ?? (latest?.content ?? ""));
  const [cleanInitial] = React.useState<Text | undefined>(() => initialRecovery?.clean);
  const [base, setBaseState] = React.useState<FeedFile | null>(() => (initialRecovery?.baseOverride !== undefined ? initialRecovery.baseOverride : latest));
  const [baseVerified, setBaseVerifiedState] = React.useState<boolean>(() =>
    initialRecovery?.baseOverride !== undefined ? (initialRecovery.baseVerified ?? false) : latest !== null,
  );
  const [dirty, setDirtyState] = React.useState(() => (initialRecovery?.doc && initialRecovery.clean ? !initialRecovery.doc.eq(initialRecovery.clean) : false));
  // Unsaved text: its tab keeps it while another shows (components/patterns/drafts.tsx).
  useDraft(dirty);
  React.useLayoutEffect(() => {
    onDirtyReport(dirty);
    return () => {
      onDirtyReport(false);
    };
  }, [dirty, onDirtyReport]);
  const reportedVersion = base?.version ?? null;
  React.useLayoutEffect(() => {
    onBaseReport({ version: reportedVersion, verified: baseVerified });
    return () => {
      onBaseReport(null);
    };
  }, [reportedVersion, baseVerified, onBaseReport]);
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const [conflict, setConflict] = React.useState(false);
  const [elsewhere, setElsewhere] = React.useState<string | null>(() => initialRecovery?.elsewhere ?? null);
  const [waiting, setWaitingState] = React.useState<Waiting | null>(() => initialRecovery?.waiting ?? null);
  const [slow, setSlow] = React.useState(false);
  const [retryAt, setRetryAt] = React.useState<string | null>(null);
  const [running, setRunning] = React.useState(false);
  const [result, setResult] = React.useState<RunRow | null>(null);
  const [notice, setNotice] = React.useState<string | null>(() => initialRecovery?.notice ?? null);
  const [reloading, setReloading] = React.useState(false);
  /** What the editor last did by itself or was told by core, said on the page. */
  const [said, setSaid] = React.useState<{ tone: "info" | "ok" | "failed"; text: string } | null>(() => initialRecovery?.said ?? null);
  // What the async handlers read: kept in step with the state above.
  const baseRef = React.useRef(base);
  const baseVerifiedRef = React.useRef(baseVerified);
  /** The save the "changed elsewhere" banner was shown for: not shown again after Keep editing. */
  const bannerAt = React.useRef<string | null | undefined>(initialRecovery?.elsewhere ? (latest?.saved_at ?? null) : undefined);
  const dirtyRef = React.useRef(dirty);
  const waitingRef = React.useRef<Waiting | null>(waiting);
  const reloadingRef = React.useRef(false);
  /** The line moved while a reload ran: it is checked again after it. */
  const recheck = React.useRef(false);
  /** The wait a recovery found (a save waiting for its run): the file read after the recovery decides it (`endReplacedWait`). */
  const replacedWait = React.useRef<Waiting | null>(null);
  /** The file the page held when a recovery came (shown or not yet): what the recovery replaced, never placed (`onFile`). */
  const replacedFile = React.useRef<FeedFile | null | undefined>(undefined);
  /** Polls at once while a save waits (a job of the feed ended, or its end may have been missed). */
  const pollNow = React.useRef<(() => void) | null>(null);
  /** When the run shown as running now was reported to start, in the page's order of reports and reads (api/order.ts). */
  const runningSeen = React.useRef(0);
  /** The handlers below, as of the last render, for the async code (events, polls, writes). */
  const handlers = React.useRef<EditorHandlers | null>(null);
  /** Reads the newest runs and places them, oldest first. */
  const checkRuns = React.useCallback(async (): Promise<RunRow[] | null> => {
    const era = line.era;
    let items: RunRow[];
    try {
      items = await feedRuns(id);
    } catch {
      return null;
    }
    // Read before a recovery: runs it deleted, of saves later than the recovered file's.
    if (line.era !== era) return null;
    // A write of the page in flight may make runs of a save whose time the page doesn't know yet.
    if (!placeable(line)) return null;
    for (const r of [...items].reverse()) handlers.current?.onRun(r);
    handlers.current?.checkMoved();
    return items;
  }, [id, line]);

  const setBase = (file: FeedFile | null, verified = file !== null) => {
    baseRef.current = file;
    baseVerifiedRef.current = verified;
    setBaseState(file);
    setBaseVerifiedState(verified);
    if (mountedRef.current) {
      setEditorBase(line, editorOwner, { version: file?.version ?? null });
    }
  };
  const setWaiting = (w: Waiting | null) => {
    waitingRef.current = w;
    setWaitingState(w);
    setSlow(false);
    setRetryAt(null);
    setRunning(false);
  };
  const finish = (run: RunRow | null, text: string | null) => {
    setWaiting(null);
    setResult(run);
    setNotice(text);
  };
  const wait = (w: Waiting) => {
    if (!feed.enabled) {
      // A disabled feed gets no run (feeds.md §1): its saves are ingested once it is enabled.
      finish(null, DISABLED_NOTICE);
      return;
    }
    setResult(null);
    setNotice(null);
    setWaiting(w);
  };

  const adopt = (fresh: FeedFile | null) => {
    editor.current?.load(fresh?.content ?? "");
    setBase(fresh);
    setConflict(false);
    setElsewhere(null);
  };
  const showBanner = (s: Save) => {
    if (bannerAt.current === s.at) return;
    bannerAt.current = s.at;
    setElsewhere(s.version ?? "none");
    // Mark the cached file stale so reopening after discarding the draft refetches, while the
    // mounted dirty editor keeps its own displayed base for Import….
    void qc.invalidateQueries({ queryKey: qk.manualFile(id), refetchType: "none" });
  };
  /**
   * The newest save core holds is later than this text's base: a clean editor takes the file
   * (`fresh`, when the page has it, else read), a dirty one keeps its text and says so. `ours`: a
   * save of the page, so no "changed elsewhere" note.
   */
  const checkMoved = (fresh?: FeedFile | null, ours = false) => {
    const last = line.newest;
    if (!last || !movedPast(line, baseRef.current?.saved_at)) return;
    if (reloadingRef.current) {
      recheck.current = true;
      return;
    }
    if (dirtyRef.current) showBanner(last);
    else if (fresh !== undefined && timeOrder(fresh?.saved_at, last.at) === 0) {
      adopt(fresh);
      if (!ours) setSaid({ tone: "info", text: "The file changed elsewhere: reloaded." });
    } else void doReload(ours ? "ours" : "elsewhere");
  };
  /**
   * The file read after a recovery that found a save waiting for its run (`replacedWait`), if that
   * wait still runs: unless the file is that save (made after the recovery), the recovery discarded
   * the save, and no run of it comes. `fresh`: undefined when the file couldn't be read: then the
   * page can't tell, says so, and stops waiting (a run of the save, if it stood, isn't shown).
   */
  const endReplacedWait = (fresh: FeedFile | null | undefined) => {
    const w = replacedWait.current;
    replacedWait.current = null;
    if (!w || w !== waitingRef.current) return;
    if (fresh === undefined) finish(null, REPLACED_UNCHECKED);
    else if (!(fresh && fresh.version === w.version && timeOrder(fresh.saved_at, w.at) === 0)) finish(null, REPLACED_DISCARDED);
  };
  /**
   * Reads the file and takes it; `auto` when the line moved (not the Reload button), `replaced`
   * after a recovery: the line forgot its saves (manual-line.ts `replaced`) and takes this file's,
   * whatever its save time; a text not based on it is replaced when clean, else the banner says the
   * file changed (a save would be refused). A recovery while a reload is out sends its read again
   * (FeedDetail `rereadFileOut`): that reload gets the recovered file and takes it as `replaced`.
   */
  const doReload = async (auto?: "ours" | "elsewhere" | "replaced"): Promise<boolean> => {
    if (reloadingRef.current) return false;
    reloadingRef.current = true;
    setReloading(true);
    const doc = editor.current?.doc();
    const era = line.era;
    try {
      // The read is placed as any (onFile, as the query's data changes). After a recovery, a read
      // still out is the recovered file's (rereadFileOut): it is joined, not sent again.
      const fresh = await reload(auto === "replaced");
      if (auto === "replaced" || line.era !== era) {
        learn(line, saveOf(fresh));
        endReplacedWait(fresh);
        const b = baseRef.current;
        if ((b?.version ?? null) === (fresh?.version ?? null) && (b?.saved_at ?? null) === (fresh?.saved_at ?? null)) return true;
        if (dirtyRef.current || (editor.current && doc && editor.current.doc() !== doc)) {
          showBanner(saveOf(fresh));
          return false;
        }
        adopt(fresh);
        setSaid({ tone: "info", text: "An instance recovery replaced the file: reloaded." });
        return true;
      }
      // Applies only to the text it started from: text typed meanwhile stays, and the page says
      // the file changed. (A save during the download needs typing, or is refused with a 409:
      // the file moved.)
      if (editor.current && doc && editor.current.doc() !== doc) {
        if (line.newest && movedPast(line, baseRef.current?.saved_at)) showBanner(line.newest);
        return false;
      }
      adopt(fresh);
      if (auto === "elsewhere") setSaid({ tone: "info", text: "The file changed elsewhere: reloaded." });
      return true;
    } catch (e) {
      setSaid({ tone: "failed", text: `The file was not reloaded: ${errorMessage(e)}` });
      if (auto === "replaced" || line.era !== era) endReplacedWait(undefined);
      // The file moved and couldn't be read: the text stays, and the banner offers Reload.
      if (auto && line.newest && movedPast(line, baseRef.current?.saved_at)) showBanner(line.newest);
      return false;
    } finally {
      reloadingRef.current = false;
      setReloading(false);
      if (recheck.current) {
        recheck.current = false;
        void checkRuns();
      }
    }
  };

  /** One stored run: the save it read, by its time, and whether it ends the wait. */
  const onRun = (r: RunRow) => {
    const s = savedBy(r, r.updated_at);
    if (!s) return;
    learn(line, s);
    const w = waitingRef.current;
    if (!w) return;
    const order = timeOrder(s.at, w.at);
    if (order === 0) finish(r, null);
    else if (order > 0) {
      // Saves run one at a time and each run reads the file as it is then: a newer save before
      // this one's run started means only the newer file gets a run.
      finish(r, `The file changed again before this save's run started, so the run read the newer file (version ${s.version?.slice(0, 16)}).`);
    }
  };
  /**
   * The file the editor opened on, then each read of it (an inline Retry, a reload). One the page
   * held when a recovery came is what the recovery replaced (a save it overtook, a read that landed
   * just before it): its save isn't placed (reads still out then are sent again: FeedDetail).
   */
  const onFile = (f: FeedFile | null) => {
    if (placeable(line) && f !== replacedFile.current) learn(line, saveOf(f));
    checkMoved(f);
  };
  /** The feed's status, read by a poll: its file's version and save time without the content. */
  const onStatus = (st: FeedStatus) => {
    if (!placeable(line)) return;
    learn(line, { version: st.version ?? null, at: st.saved_at ?? null });
    checkMoved();
  };
  /**
   * A save of the page: this editor's own (its text is already based on it), an import, or a save
   * this editor's earlier instance made and that landed after a tab switch closed it. Every open
   * editor shows its run; one whose text isn't based on it takes it or says the file changed.
   */
  const onPageSave = (n: SaveNotice) => {
    wait({ version: n.version, at: n.at });
    const known = n.content !== null && n.at !== null ? { version: n.version, content: n.content, saved_at: n.at, size: utf8Length(n.content) } : undefined;
    checkMoved(known, true);
  };
  /** This editor's own save landed: the text it sent is the new base (its run is waited for as any save of the page's). */
  const onSaved = (file: FeedFile, snapshot: Text) => {
    if (!mountedRef.current) return;
    setConflict(false);
    setElsewhere(null);
    setBase(file, true);
    editor.current?.markClean(snapshot);
  };
  /**
   * Core shows the feed idle and stored no run for the save waited on: say why (feeds.md §1). A
   * disabled feed gets none. No run is coming when the newest run already read the file core
   * holds (an import's aside; a pending retry then finds nothing to do). Else a run that couldn't
   * start (a full heavy lane) or failed is tried again at `manual_retry_at`, or the run is about
   * to start (core frees the feed just before it starts a save queued behind its run): keep
   * waiting.
   */
  const onIdle = (st: FeedStatus, items: RunRow[]) => {
    const w = waitingRef.current;
    // After a recovery, the file read after it decides first (endReplacedWait).
    if (!w || w === replacedWait.current) return;
    if (!st.enabled) {
      finish(null, DISABLED_NOTICE);
      return;
    }
    setRetryAt(st.manual_retry_at ?? null);
    const newestRun = items.find((r) => !!r.blob && r.kind !== "import");
    if (!(st.version && newestRun?.blob?.startsWith(st.version))) return;
    finish(
      newestRun,
      timeOrder(st.saved_at, w.at) > 0
        ? `The file changed again before this save's run started, and run ${newestRun.id} already read the newer text, so core made no new run.`
        : `Core made no new run: run ${newestRun.id} already read this text, so its result stands.`,
    );
  };
  /** A heavy job of this feed started or ended (a `job` event): an end is checked at once. */
  const onJob = (j: JobEvent, seen: number) => {
    if (!waitingRef.current) return;
    if (j.phase === "start") runningSeen.current = seen;
    setRunning(j.phase === "start");
    if (j.phase === "end") pollNow.current?.();
  };
  /** A recovery: the file is read again and taken as it is; a save waiting for its run waits for that read (endReplacedWait). */
  const onReplaced = (reread: boolean) => {
    replacedWait.current = waitingRef.current;
    replacedFile.current = qc.getQueryData<FeedFile | null>(qk.manualFile(id));
    // A save's answer told of the recovery (`reread`; the replacement's resync re-sends a read itself,
    // FeedDetail): a reload already out may have been answered before core took that save, so it
    // is sent again, and the file read that decides the wait is newer than the save.
    if (reread && reloadingRef.current) rereadFileOut(qc, id);
    void doReload("replaced");
  };
  React.useEffect(() => {
    handlers.current = { onRun, onFile, onStatus, onPageSave, onSaved, onIdle, onJob, checkMoved, onReplaced };
  });

  // Publish the editor's actual displayed base (including stale `baseOverride`/drafts) to the
  // page's `Line` so `Import…` binds to what the user sees rather than a newer cached file.
  const displayedVersion = base?.version ?? null;
  React.useLayoutEffect(() => {
    setEditorBase(line, editorOwner, { version: displayedVersion });
  }, [line, editorOwner, displayedVersion]);
  React.useLayoutEffect(() => {
    return () => {
      clearEditorBase(line, editorOwner);
    };
  }, [line, editorOwner]);

  // The file the editor opened on, then each read of it while open.
  React.useEffect(() => {
    handlers.current?.onFile(latest);
  }, [latest]);

  React.useEffect(() => {
    // Runs stored since the file was read (or while the editor was closed).
    void checkRuns();
    const onNotice = (n: SaveNotice) => handlers.current?.onPageSave(n);
    // A write of the page that started no wait (failed, or changed nothing): runs stored while it
    // was in flight weren't placed (manual-line.ts).
    const onRecheck = () => void checkRuns();
    // A recovery: the file is read again and taken as it is.
    const onReplaced = (reread: boolean) => handlers.current?.onReplaced(reread);
    line.listeners.add(onNotice);
    line.rechecks.add(onRecheck);
    line.replacements.add(onReplaced);
    return () => {
      line.listeners.delete(onNotice);
      line.rechecks.delete(onRecheck);
      line.replacements.delete(onReplaced);
    };
  }, [line, checkRuns]);

  useUiEvent((ev) => {
    // `lagged` and `resync`: events may have been missed (api/events.ts). While a save waits, its
    // poll reads the feed's status too, which ends a run whose end was missed.
    if (ev.type === "lagged" || ev.type === "resync") {
      if (pollNow.current) pollNow.current();
      else void checkRuns();
      return;
    }
    if (ev.type === "job") {
      // Any run of the feed (feed_ingest, feed_reingest, …): a save's run waits behind it.
      const j = ev.data as JobEvent | null;
      if (typeof j?.kind === "string" && j.kind.startsWith("feed_") && j.target === id) handlers.current?.onJob(j, nextOrder());
      // Core dropped job reports before this one (JobEvent.dropped): this feed's end may be among them.
      if (typeof j?.dropped === "number" && j.dropped > 0) pollNow.current?.();
      return;
    }
    // Runs stored since the previous event (coalesced). One that lists only some may have left
    // this feed's out:
    // its runs are read and placed.
    if (ev.type !== "feed_run") return;
    const { runs, truncated } = feedRunsOf(ev.data);
    if (truncated) return void checkRuns();
    // Each of this feed's runs names the save it read (version, saved_at): placed without a
    // request; the runs are read only when one may be the run a save waits for (its result is
    // the stored row).
    let read = false;
    for (const d of runs) {
      if (d.feed !== id) continue;
      const s = savedBy(d, d.saved_at);
      if (!s) continue;
      if (placeable(line) && learn(line, s)) handlers.current?.checkMoved();
      const w = waitingRef.current;
      if (w && timeOrder(s.at, w.at) >= 0) read = true;
    }
    if (read) void checkRuns();
  });

  // Poll with backoff while a save waits for its run, in case the event stream is down; each poll
  // reads the feed's status first, so a feed core shows idle has stored every run it made.
  React.useEffect(() => {
    if (!waiting) return;
    const ctrl = new AbortController();
    const stopped = () => ctrl.signal.aborted;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let delay = 2000;
    let polls = 0;
    let inFlight = false;
    const tick = async () => {
      if (inFlight) return;
      inFlight = true;
      clearTimeout(timer);
      try {
        const sent = nextOrder();
        const era = line.era;
        const read = await unwrap(client.GET("/api/ui/v1/feeds/{id}/status", { params: { path: { id } } })).catch(() => null);
        if (stopped()) return;
        const items = await checkRuns();
        if (stopped() || waitingRef.current !== waiting) return;
        // Read before a recovery: the replaced file's version and save time, its busy state.
        const st = line.era === era ? read : null;
        // Read after the run shown as running was reported to start, and the feed isn't busy: that
        // run ended, though its end never came (a reconnect, `lagged`, `dropped`: api.md §7).
        if (st && !st.busy && sent > runningSeen.current) setRunning(false);
        if (st) handlers.current?.onStatus(st);
        if (st && items && !st.busy) handlers.current?.onIdle(st, items);
        else setRetryAt(null);
        if (stopped() || waitingRef.current !== waiting) return;
        polls++;
        if (polls >= 3) setSlow(true);
        timer = setTimeout(() => void tick(), delay);
        delay = Math.min(delay * 2, 30_000);
      } finally {
        inFlight = false;
      }
    };
    pollNow.current = () => void tick();
    void tick();
    return () => {
      ctrl.abort();
      clearTimeout(timer);
      pollNow.current = null;
    };
  }, [waiting, checkRuns, id, line]);

  const canRestoreSame = !dirty && baseVerified && base !== null && unreadableVersion !== null && unreadableVersion === base.version;
  const save = useMutation({
    mutationFn: async () => {
      const snapshot = editor.current?.doc() ?? (typeof initial === "string" ? Text.of(initial.split(/\r\n?|\n/)) : initial);
      const original = baseRef.current;
      const sent = original?.version ?? null;
      const wasUnreadable = baseVerifiedRef.current && unreadableVersion !== null && unreadableVersion === sent;
      // CodeMirror normalizes line endings, and core strips one leading UTF-8 BOM (`body::copy_text`).
      // A clean restore reuses the verified response and prepends a BOM if the stored text begins
      // with U+FEFF so server normalization reproduces the exact stored bytes and digest.
      const restoreContent = wasUnreadable && !dirtyRef.current && original ? original.content : null;
      const content = restoreContent ?? snapshot.toString();
      const bodyText = restoreContent?.startsWith("\uFEFF") ? `\uFEFF${restoreContent}` : content;
      const stored = normalizeStoredText(bodyText);
      const startDatasetGen = getDatasetGeneration();
      return pageWrite(
        line,
        // The file as it is (api.md §7); base_version left out only for the first save.
        () =>
          request<SaveResult>("PUT", `/feeds/${encodeURIComponent(id)}/file`, {
            query: { base_version: sent ?? undefined },
            body: new Blob([bodyText], { type: "text/plain;charset=utf-8" }),
          }),
        (r) =>
          // As it lands, whether or not this editor is still open (a tab switch closes it): if the
          // dataset has not been replaced and no newer save was observed, the line and cache take
          // the save (core's save time with it), this editor marks the text clean, and any other
          // open editor of the feed hears of it (manual-line.ts).
          applyManualSaveResult({
            qc,
            id,
            line,
            startDatasetGen,
            r,
            stored,
            snapshot,
            fallbackSavedAt: original?.saved_at,
            wasUnreadable,
            onSaved: handlers.current?.onSaved,
          }),
      );
    },
    onSuccess: ({ result: r, restored, staleDataset }) => {
      void qc.invalidateQueries({ queryKey: ["feeds", id] });
      if (staleDataset) return;
      if (restored) setSaid({ tone: "ok", text: "Restored the stored file." });
      else if (!r.changed) setSaid({ tone: "info", text: "Nothing changed: the file already holds this text." });
      else setSaid({ tone: "ok", text: feed.enabled ? "Saved. The update's result follows." : "Saved." });
    },
    onError: (e) => {
      // Runs stored meanwhile are read again as the write ends (pageWrite, manual-line.ts).
      if (e instanceof ApiError && e.status === 409) setConflict(true);
      setSaid({ tone: "failed", text: `Not saved: ${errorMessage(e)}` });
    },
  });
  return (
    <div className="space-y-4">
      {dirtyUnreadable && (
        <div role="alert" data-testid="dirty-unreadable-alert" className="space-y-2 rounded-lg border border-critical/40 bg-critical-surface p-3 text-body">
          <p className="flex items-center gap-2 font-medium text-critical-foreground">
            <AlertTriangleIcon className="size-4 shrink-0" aria-hidden /> The stored file changed to an unreadable version
          </p>
          <p>
            The server now holds unreadable version <Mono>{dirtyUnreadable.version.slice(0, 16)}</Mono> ({dirtyUnreadable.message}). Your unsaved edits were kept. Copy what you want to keep, or open recovery to replace version <Mono>{dirtyUnreadable.version.slice(0, 16)}</Mono> with your draft.
          </p>
          <Button
            size="sm"
            variant="outline"
            onClick={() => onOpenRecovery(dirtyUnreadable, editor.current?.doc() ?? Text.of([""]))}
          >
            Replace unreadable file
          </Button>
        </div>
      )}
      {conflict && (
        <div role="alert" className="space-y-2 rounded-lg border border-critical/40 bg-critical-surface p-3 text-body">
          <p className="font-medium text-critical-foreground">The file changed since you opened it</p>
          <p>Someone saved, imported or appended to it in the meantime. Reload to see their version (your edits are lost), or copy your text first.</p>
          <Button size="sm" variant="outline" disabled={reloading} onClick={() => void doReload()}>
            <RotateCcwIcon /> Reload the file
          </Button>
        </div>
      )}
      {!conflict && elsewhere && (
        <div role="alert" className="space-y-2 rounded-lg border border-attention/50 bg-attention-surface p-3 text-body">
          <p className="font-medium text-attention-foreground">The file changed elsewhere</p>
          <p>
            Someone saved, imported or appended to it (version <Mono>{elsewhere.slice(0, 16)}</Mono>) while you were editing. Your text is not based on it: saving it is refused until you reload. Copy what you want to keep, then reload.
          </p>
          <span className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" disabled={reloading} onClick={() => void doReload()}>
              <RotateCcwIcon /> Reload the file
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setElsewhere(null)}>
              Keep editing
            </Button>
          </span>
        </div>
      )}
      <Panel
        title="File"
        description={
          base ? (
            <>
              Version <Mono>{base.version.slice(0, 16)}</Mono>, saved {formatTime(base.saved_at)}, {formatBytes(base.size)}. A save is read into entries at once, as an update of its own.
            </>
          ) : (
            "No file yet. Type the first rules and save."
          )
        }
        actions={
          <>
            {dirty && (
              <Button variant="ghost" onClick={() => editor.current?.revert()}>
                Discard
              </Button>
            )}
            <Button onClick={() => save.mutate()} disabled={(!dirty && !canRestoreSame) || save.isPending}>
              <SaveIcon /> {saveButtonLabel(save.isPending, canRestoreSame)}
            </Button>
          </>
        }
      >
        <CodeEditor
          ref={editor}
          initial={initial}
          cleanInitial={cleanInitial}
          onDirtyChange={(d) => {
            dirtyRef.current = d;
            setDirtyState(d);
            // What was said about the text before it was typed in no longer describes it.
            if (d) setSaid(null);
          }}
          ariaLabel={`File of ${feed.name || id}`}
        />
        <p role="status" data-slot="editor-note" data-tone={said?.tone} className={said?.tone === "failed" ? "mt-2 text-small text-critical-foreground" : "mt-2 text-small text-muted-foreground"}>
          {said ? (
            <SafeText>{said.text}</SafeText>
          ) : dirty ? (
            "Unsaved changes"
          ) : null}
        </p>
      </Panel>
      {notice && (
        <p role="status" className="rounded-lg border border-info/40 bg-info-surface p-3 text-body">
          {notice}
        </p>
      )}
      {(waiting || result) && <UpdateResult run={waiting ? null : result} slow={slow} retryAt={retryAt} running={running} />}
    </div>
  );
}
